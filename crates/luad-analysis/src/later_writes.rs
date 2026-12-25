//! Whether a register or upvalue may be written after a closure captures it.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction};

use crate::call_frame::{changed_in_place, invalidation_start};
use crate::ControlFlowGraph;

/// A set of `u8` register or upvalue indices.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IndexSet([u128; 2]);

impl IndexSet {
    pub(crate) fn range(start: u8, end: u8) -> Self {
        // The bits below `end`, of the 128 from `first` on.
        let upto = |end: usize, first: usize| match end.saturating_sub(first) {
            0 => 0,
            count @ 1..=127 => (1u128 << count) - 1,
            _ => u128::MAX,
        };
        let (start, end) = (usize::from(start), usize::from(end) + 1);
        Self([0, 128].map(|first| upto(end, first) & !upto(start, first)))
    }

    pub(crate) fn contains(self, index: u8) -> bool {
        self.0[usize::from(index >> 7)] & (1 << (index & 127)) != 0
    }

    pub(crate) fn insert(&mut self, index: u8) {
        self.0[usize::from(index >> 7)] |= 1 << (index & 127);
    }

    pub(crate) fn remove(&mut self, index: u8) {
        self.0[usize::from(index >> 7)] &= !(1 << (index & 127));
    }

    /// The indices of this set that are lower than `end`.
    pub(crate) fn below(self, end: u8) -> Self {
        let Some(last) = end.checked_sub(1) else {
            return Self::default();
        };
        let kept = Self::range(0, last);
        Self([self.0[0] & kept.0[0], self.0[1] & kept.0[1]])
    }

    /// The indices in the set, lowest first.
    pub(crate) fn iter(self) -> impl Iterator<Item = u8> {
        let Self([mut low, mut high]) = self;
        std::iter::from_fn(move || {
            let (word, first) = if low != 0 {
                (&mut low, 0)
            } else {
                (&mut high, 128)
            };
            let bit = word.trailing_zeros();
            *word &= word.checked_sub(1)?;
            Some(first + bit as u8)
        })
    }

    pub(crate) fn union(self, other: Self) -> Self {
        Self([self.0[0] | other.0[0], self.0[1] | other.0[1]])
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct WriteSet {
    registers: IndexSet,
    upvalues: IndexSet,
}

impl WriteSet {
    fn of(instruction: &SemanticInstruction) -> Self {
        let mut set = Self::default();
        for write in &instruction.writes {
            match write {
                EffectTarget::Register { index } => set.add_registers(*index, *index),
                EffectTarget::RegisterRange { start, end } => set.add_registers(*start, *end),
                EffectTarget::RegisterRangeToTop { start } => set.add_registers(*start, u8::MAX),
                EffectTarget::Upvalue { index, .. } => {
                    set.upvalues = set.upvalues.union(IndexSet::range(*index, *index));
                }
                _ => {}
            }
        }
        if let Some(start) = invalidation_start(instruction) {
            set.add_registers(start, u8::MAX);
        }
        if let Some((start, end)) = changed_in_place(instruction) {
            set.add_registers(start, end);
        }
        set
    }

    fn add_registers(&mut self, start: u8, end: u8) {
        self.registers = self.registers.union(IndexSet::range(start, end));
    }

    fn union(self, other: Self) -> Self {
        Self {
            registers: self.registers.union(other.registers),
            upvalues: self.upvalues.union(other.upvalues),
        }
    }
}

/// For every `CLOSURE` of one function, what any path from it may write.
///
/// Built once per function, so a capture costs a lookup instead of a scan of the function.
pub(crate) struct LaterWrites {
    after_closure: BTreeMap<usize, WriteSet>,
}

impl LaterWrites {
    /// `is_capture_descriptor` selects the pseudo-instructions after a `CLOSURE`, which write
    /// nothing.
    pub(crate) fn new(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        is_capture_descriptor: impl Fn(&SemanticInstruction) -> bool,
    ) -> Self {
        let mut after_closure = BTreeMap::new();
        if !instructions.iter().any(is_closure) {
            return Self { after_closure };
        }
        let writes = |pc: usize| match instructions.get(pc) {
            Some(instruction) if !is_capture_descriptor(instruction) => WriteSet::of(instruction),
            _ => WriteSet::default(),
        };

        let mut in_a_block = vec![false; instructions.len()];
        let mut within: Vec<WriteSet> = Vec::with_capacity(cfg.blocks.len());
        for block in &cfg.blocks {
            let mut set = WriteSet::default();
            for &pc in &block.instruction_pcs {
                set = set.union(writes(pc));
                if let Some(placed) = in_a_block.get_mut(pc) {
                    *placed = true;
                }
            }
            within.push(set);
        }
        // An instruction outside every block may run at any time as far as the graph can tell.
        let unplaced = (0..instructions.len())
            .filter(|&pc| !in_a_block[pc])
            .fold(WriteSet::default(), |set, pc| set.union(writes(pc)));

        let after_block = writes_after_blocks(cfg, &within);
        for block in &cfg.blocks {
            let mut set = after_block[block.index].union(unplaced);
            for &pc in block.instruction_pcs.iter().rev() {
                if instructions.get(pc).is_some_and(is_closure) {
                    after_closure.insert(pc, set);
                }
                set = set.union(writes(pc));
            }
        }
        Self { after_closure }
    }

    /// True as well for a `CLOSURE` that is in no block, because nothing is known about it.
    pub(crate) fn may_write_register(&self, closure_pc: usize, index: u8) -> bool {
        self.after_closure
            .get(&closure_pc)
            .is_none_or(|set| set.registers.contains(index))
    }

    /// True as well for a `CLOSURE` that is in no block, because nothing is known about it.
    pub(crate) fn may_write_upvalue(&self, closure_pc: usize, index: u8) -> bool {
        self.after_closure
            .get(&closure_pc)
            .is_none_or(|set| set.upvalues.contains(index))
    }
}

fn is_closure(instruction: &SemanticInstruction) -> bool {
    instruction.mnemonic == "CLOSURE"
}

/// What the blocks reachable from each block's successors write. A block in a loop reaches
/// itself.
fn writes_after_blocks(cfg: &ControlFlowGraph, within: &[WriteSet]) -> Vec<WriteSet> {
    let mut after = vec![WriteSet::default(); cfg.blocks.len()];
    let mut queued = vec![true; cfg.blocks.len()];
    let mut queue: VecDeque<usize> = (0..cfg.blocks.len()).rev().collect();
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        let block = &cfg.blocks[index];
        let set = block
            .successors
            .iter()
            .fold(WriteSet::default(), |set, edge| {
                set.union(within[edge.to_block]).union(after[edge.to_block])
            });
        if set != after[index] {
            after[index] = set;
            for &predecessor in &block.predecessors {
                if !queued[predecessor] {
                    queued[predecessor] = true;
                    queue.push_back(predecessor);
                }
            }
        }
    }
    after
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use luad_core::id::{ProtoPath, StableId};
    use luad_core::{Confidence, SourceLocation, TypedOperand};

    use super::*;

    #[test]
    fn a_range_holds_the_indices_from_start_to_end() {
        let ends = [0, 1, 63, 64, 126, 127, 128, 129, 254, 255];
        for start in ends {
            for end in ends {
                let set = IndexSet::range(start, end);
                assert!(set.iter().eq(start..=end), "{start} {end}");
                assert!((0..=u8::MAX).all(|i| set.contains(i) == (start..=end).contains(&i)));
                let below = (start..=end).filter(|index| *index < 100);
                assert!(set.below(100).iter().eq(below), "{start} {end}");
                let mut fewer = set;
                fewer.remove(start);
                assert!(!fewer.contains(start));
                fewer.insert(start);
                assert!(fewer.contains(start));
            }
        }
    }

    fn instruction(pc: usize, mnemonic: &str, writes: Vec<EffectTarget>) -> SemanticInstruction {
        SemanticInstruction {
            id: StableId::instruction(ProtoPath::root(), pc),
            pc,
            raw_word: 0,
            raw_hex: String::new(),
            mnemonic: mnemonic.to_string(),
            operands: Vec::new(),
            reads: Vec::new(),
            writes,
            implicit_effects: Vec::new(),
            metamethod_fallbacks: Vec::new(),
            jump_target: None,
            companion_pc: None,
            always_transfers: false,
            confidence: Confidence::Reviewed,
            source_citations: Vec::new(),
            explanation: String::new(),
            source: SourceLocation::new(0, &[]),
        }
    }

    fn writes(instruction: &SemanticInstruction, target: &EffectTarget) -> bool {
        let clobbers = matches!(
            (invalidation_start(instruction), target),
            (Some(start), EffectTarget::Register { index }) if start <= *index
        );
        clobbers
            || instruction
                .writes
                .iter()
                .any(|write| match (write, target) {
                    (
                        EffectTarget::Register { index: written },
                        EffectTarget::Register { index },
                    ) => written == index,
                    (
                        EffectTarget::RegisterRange { start, end },
                        EffectTarget::Register { index },
                    ) => (start..=end).contains(&index),
                    (
                        EffectTarget::RegisterRangeToTop { start },
                        EffectTarget::Register { index },
                    ) => start <= index,
                    (
                        EffectTarget::Upvalue { index: at, .. },
                        EffectTarget::Upvalue { index, .. },
                    ) => at == index,
                    _ => false,
                })
    }

    /// The question straight from its definition: walk the graph from the closure and look at
    /// every instruction that can still run.
    fn may_run_a_write_after(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        closure_pc: usize,
        target: &EffectTarget,
    ) -> bool {
        let start = &cfg.blocks[closure_pc / 2];
        let mut later: BTreeSet<usize> = start
            .instruction_pcs
            .iter()
            .copied()
            .filter(|&pc| pc > closure_pc)
            .collect();
        let mut seen = BTreeSet::new();
        let mut pending: Vec<_> = start.successors.iter().map(|edge| edge.to_block).collect();
        while let Some(at) = pending.pop() {
            if seen.insert(at) {
                later.extend(&cfg.blocks[at].instruction_pcs);
                pending.extend(cfg.blocks[at].successors.iter().map(|edge| edge.to_block));
            }
        }
        later
            .iter()
            .any(|&pc| instructions[pc].mnemonic != "MOVE" && writes(&instructions[pc], target))
    }

    #[test]
    fn matches_a_walk_of_the_graph_on_random_functions() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let indices = [0, 1, 126, 127, 128, 129, 254, 255];
        let mut answers = [0, 0];
        for _ in 0..400 {
            let count = 1 + next(8);
            let edges: Vec<_> = (0..next(count * 2))
                .map(|_| (next(count), next(count)))
                .collect();
            let mut cfg = ControlFlowGraph::from_adjacency_list(count, &edges);
            for block in &mut cfg.blocks {
                block.instruction_pcs = vec![block.index * 2, block.index * 2 + 1];
            }
            let instructions: Vec<_> = (0..count * 2)
                .map(|pc| {
                    let index = indices[next(indices.len())];
                    let end = indices[next(indices.len())];
                    match next(8) {
                        0 => instruction(pc, "ADD", vec![EffectTarget::Register { index }]),
                        1 => instruction(
                            pc,
                            "LOADNIL",
                            vec![EffectTarget::RegisterRange { start: index, end }],
                        ),
                        2 => instruction(
                            pc,
                            "VARARG",
                            vec![EffectTarget::RegisterRangeToTop { start: index }],
                        ),
                        3 => {
                            let mut call = instruction(pc, "CALL", vec![]);
                            call.operands = vec![TypedOperand::Register { index }];
                            call
                        }
                        4 => instruction(
                            pc,
                            "SETUPVAL",
                            vec![EffectTarget::Upvalue { index, name: None }],
                        ),
                        5 => instruction(pc, "MOVE", vec![EffectTarget::Register { index }]),
                        _ => instruction(pc, "CLOSURE", vec![EffectTarget::Register { index }]),
                    }
                })
                .collect();
            let found = LaterWrites::new(&instructions, &cfg, |i| i.mnemonic == "MOVE");
            for closure in instructions.iter().filter(|i| i.mnemonic == "CLOSURE") {
                for index in indices {
                    let register = may_run_a_write_after(
                        &instructions,
                        &cfg,
                        closure.pc,
                        &EffectTarget::Register { index },
                    );
                    let upvalue = may_run_a_write_after(
                        &instructions,
                        &cfg,
                        closure.pc,
                        &EffectTarget::Upvalue { index, name: None },
                    );
                    assert_eq!(found.may_write_register(closure.pc, index), register);
                    assert_eq!(found.may_write_upvalue(closure.pc, index), upvalue);
                    answers[usize::from(register)] += 1;
                }
            }
        }
        assert!(answers.iter().all(|&count| count > 500), "{answers:?}");
    }
}
