//! Whether a register or upvalue may be written after a closure captures it.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::invalidation_start;
use crate::value_view::{is_close, is_closure_binding};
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
        set
    }

    /// What is left of the writes for a closure that a `CLOSE` of `register` has just passed.
    fn captured_below(self, register: u8) -> Self {
        Self {
            registers: self.registers.below(register),
            upvalues: self.upvalues,
        }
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

/// What a stretch of code may write, seen from a closure made before it.
#[derive(Clone, Copy, Default)]
struct Stretch {
    writes: WriteSet,
    /// The lowest register from which a `CLOSE` in the stretch ends captures.
    closes_from: Option<u8>,
}

impl Stretch {
    /// Put one more instruction in front of the stretch.
    fn prepend(&mut self, instruction: &SemanticInstruction) {
        if let (true, Some(TypedOperand::Register { index })) =
            (is_close(instruction), instruction.operands.first())
        {
            self.writes = self.writes.captured_below(*index);
            let lowest = self.closes_from.map_or(*index, |from| from.min(*index));
            self.closes_from = Some(lowest);
        }
        self.writes = self.writes.union(WriteSet::of(instruction));
    }

    /// The same, when code that may write `after` follows the stretch.
    fn then(self, after: WriteSet) -> WriteSet {
        let after = match self.closes_from {
            Some(from) => after.captured_below(from),
            None => after,
        };
        self.writes.union(after)
    }
}

/// For every `CLOSURE` of one function, what any path from it may write while the closure
/// still shares the function's registers.
///
/// A `CLOSE` gives the closure its own copy of the variables from a register on, so what is
/// written to those registers later belongs to other variables: the next ones in the register,
/// or those of the next pass of a loop.
///
/// Built once per function, so a capture costs a lookup instead of a scan of the function.
pub(crate) struct LaterWrites {
    after_closure: BTreeMap<usize, WriteSet>,
}

impl LaterWrites {
    pub(crate) fn new(instructions: &[SemanticInstruction], cfg: &ControlFlowGraph) -> Self {
        let mut after_closure = BTreeMap::new();
        if !instructions.iter().any(is_closure) {
            return Self { after_closure };
        }
        let runs = |pc: usize| {
            let instruction = instructions.get(pc)?;
            // The words after a `CLOSURE` that name its captures write nothing.
            (!is_closure_binding(instruction)).then_some(instruction)
        };

        let mut in_a_block = vec![false; instructions.len()];
        let mut within: Vec<Stretch> = Vec::with_capacity(cfg.blocks.len());
        for block in &cfg.blocks {
            let mut stretch = Stretch::default();
            for &pc in block.instruction_pcs.iter().rev() {
                if let Some(instruction) = runs(pc) {
                    stretch.prepend(instruction);
                }
                if let Some(placed) = in_a_block.get_mut(pc) {
                    *placed = true;
                }
            }
            within.push(stretch);
        }
        // An instruction outside every block may run at any time as far as the graph can tell.
        let unplaced = (0..instructions.len())
            .filter(|&pc| !in_a_block[pc])
            .filter_map(runs)
            .fold(WriteSet::default(), |set, instruction| {
                set.union(WriteSet::of(instruction))
            });

        let after_block = writes_after_blocks(cfg, &within);
        for block in &cfg.blocks {
            let after = after_block[block.index];
            let mut stretch = Stretch::default();
            for &pc in block.instruction_pcs.iter().rev() {
                if instructions.get(pc).is_some_and(is_closure) {
                    after_closure.insert(pc, stretch.then(after).union(unplaced));
                }
                if let Some(instruction) = runs(pc) {
                    stretch.prepend(instruction);
                }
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
fn writes_after_blocks(cfg: &ControlFlowGraph, within: &[Stretch]) -> Vec<WriteSet> {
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
                set.union(within[edge.to_block].then(after[edge.to_block]))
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
    use luad_core::{Confidence, ImplicitEffect, SourceLocation, TypedOperand};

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
    /// every instruction that can still run, up to a `CLOSE` that ends the capture.
    fn may_run_a_write_after(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        closure_pc: usize,
        target: &EffectTarget,
    ) -> bool {
        let mut seen = BTreeSet::new();
        let mut pending = vec![(closure_pc / 2, closure_pc + 1)];
        while let Some((block, from)) = pending.pop() {
            let block = &cfg.blocks[block];
            let mut closed = false;
            for &pc in block.instruction_pcs.iter().filter(|&&pc| pc >= from) {
                let instruction = &instructions[pc];
                if instruction.mnemonic != "BINDING" && writes(instruction, target) {
                    return true;
                }
                closed = matches!(
                    (instruction.operands.first(), target),
                    (Some(TypedOperand::Register { index: from }), EffectTarget::Register { index })
                        if instruction.mnemonic == "CLOSE" && from <= index
                );
                if closed {
                    break;
                }
            }
            if !closed {
                let next = block.successors.iter().map(|edge| edge.to_block);
                pending.extend(next.filter(|&to| seen.insert(to)).map(|to| (to, 0)));
            }
        }
        false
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
                    match next(10) {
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
                        5 | 6 => {
                            let mut close = instruction(pc, "CLOSE", vec![]);
                            close.operands = vec![TypedOperand::Register { index }];
                            close
                        }
                        7 => {
                            let mut binding =
                                instruction(pc, "BINDING", vec![EffectTarget::Register { index }]);
                            binding.implicit_effects = vec![ImplicitEffect::CompanionPair {
                                companion_pc: pc,
                                companion_role: "closure_binding".to_string(),
                            }];
                            binding
                        }
                        _ => instruction(pc, "CLOSURE", vec![EffectTarget::Register { index }]),
                    }
                })
                .collect();
            let found = LaterWrites::new(&instructions, &cfg);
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
