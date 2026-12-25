//! What may be written to a register after a closure captures it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::{changed_in_place, invalidation_start};
use crate::closure_writes::ClosureWrites;
use crate::value_view::{is_close, is_closure_binding};
use crate::ControlFlowGraph;

/// A set of `u8` register indices.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct IndexSet([u128; 2]);

impl IndexSet {
    pub(crate) const EMPTY: Self = Self([0; 2]);
    pub(crate) const ALL: Self = Self([u128::MAX; 2]);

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

    pub(crate) fn intersection(self, other: Self) -> Self {
        Self([self.0[0] & other.0[0], self.0[1] & other.0[1]])
    }

    pub(crate) fn complement(self) -> Self {
        Self([!self.0[0], !self.0[1]])
    }
}

/// The registers that an instruction writes. A `CLOSURE` counts as writing what running the
/// closure may assign to.
fn registers_written(instruction: &SemanticInstruction, closures: &ClosureWrites) -> IndexSet {
    let ranges = instruction.writes.iter().filter_map(|write| match write {
        EffectTarget::Register { index } => Some((*index, *index)),
        EffectTarget::RegisterRange { start, end } => Some((*start, *end)),
        EffectTarget::RegisterRangeToTop { start } => Some((*start, u8::MAX)),
        _ => None,
    });
    let cleared = invalidation_start(instruction).map(|start| (start, u8::MAX));
    let changed = changed_in_place(instruction);
    ranges.chain(cleared).chain(changed).fold(
        closures.registers_written_by(instruction.pc),
        |set, (start, end)| set.union(IndexSet::range(start, end)),
    )
}

/// What a stretch of code may write, seen from a closure made before it.
#[derive(Clone, Copy, Default)]
struct Stretch {
    writes: IndexSet,
    /// The lowest register from which a `CLOSE` in the stretch ends captures.
    closes_from: Option<u8>,
}

impl Stretch {
    /// Put one more instruction in front of the stretch.
    fn prepend(&mut self, instruction: &SemanticInstruction, closures: &ClosureWrites) {
        if let (true, Some(TypedOperand::Register { index })) =
            (is_close(instruction), instruction.operands.first())
        {
            self.writes = self.writes.below(*index);
            let lowest = self.closes_from.map_or(*index, |from| from.min(*index));
            self.closes_from = Some(lowest);
        }
        self.writes = self.writes.union(registers_written(instruction, closures));
    }

    /// The same, when code that may write `after` follows the stretch.
    fn then(self, after: IndexSet) -> IndexSet {
        let after = match self.closes_from {
            Some(from) => after.below(from),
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
    after_closure: BTreeMap<usize, IndexSet>,
}

impl LaterWrites {
    pub(crate) fn new(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        closures: &ClosureWrites,
    ) -> Self {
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
                    stretch.prepend(instruction, closures);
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
            .fold(IndexSet::default(), |set, instruction| {
                set.union(registers_written(instruction, closures))
            });

        let after_block = after_blocks(cfg, |to, after: IndexSet| within[to].then(after));
        for block in &cfg.blocks {
            let after = after_block[block.index];
            let mut stretch = Stretch::default();
            for &pc in block.instruction_pcs.iter().rev() {
                if instructions.get(pc).is_some_and(is_closure) {
                    after_closure.insert(pc, stretch.then(after).union(unplaced));
                }
                if let Some(instruction) = runs(pc) {
                    stretch.prepend(instruction, closures);
                }
            }
        }
        Self { after_closure }
    }

    /// True as well for a `CLOSURE` that is in no block, because nothing is known about it.
    pub(crate) fn may_write_register(&self, closure_pc: usize, index: u8) -> bool {
        self.after_closure
            .get(&closure_pc)
            .is_none_or(|set| set.contains(index))
    }
}

/// The instructions that write one register after a point in the code, as far as they matter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Writers {
    #[default]
    None,
    One(usize),
    Several,
}

impl Writers {
    fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::None, set) | (set, Self::None) => set,
            (Self::One(left), Self::One(right)) if left == right => self,
            _ => Self::Several,
        }
    }
}

/// What one instruction does to the registers that closures share.
#[derive(Clone, Copy, Default)]
struct Effect {
    writes: IndexSet,
    /// What running the closure that the instruction makes may assign to.
    closure_writes: IndexSet,
    closes_from: Option<u8>,
}

impl Effect {
    fn of(instruction: &SemanticInstruction, closures: &ClosureWrites) -> Self {
        // The words after a `CLOSURE` that name its captures do nothing.
        if is_closure_binding(instruction) {
            return Self::default();
        }
        Self {
            writes: registers_written(instruction, closures),
            closure_writes: closures.registers_written_by(instruction.pc),
            closes_from: match instruction.operands.first() {
                Some(TypedOperand::Register { index }) if is_close(instruction) => Some(*index),
                _ => None,
            },
        }
    }
}

/// What a stretch of code does to one register, seen from a closure made before it.
#[derive(Clone, Copy, Default)]
struct RegisterStretch {
    writers: Writers,
    /// Whether a `CLOSE` in the stretch ends captures of the register.
    closes: bool,
}

impl RegisterStretch {
    fn prepend(&mut self, pc: usize, effect: &Effect, register: u8) {
        if effect.closes_from.is_some_and(|from| from <= register) {
            *self = Self {
                writers: Writers::None,
                closes: true,
            };
        }
        if effect.closure_writes.contains(register) {
            self.writers = Writers::Several;
        } else if effect.writes.contains(register) {
            self.writers = self.writers.union(Writers::One(pc));
        }
    }

    fn then(self, after: Writers) -> Writers {
        if self.closes {
            self.writers
        } else {
            self.writers.union(after)
        }
    }
}

/// For each of these closures and registers, what any path from the closure writes to the
/// register while the closure still shares it. [`LaterWrites`] says whether anything does.
pub(crate) fn later_writers(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    closures: &ClosureWrites,
    captures: &BTreeSet<(usize, u8)>,
) -> BTreeMap<(usize, u8), Writers> {
    let mut asked: BTreeMap<u8, BTreeSet<usize>> = BTreeMap::new();
    for &(closure, register) in captures {
        asked.entry(register).or_default().insert(closure);
    }
    let mut found = BTreeMap::new();
    if asked.is_empty() {
        return found;
    }
    let effects: Vec<_> = instructions
        .iter()
        .map(|instruction| Effect::of(instruction, closures))
        .collect();
    let mut unplaced = vec![true; instructions.len()];
    for &pc in cfg.blocks.iter().flat_map(|block| &block.instruction_pcs) {
        if let Some(unplaced) = unplaced.get_mut(pc) {
            *unplaced = false;
        }
    }
    // Where an instruction outside every block runs, and with what, is not known.
    let written_anywhere = effects
        .iter()
        .zip(&unplaced)
        .filter(|(_, unplaced)| **unplaced)
        .fold(IndexSet::default(), |set, (effect, _)| {
            set.union(effect.writes)
        });

    for (register, asked) in asked {
        let prepend = |mut stretch: RegisterStretch, pc: usize| {
            if let Some(effect) = effects.get(pc) {
                stretch.prepend(pc, effect, register);
            }
            stretch
        };
        let within: Vec<_> = cfg
            .blocks
            .iter()
            .map(|block| {
                let pcs = block.instruction_pcs.iter().rev();
                pcs.fold(RegisterStretch::default(), |stretch, &pc| {
                    prepend(stretch, pc)
                })
            })
            .collect();
        let after_block = after_blocks(cfg, |to, after: Writers| within[to].then(after));
        for block in &cfg.blocks {
            let mut stretch = RegisterStretch::default();
            for &pc in block.instruction_pcs.iter().rev() {
                if asked.contains(&pc) {
                    let writers = if written_anywhere.contains(register) {
                        Writers::Several
                    } else {
                        stretch.then(after_block[block.index])
                    };
                    found.insert((pc, register), writers);
                }
                stretch = prepend(stretch, pc);
            }
        }
    }
    found
}

fn is_closure(instruction: &SemanticInstruction) -> bool {
    instruction.mnemonic == "CLOSURE"
}

/// What a set of writes becomes as it is joined with another.
trait Join: Copy + Default + PartialEq {
    fn join(self, other: Self) -> Self;
}

impl Join for IndexSet {
    fn join(self, other: Self) -> Self {
        self.union(other)
    }
}

impl Join for Writers {
    fn join(self, other: Self) -> Self {
        self.union(other)
    }
}

/// What the blocks reachable from each block's successors write. A block in a loop reaches
/// itself. `through` puts a block in front of what is written after it.
fn after_blocks<T: Join>(cfg: &ControlFlowGraph, through: impl Fn(usize, T) -> T) -> Vec<T> {
    let mut after = vec![T::default(); cfg.blocks.len()];
    let mut queued = vec![true; cfg.blocks.len()];
    let mut queue: VecDeque<usize> = (0..cfg.blocks.len()).rev().collect();
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        let block = &cfg.blocks[index];
        let set = block.successors.iter().fold(T::default(), |set, edge| {
            set.join(through(edge.to_block, after[edge.to_block]))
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
    fn writes_that_may_run_after(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        closure_pc: usize,
        target: &EffectTarget,
    ) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut pending = vec![(closure_pc / 2, closure_pc + 1)];
        while let Some((block, from)) = pending.pop() {
            let block = &cfg.blocks[block];
            let mut closed = false;
            for &pc in block.instruction_pcs.iter().filter(|&&pc| pc >= from) {
                let instruction = &instructions[pc];
                if instruction.mnemonic != "BINDING" && writes(instruction, target) {
                    found.insert(pc);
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
        found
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
        let mut answers = [0, 0, 0];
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
            let found = LaterWrites::new(&instructions, &cfg, &ClosureWrites::default());
            let closures: Vec<_> = instructions
                .iter()
                .filter(|instruction| is_closure(instruction))
                .map(|closure| closure.pc)
                .collect();
            let asked = closures
                .iter()
                .flat_map(|&pc| indices.map(|index| (pc, index)))
                .collect();
            let none = ClosureWrites::default();
            let writers = later_writers(&instructions, &cfg, &none, &asked);
            for (closure, index) in asked {
                let expected = writes_that_may_run_after(
                    &instructions,
                    &cfg,
                    closure,
                    &EffectTarget::Register { index },
                );
                let writer = match expected.first() {
                    None => Writers::None,
                    Some(pc) if expected.len() == 1 => Writers::One(*pc),
                    Some(_) => Writers::Several,
                };
                assert_eq!(writers[&(closure, index)], writer);
                assert_eq!(
                    found.may_write_register(closure, index),
                    !expected.is_empty()
                );
                answers[expected.len().min(2)] += 1;
            }
        }
        assert!(answers.iter().all(|&count| count > 500), "{answers:?}");
    }
}
