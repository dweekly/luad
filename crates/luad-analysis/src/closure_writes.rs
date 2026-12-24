//! Which local variables a call may use or change through a closure that captured them.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::invalidation_start;
use crate::later_writes::IndexSet;
use crate::ControlFlowGraph;

/// For every call of one function, the registers that a closure existing by then captured.
///
/// A closure keeps the register it captured until a `CLOSE` of that register. Until then any
/// call may run the closure, whatever the call names, because the closure may have been stored
/// or passed on. Closures run by a metamethod are not modeled.
#[derive(Default)]
pub(crate) struct ClosureWrites {
    at_call: BTreeMap<usize, IndexSet>,
    /// The registers that some closure writes.
    written: IndexSet,
}

/// What is known of the variables one function shares with others.
pub(crate) struct Captures<'a, T> {
    /// The value of each upvalue of the function.
    pub(crate) upvalues: &'a BTreeMap<u8, T>,
    /// The function's own variables that its calls may change.
    pub(crate) closure_writes: &'a ClosureWrites,
    /// Whether a limit stopped the search for the closures that change variables.
    pub(crate) limited: bool,
}

// Derived, these would ask that `T` can be copied as well.
impl<T> Clone for Captures<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Captures<'_, T> {}

impl ClosureWrites {
    /// `is_capture_descriptor` selects the pseudo-instructions after a `CLOSURE`, and
    /// `may_be_changed` the registers that some closure of this function writes.
    pub(crate) fn new(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        is_capture_descriptor: impl Fn(&SemanticInstruction) -> bool,
        may_be_changed: impl Fn(u8) -> bool,
    ) -> Self {
        let mut captured = BTreeMap::new();
        for closure in instructions.iter().filter(|i| i.mnemonic == "CLOSURE") {
            let set = instructions
                .iter()
                .skip(closure.pc + 1)
                .take_while(|descriptor| is_capture_descriptor(descriptor))
                .filter_map(|descriptor| match descriptor.reads.first() {
                    Some(EffectTarget::Register { index }) => Some(IndexSet::range(*index, *index)),
                    _ => None,
                })
                .fold(IndexSet::default(), IndexSet::union);
            if set != IndexSet::default() {
                captured.insert(closure.pc, set);
            }
        }
        if captured.is_empty() {
            return Self::default();
        }
        let mut at_call = BTreeMap::new();
        let written = captured
            .values()
            .copied()
            .fold(IndexSet::default(), IndexSet::union)
            .iter()
            .filter(|index| may_be_changed(*index))
            .map(|index| IndexSet::range(index, index))
            .fold(IndexSet::default(), IndexSet::union);

        let step = |set: IndexSet, pc: usize| {
            if let Some(added) = captured.get(&pc) {
                return set.union(*added);
            }
            match instructions
                .get(pc)
                .map(|i| (i.mnemonic.as_str(), i.operands.first()))
            {
                Some(("CLOSE", Some(TypedOperand::Register { index }))) => set.below(*index),
                _ => set,
            }
        };
        let mut before = vec![IndexSet::default(); cfg.blocks.len()];
        let mut queued = vec![true; cfg.blocks.len()];
        let mut queue: VecDeque<usize> = (0..cfg.blocks.len()).collect();
        while let Some(index) = queue.pop_front() {
            queued[index] = false;
            let block = &cfg.blocks[index];
            let after = block
                .instruction_pcs
                .iter()
                .fold(before[index], |set, &pc| step(set, pc));
            for edge in &block.successors {
                let joined = before[edge.to_block].union(after);
                if joined != before[edge.to_block] {
                    before[edge.to_block] = joined;
                    if !queued[edge.to_block] {
                        queued[edge.to_block] = true;
                        queue.push_back(edge.to_block);
                    }
                }
            }
        }
        for block in &cfg.blocks {
            let mut set = before[block.index];
            for &pc in &block.instruction_pcs {
                let calls = instructions
                    .get(pc)
                    .is_some_and(|instruction| invalidation_start(instruction).is_some());
                if calls && set != IndexSet::default() {
                    at_call.insert(pc, set);
                }
                set = step(set, pc);
            }
        }
        Self { at_call, written }
    }

    /// The registers whose value from before the call at `pc` may be gone after it.
    pub(crate) fn registers_changed_by(&self, pc: usize) -> IndexSet {
        self.registers_captured_at(pc).intersection(self.written)
    }

    /// The registers that a closure existing at the call at `pc` can read, so that the call can
    /// reach a table in one of them.
    pub(crate) fn registers_captured_at(&self, pc: usize) -> IndexSet {
        self.at_call.get(&pc).copied().unwrap_or_default()
    }
}
