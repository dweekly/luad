//! Which local variables a call may use or change through a closure that captured them.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, ProtoPath, SemanticInstruction, TypedOperand};

use crate::call_frame::invalidation_start;
use crate::later_writes::IndexSet;
use crate::private_tables::PrivateTables;
use crate::ControlFlowGraph;

/// For every call of one function, the registers that a closure existing by then captured.
///
/// A closure keeps the register it captured until a `CLOSE` of that register. Until then any
/// call may run the closure, whatever the call names, because the closure may have been stored
/// or passed on. Closures run by a metamethod are not modeled.
#[derive(Default)]
pub(crate) struct ClosureWrites {
    /// Before each call, and before each `CLOSE`.
    before: BTreeMap<usize, CapturedRegisters>,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct CapturedRegisters {
    all: IndexSet,
    /// Those that a closure assigns to.
    written: IndexSet,
}

impl CapturedRegisters {
    fn union(self, other: Self) -> Self {
        Self {
            all: self.all.union(other.all),
            written: self.written.union(other.written),
        }
    }

    fn below(self, end: u8) -> Self {
        Self {
            all: self.all.below(end),
            written: self.written.below(end),
        }
    }
}

/// What is known of the variables one function shares with others.
pub(crate) struct Captures<'a, T> {
    /// The value of each upvalue of the function.
    pub(crate) upvalues: &'a BTreeMap<u8, T>,
    /// The function's own variables that its calls may change.
    pub(crate) closure_writes: &'a ClosureWrites,
    /// Tables of the function that its calls cannot reach. The callee analysis leaves it empty,
    /// because it does not follow tables.
    pub(crate) private_tables: &'a PrivateTables,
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
    /// `assigns_slot` the upvalues of a nested function that running it may change.
    pub(crate) fn new(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        is_capture_descriptor: impl Fn(&SemanticInstruction) -> bool,
        assigns_slot: impl Fn(&ProtoPath, u8) -> bool,
    ) -> Self {
        let mut captured = BTreeMap::new();
        for closure in instructions.iter().filter(|i| i.mnemonic == "CLOSURE") {
            let child = closure.operands.iter().find_map(|operand| match operand {
                TypedOperand::Prototype { path, .. } => Some(path),
                _ => None,
            });
            let set = instructions
                .iter()
                .skip(closure.pc + 1)
                .take_while(|descriptor| is_capture_descriptor(descriptor))
                .zip(0..=u8::MAX)
                .filter_map(|(descriptor, slot)| match descriptor.reads.first() {
                    Some(EffectTarget::Register { index }) => {
                        let register = IndexSet::range(*index, *index);
                        let writes = child.is_none_or(|child| assigns_slot(child, slot));
                        Some(CapturedRegisters {
                            all: register,
                            written: if writes {
                                register
                            } else {
                                IndexSet::default()
                            },
                        })
                    }
                    _ => None,
                })
                .fold(CapturedRegisters::default(), CapturedRegisters::union);
            if set != CapturedRegisters::default() {
                captured.insert(closure.pc, set);
            }
        }
        if captured.is_empty() {
            return Self::default();
        }
        let step = |set: CapturedRegisters, pc: usize| {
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
        let mut before = vec![CapturedRegisters::default(); cfg.blocks.len()];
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
        let mut before_instruction = BTreeMap::new();
        for block in &cfg.blocks {
            let mut set = before[block.index];
            for &pc in &block.instruction_pcs {
                let asked = instructions.get(pc).is_some_and(|instruction| {
                    instruction.mnemonic == "CLOSE" || invalidation_start(instruction).is_some()
                });
                if asked && set != CapturedRegisters::default() {
                    before_instruction.insert(pc, set);
                }
                set = step(set, pc);
            }
        }
        Self {
            before: before_instruction,
        }
    }

    /// The registers whose value from before the call at `pc` may be gone after it.
    pub(crate) fn registers_changed_by(&self, pc: usize) -> IndexSet {
        self.captured_at(pc).written
    }

    /// The registers that a closure can read which exists at the call or `CLOSE` at `pc`. The
    /// call can reach a table in one of them. After the `CLOSE`, the closure keeps the table.
    pub(crate) fn registers_captured_at(&self, pc: usize) -> IndexSet {
        self.captured_at(pc).all
    }

    fn captured_at(&self, pc: usize) -> CapturedRegisters {
        self.before.get(&pc).copied().unwrap_or_default()
    }
}
