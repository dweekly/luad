//! Which registers hold a table that nothing else refers to yet.

use std::collections::{BTreeMap, BTreeSet};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::invalidation_start;
use crate::later_writes::IndexSet;
use crate::ControlFlowGraph;

/// Per call, and per write to another table, the registers whose table it can't change.
///
/// `f({a, g(b), c})` builds a list, runs `g`, and only then passes the list on. Until some
/// instruction copies, stores or passes the table, only its own register refers to it.
#[derive(Default)]
pub(crate) struct PrivateTables {
    at: BTreeMap<usize, IndexSet>,
    /// The writes to such a table.
    own_writes: BTreeSet<usize>,
}

impl PrivateTables {
    /// Follows each table within its block. A register that a closure captures anywhere in the
    /// function never counts, because the closure keeps the register, not the value.
    /// `is_capture_descriptor` selects the pseudo-instructions after a `CLOSURE`.
    pub(crate) fn new(
        instructions: &[SemanticInstruction],
        cfg: &ControlFlowGraph,
        is_capture_descriptor: impl Fn(&SemanticInstruction) -> bool,
    ) -> Self {
        let mut captured = IndexSet::default();
        for descriptor in instructions.iter().filter(|i| is_capture_descriptor(i)) {
            for read in &descriptor.reads {
                if let EffectTarget::Register { index } = read {
                    captured = captured.union(IndexSet::range(*index, *index));
                }
            }
        }
        let mut at = BTreeMap::new();
        let mut own_writes = BTreeSet::new();
        for block in &cfg.blocks {
            let mut private = IndexSet::default();
            for instruction in block
                .instruction_pcs
                .iter()
                .filter_map(|&pc| instructions.get(pc))
                .filter(|instruction| !is_capture_descriptor(instruction))
            {
                let mnemonic = instruction.mnemonic.as_str();
                let base = match instruction.operands.first() {
                    Some(TypedOperand::Register { index }) => Some(*index),
                    _ => None,
                };
                let fills = matches!(mnemonic, "SETTABLE" | "SETLIST");
                let filled = base.filter(|&base| fills && private.contains(base));
                let stores_itself = instruction.operands.iter().skip(1).any(|operand| {
                    matches!(operand, TypedOperand::Register { index } if Some(*index) == filled)
                });
                private = without_used(private, instruction);
                if (mnemonic == "CALL" || fills) && private != IndexSet::default() {
                    at.insert(instruction.pc, private);
                }
                if filled.is_some() {
                    own_writes.insert(instruction.pc);
                }
                let kept = match mnemonic {
                    "NEWTABLE" => base.filter(|&base| !captured.contains(base)),
                    _ => filled.filter(|_| !stores_itself),
                };
                if let Some(register) = kept {
                    private = private.union(IndexSet::range(register, register));
                }
            }
        }
        Self { at, own_writes }
    }

    /// The registers whose table the call or write at `pc` can't change.
    pub(crate) fn unchanged_by(&self, pc: usize) -> IndexSet {
        self.at.get(&pc).copied().unwrap_or_default()
    }

    /// Whether the instruction at `pc` writes to a table that only its own register refers to.
    pub(crate) fn is_own_write(&self, pc: usize) -> bool {
        self.own_writes.contains(&pc)
    }
}

/// Leaves out every register that an instruction reads, writes or names.
fn without_used(mut set: IndexSet, instruction: &SemanticInstruction) -> IndexSet {
    if set == IndexSet::default() {
        return set;
    }
    for operand in &instruction.operands {
        if let TypedOperand::Register { index } = operand {
            set = set.without(*index, *index);
        }
    }
    for effect in instruction.reads.iter().chain(&instruction.writes) {
        set = match effect {
            EffectTarget::Register { index } => set.without(*index, *index),
            EffectTarget::RegisterRange { start, end } => set.without(*start, *end),
            EffectTarget::RegisterRangeToTop { start } => set.without(*start, u8::MAX),
            _ => set,
        };
    }
    // A called function may use every register from its own upwards.
    if let Some(start) = invalidation_start(instruction) {
        set = set.without(start, u8::MAX);
    }
    let is_open = instruction.operands.iter().any(|operand| {
        matches!(
            operand,
            TypedOperand::Count {
                is_variable: true,
                ..
            }
        )
    });
    // A list of values up to the stack top starts at or after the first operand.
    match instruction.operands.first() {
        Some(TypedOperand::Register { index }) if is_open => set.without(*index, u8::MAX),
        _ => set,
    }
}
