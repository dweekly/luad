//! Which operators, lookups and writes of globals hand a table to a metamethod.

use std::collections::{BTreeSet, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::{changed_in_place, invalidation_start};
use crate::later_writes::IndexSet;
use crate::ControlFlowGraph;

/// The instructions that may have an operand which is a table made in the same function, and
/// that can run a metamethod which gets that table: one of the other operand, or a `__newindex`
/// of the table of globals. The metamethod may change the table.
///
/// This depends on where tables are made and moved, not on what is known of a value, so that
/// learning more of a value never makes the dataflow forget less.
pub(crate) fn handed_tables(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> BTreeSet<usize> {
    let mut found = BTreeSet::new();
    let makes_table = |i: &SemanticInstruction| i.mnemonic == "NEWTABLE";
    if !instructions.iter().any(makes_table) || !instructions.iter().any(can_hand_over) {
        return found;
    }
    let mut before = vec![IndexSet::default(); cfg.blocks.len()];
    let mut queued = vec![true; cfg.blocks.len()];
    let mut queue: VecDeque<usize> = (0..cfg.blocks.len()).collect();
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        let block = &cfg.blocks[index];
        let code = block
            .instruction_pcs
            .iter()
            .filter_map(|&pc| instructions.get(pc));
        let mut tables = before[index];
        for instruction in code {
            if can_hand_over(instruction) && operands(instruction).any(|r| tables.contains(r)) {
                found.insert(instruction.pc);
            }
            step(&mut tables, instruction);
        }
        for edge in &block.successors {
            let joined = before[edge.to_block].union(tables);
            if joined != before[edge.to_block] {
                before[edge.to_block] = joined;
                if !queued[edge.to_block] {
                    queued[edge.to_block] = true;
                    queue.push_back(edge.to_block);
                }
            }
        }
    }
    found
}

fn can_hand_over(instruction: &SemanticInstruction) -> bool {
    matches!(
        instruction.mnemonic.as_str(),
        "GETTABLE"
            | "SELF"
            | "SETGLOBAL"
            | "SETTABUP"
            | "ADD"
            | "SUB"
            | "MUL"
            | "DIV"
            | "MOD"
            | "POW"
            | "IDIV"
            | "BAND"
            | "BOR"
            | "BXOR"
            | "SHL"
            | "SHR"
            | "CONCAT"
            | "EQ"
            | "LT"
            | "LE"
    )
}

/// The registers whose value a metamethod would get besides the table that has it. The first
/// register of a lookup or an operator with a result is where the result goes.
fn operands(instruction: &SemanticInstruction) -> impl Iterator<Item = u8> + '_ {
    let skipped = match instruction.mnemonic.as_str() {
        // The table looked into comes first.
        "GETTABLE" | "SELF" => 2,
        "SETGLOBAL" | "SETTABUP" | "EQ" | "LT" | "LE" => 0,
        _ => 1,
    };
    let joined = match instruction.mnemonic.as_str() {
        "CONCAT" => changed_in_place(instruction),
        _ => None,
    };
    let registers = instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        });
    let joined = joined.into_iter().flat_map(|(first, last)| first..=last);
    registers.skip(skipped).chain(joined)
}

/// Follow which registers may hold a table that the function made.
fn step(tables: &mut IndexSet, instruction: &SemanticInstruction) {
    let registers: Vec<u8> = instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        })
        .take(2)
        .collect();
    let gains = match (instruction.mnemonic.as_str(), &registers[..]) {
        ("NEWTABLE", [to, ..]) => Some(*to),
        ("MOVE" | "TESTSET", [to, from]) if tables.contains(*from) => Some(*to),
        // The object goes to the register after the method.
        ("SELF", [to, from]) if tables.contains(*from) => to.checked_add(1),
        _ => None,
    };
    for write in &instruction.writes {
        match write {
            EffectTarget::Register { index } => tables.remove(*index),
            EffectTarget::RegisterRange { start, end } => {
                (*start..=*end).for_each(|register| tables.remove(register));
            }
            EffectTarget::RegisterRangeToTop { start } => *tables = tables.below(*start),
            _ => {}
        }
    }
    if let Some(start) = invalidation_start(instruction) {
        *tables = tables.below(start);
    }
    if let Some(register) = gains {
        tables.insert(register);
    }
}
