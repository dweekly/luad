//! Which operators, lookups and writes hand a table to a metamethod.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::{changed_in_place, invalidation_start};
use crate::later_writes::IndexSet;
use crate::value_view::captured_variables;
use crate::ControlFlowGraph;

/// What an instruction hands to a metamethod.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Handed {
    /// A table that only this operand refers to.
    OnlyCopy,
    /// A table that a register or another table may still hold.
    Shared,
}

/// What a function's registers may hold, whichever way the code came.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Held {
    /// Registers with a table that the function made.
    tables: IndexSet,
    /// Those whose table may also be somewhere else.
    shared: IndexSet,
    /// Whether another table or another function got one of the tables, so that reading a field
    /// or an upvalue can return it.
    is_stored: bool,
}

impl Held {
    fn union(self, other: Self) -> Self {
        Self {
            tables: self.tables.union(other.tables),
            shared: self.shared.union(other.shared),
            is_stored: self.is_stored || other.is_stored,
        }
    }

    fn below(self, end: u8) -> Self {
        Self {
            tables: self.tables.below(end),
            shared: self.shared.below(end),
            ..self
        }
    }

    fn remove(&mut self, register: u8) {
        self.tables.remove(register);
        self.shared.remove(register);
    }

    fn insert_shared(&mut self, register: u8) {
        self.tables.insert(register);
        self.shared.insert(register);
    }
}

/// The instructions that may have an operand which is a table made in the same function, and
/// that can run a metamethod which gets that table: one of another operand, or a `__newindex`
/// of the table of globals. The metamethod may change the table.
///
/// This depends on where tables are made and moved, not on what is known of a value, so that
/// learning more of a value never makes the dataflow forget less.
pub(crate) fn handed_tables(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<usize, Handed> {
    let mut found = BTreeMap::new();
    let makes_table = |i: &SemanticInstruction| i.mnemonic == "NEWTABLE";
    if !instructions.iter().any(makes_table) || !instructions.iter().any(can_hand_over) {
        return found;
    }
    let mut before = vec![Held::default(); cfg.blocks.len()];
    let mut queued = vec![true; cfg.blocks.len()];
    let mut queue: VecDeque<usize> = (0..cfg.blocks.len()).collect();
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        let block = &cfg.blocks[index];
        let mut held = before[index];
        for instruction in block
            .instruction_pcs
            .iter()
            .filter_map(|&pc| instructions.get(pc))
        {
            if let Some(handed) = hands_over(instruction, &held) {
                let known = found.entry(instruction.pc).or_insert(handed);
                *known = handed.max(*known);
            }
            step(&mut held, instruction, instructions);
        }
        for edge in &block.successors {
            let joined = before[edge.to_block].union(held);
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

fn hands_over(instruction: &SemanticInstruction, held: &Held) -> Option<Handed> {
    if !can_hand_over(instruction) {
        return None;
    }
    if instruction.mnemonic == "SETTABLE" {
        // Nothing else had this table, so it has no metatable.
        let is_plain = |r| held.tables.contains(r) && !held.shared.contains(r);
        if registers(instruction).next().is_some_and(is_plain) {
            return None;
        }
    }
    operands(instruction)
        .filter(|register| held.tables.contains(*register))
        .map(|register| {
            if held.shared.contains(register) {
                Handed::Shared
            } else {
                Handed::OnlyCopy
            }
        })
        .max()
}

fn can_hand_over(instruction: &SemanticInstruction) -> bool {
    matches!(
        instruction.mnemonic.as_str(),
        "GETTABLE"
            | "SELF"
            | "SETTABLE"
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
    let joined = joined.into_iter().flat_map(|(first, last)| first..=last);
    registers(instruction).skip(skipped).chain(joined)
}

fn registers(instruction: &SemanticInstruction) -> impl Iterator<Item = u8> + '_ {
    let operands = instruction.operands.iter();
    operands.filter_map(|operand| match operand {
        TypedOperand::Register { index } => Some(*index),
        _ => None,
    })
}

/// Follow what the registers may hold.
fn step(held: &mut Held, instruction: &SemanticInstruction, code: &[SemanticInstruction]) {
    let name = instruction.mnemonic.as_str();
    let mut named = registers(instruction);
    let (first, second) = (named.next(), named.next());
    let tables = held.tables;
    let copied = second.filter(|r| tables.contains(*r));
    let gained = match name {
        "MOVE" | "TESTSET" if copied.is_some() => first,
        // The object goes to the register after the method.
        "SELF" if copied.is_some() => first.and_then(|to| to.checked_add(1)),
        "GETTABLE" | "GETUPVAL" if held.is_stored => first,
        _ => None,
    };
    if matches!(name, "MOVE" | "TESTSET" | "SELF") {
        copied.into_iter().for_each(|r| held.shared.insert(r));
    }
    let stored = match name {
        "SETTABLE" => operands(instruction).fold(IndexSet::default(), |mut set, r| {
            set.insert(r);
            set
        }),
        "SETUPVAL" => first.map_or_else(IndexSet::default, |r| IndexSet::range(r, r)),
        "SETLIST" => {
            let mut entries = IndexSet::default();
            for read in &instruction.reads {
                entries = entries.union(match read {
                    EffectTarget::Register { index } => IndexSet::range(*index, *index),
                    EffectTarget::RegisterRange { start, end } => IndexSet::range(*start, *end),
                    EffectTarget::RegisterRangeToTop { start } => IndexSet::range(*start, u8::MAX),
                    _ => IndexSet::default(),
                });
            }
            first.into_iter().for_each(|table| entries.remove(table));
            entries
        }
        "CLOSURE" => {
            let mut captured = IndexSet::default();
            for variable in captured_variables(code, instruction.pc) {
                if let EffectTarget::Register { index } = variable.variable {
                    captured.insert(*index);
                }
            }
            captured
        }
        _ => IndexSet::default(),
    };
    for register in stored.iter().filter(|r| tables.contains(*r)) {
        held.shared.insert(register);
        held.is_stored = true;
    }
    // `TESTSET` may leave what the register held.
    if name != "TESTSET" {
        for write in &instruction.writes {
            match write {
                EffectTarget::Register { index } => held.remove(*index),
                EffectTarget::RegisterRange { start, end } => {
                    (*start..=*end).for_each(|register| held.remove(register));
                }
                EffectTarget::RegisterRangeToTop { start } => *held = held.below(*start),
                _ => {}
            }
        }
    }
    if let Some(start) = invalidation_start(instruction) {
        *held = held.below(start);
    }
    if let (Some(register), "NEWTABLE") = (first, name) {
        held.tables.insert(register);
    }
    gained.into_iter().for_each(|r| held.insert_shared(r));
}
