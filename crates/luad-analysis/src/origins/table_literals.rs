//! The fields of tables that a block builds and passes to its calls.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use luad_core::{EffectTarget, SemanticInstruction, StableId, TypedOperand};

use super::{
    any_part, bounded_expression, contains_table, count_operands, expression_operand,
    expression_size, first_cutoff, forget_tables, is_table, number_key, origin_from_flow,
    origin_literal, proto_from_instruction, register_operand, unknown, ArgumentBudget, FlowValue,
    OriginExpression, OriginExpressionKind, OriginLiteral, OriginUnknownReason, TableLiteralField,
    MAX_EXPRESSION_DEPTH, MAX_EXPRESSION_NODES,
};
use crate::call_frame::runs_functions_from;
use crate::closure_writes::ClosureWrites;
use crate::later_writes::IndexSet;
use crate::value_view::{captured_variables, immediate_constant, is_close};

/// Instructions after which a table may have more fields than were followed.
const MAX_TABLE_SCAN_STEPS: usize = 64;
const MAX_TABLE_FIELDS: usize = 64;

/// What a `SETTABLE` takes from registers. Constants are in the instruction itself.
#[derive(Default)]
pub(super) struct StoredField {
    /// The key, if it is known to be one literal.
    pub(super) key: Option<OriginLiteral>,
    pub(super) value: Option<FlowValue>,
}

/// The tables that one block created, followed from instruction to instruction.
pub(super) struct BlockTables<'a> {
    pcs: &'a [usize],
    instructions: &'a [SemanticInstruction],
    closure_writes: &'a ClosureWrites,
    /// How many of `pcs` came before the current one.
    position: usize,
    /// For each register that holds a table of this block, the position of its `NEWTABLE`.
    created_at: BTreeMap<u8, usize>,
    /// What each `SETTABLE` so far took from registers.
    stored: BTreeMap<usize, StoredField>,
    /// The tables asked for so far, by the position of their `NEWTABLE`. Each goes on from
    /// where the last question about it stopped.
    scans: BTreeMap<usize, TableScan>,
}

impl<'a> BlockTables<'a> {
    pub(super) fn new(
        block: &'a crate::BasicBlock,
        instructions: &'a [SemanticInstruction],
        closure_writes: &'a ClosureWrites,
    ) -> Self {
        Self {
            pcs: &block.instruction_pcs,
            instructions,
            closure_writes,
            position: 0,
            created_at: BTreeMap::new(),
            stored: BTreeMap::new(),
            scans: BTreeMap::new(),
        }
    }

    /// Go past the current instruction, which stores `stored` if it is a `SETTABLE`.
    pub(super) fn pass(&mut self, inst: &SemanticInstruction, stored: Option<StoredField>) {
        if let Some(stored) = stored {
            self.stored.insert(inst.pc, stored);
        }
        let destination = register_operand(inst, 0);
        let table = match inst.mnemonic.as_str() {
            "NEWTABLE" => Some(self.position),
            "MOVE" => {
                register_operand(inst, 1).and_then(|source| self.created_at.get(&source).copied())
            }
            _ => None,
        };
        for target in &inst.writes {
            match target {
                EffectTarget::Register { index } => {
                    self.created_at.remove(index);
                }
                EffectTarget::RegisterRange { start, end } => self
                    .created_at
                    .retain(|register, _| !(*start..=*end).contains(register)),
                EffectTarget::RegisterRangeToTop { start } => {
                    self.created_at.retain(|register, _| register < start);
                }
                _ => {}
            }
        }
        if let Some(start) = runs_functions_from(inst) {
            let changed = self.closure_writes.registers_changed_by(inst.pc);
            self.created_at
                .retain(|register, _| *register < start && !changed.contains(*register));
        }
        if let (Some(destination), Some(table)) = (destination, table) {
            self.created_at.insert(destination, table);
        }
        // Nothing can ask about a table that no register holds.
        if !self.scans.is_empty() {
            let held: BTreeSet<usize> = self.created_at.values().copied().collect();
            self.scans.retain(|table, _| held.contains(table));
        }
        self.position += 1;
    }

    /// Describe the table in `register` at the current instruction by the fields that the block
    /// stored in it, if the block created one there.
    pub(super) fn describe(
        &mut self,
        register: u8,
        budget: &ArgumentBudget,
    ) -> Option<OriginExpression> {
        let created_at = *self.created_at.get(&register)?;
        let created = self.instructions.get(*self.pcs.get(created_at)?)?;
        let scan = self
            .scans
            .entry(created_at)
            .or_insert_with(|| TableScan::new(created_at + 1, register_operand(created, 0)));
        while scan.next < self.position {
            if !budget.look_back_one() {
                let here = self.pcs.get(self.position);
                let here = here.and_then(|&pc| self.instructions.get(pc));
                return Some(unknown(
                    OriginUnknownReason::AnalysisLimit,
                    here.map(|inst| inst.id.clone()),
                ));
            }
            if let Some(inst) = self
                .pcs
                .get(scan.next)
                .and_then(|&pc| self.instructions.get(pc))
            {
                if !scan.lost {
                    scan.pass(
                        inst,
                        self.instructions,
                        &self.stored,
                        self.closure_writes,
                        &created.id,
                    );
                }
            }
            scan.next += 1;
        }
        scan.describe(register, self.position - created_at - 1, created)
    }
}

/// What is known of one table after the instructions followed so far.
struct TableScan {
    /// The position in the block to go on from.
    next: usize,
    /// Whether nothing can be said of the table from here on.
    lost: bool,
    /// Whether some field could not be described.
    incomplete: bool,
    /// The last point at which something outside this prototype may have changed the table: a
    /// call that can reach it, or a store to a global or an upvalue. A field written before
    /// that point is not a fact at a later call, because the holder may have written to the
    /// same key, so only fields written after it survive. This is tracked apart from
    /// `incomplete`, which means a field could not be reconstructed: a consumer reading
    /// fields alongside `incomplete` reasonably takes the fields it was given as known and
    /// only the absent ones as missing, so a possibly-overwritten value must not be one of
    /// the fields it was given.
    last_escape_pc: Option<usize>,
    /// Whether something other than a register refers to the table: another table, a closure,
    /// a global, an upvalue or a callee. From then on, any call may change it.
    reachable_elsewhere: bool,
    /// Registers that hold the table.
    aliases: IndexSet,
    /// Registers that got their value from outside after that, so they may refer to the table.
    possible_aliases: IndexSet,
    /// Where the table in a register was created, for tables newer than this one.
    newer_tables: BTreeMap<u8, usize>,
    fields: BTreeMap<OriginLiteral, FollowedField>,
    /// Fields that hold a table, in the order of the writes.
    nested: Vec<(OriginLiteral, usize)>,
    /// By value, the number that each numeric key was last written as.
    number_keys: BTreeMap<u64, OriginLiteral>,
    seen_settable: bool,
}

/// One field of a followed table. The value is shared with the register that it came from.
struct FollowedField {
    key_id: Option<StableId>,
    value: Arc<OriginExpression>,
    /// The instruction that wrote it.
    pc: usize,
    written_by: StableId,
}

impl TableScan {
    fn new(next: usize, register: Option<u8>) -> Self {
        Self {
            next,
            lost: false,
            incomplete: false,
            last_escape_pc: None,
            reachable_elsewhere: false,
            aliases: register.map_or_else(IndexSet::default, |r| IndexSet::range(r, r)),
            possible_aliases: IndexSet::default(),
            newer_tables: BTreeMap::new(),
            fields: BTreeMap::new(),
            nested: Vec::new(),
            number_keys: BTreeMap::new(),
            seen_settable: false,
        }
    }

    fn pass(
        &mut self,
        inst: &SemanticInstruction,
        instructions: &[SemanticInstruction],
        stored: &BTreeMap<usize, StoredField>,
        closure_writes: &ClosureWrites,
        created: &StableId,
    ) {
        let pc = inst.pc;
        if inst.mnemonic == "CLOSURE" && !self.reachable_elsewhere {
            self.reachable_elsewhere =
                captured_variables(instructions, pc).any(|captured| match captured.variable {
                    EffectTarget::Register { index } => self.aliases.contains(*index),
                    _ => false,
                });
        }

        if inst.mnemonic == "SETLIST" {
            if let Some(dest) = register_operand(inst, 0) {
                if self.aliases.contains(dest) {
                    self.lost = true;
                    return;
                }
                let (count, variable) = count_operands(inst).first().copied().unwrap_or((0, true));
                let stored = usize::from(dest) + 1..usize::from(dest) + 1 + count;
                if self
                    .aliases
                    .iter()
                    .any(|r| r > dest && (variable || stored.contains(&usize::from(r))))
                {
                    self.reachable_elsewhere = true;
                    self.incomplete = true;
                }
            }
        }

        // A write to another table changes this one if they are the same after all, and may
        // change a table that a field holds.
        if matches!(inst.mnemonic.as_str(), "SETTABLE" | "SETLIST") {
            if let Some(dest) = register_operand(inst, 0).filter(|&r| !self.aliases.contains(r)) {
                if self.possible_aliases.contains(dest) {
                    self.last_escape_pc = Some(pc);
                }
                let created = self.newer_tables.get(&dest).copied();
                self.nested.retain(|(key, stored_pc)| {
                    if created.is_some_and(|created| created > *stored_pc) {
                        return true;
                    }
                    forget_nested_table(&mut self.fields, key, inst);
                    false
                });
            }
        }

        if inst.mnemonic == "SETTABLE" {
            if let Some(dest) = register_operand(inst, 0) {
                if self.aliases.contains(dest) {
                    self.seen_settable = true;
                    let from_registers = stored.get(&pc);
                    let key = match inst.operands.get(1) {
                        Some(TypedOperand::Constant { index, value }) => {
                            let proto = proto_from_instruction(&inst.id);
                            Some((
                                origin_literal(value),
                                Some(StableId::constant(proto, *index)),
                            ))
                        }
                        Some(operand) if immediate_constant(operand).is_some() => {
                            immediate_constant(operand).map(|value| (origin_literal(&value), None))
                        }
                        // The compiler loads a key into a register when the function has more
                        // constants than an instruction can name.
                        _ => from_registers
                            .and_then(|field| field.key.clone())
                            .map(|key| (Some(key), None)),
                    };
                    match key {
                        Some((key, key_id)) => {
                            if let Some(key) = key {
                                if let Some(number) = number_key(&key) {
                                    let held = self.number_keys.insert(number, key.clone());
                                    if let Some(held) = held.filter(|held| *held != key) {
                                        self.fields.remove(&held);
                                        self.nested.retain(|(key, _)| *key != held);
                                        self.incomplete = true;
                                    }
                                }
                                let stored = match from_registers.and_then(|f| f.value.as_ref()) {
                                    Some(value) => Some(shared_origin(value)),
                                    None => expression_operand(inst, 2, &[]).map(Arc::new),
                                };
                                let stored = stored.map(|value| match inst.operands.get(2) {
                                    // The table itself, whose contents are still changing.
                                    Some(TypedOperand::Register { index })
                                        if self.aliases.contains(*index) =>
                                    {
                                        Arc::new(unknown(
                                            OriginUnknownReason::UnsupportedValue,
                                            [inst.id.clone()],
                                        ))
                                    }
                                    _ => value,
                                });
                                if let Some(mut val_expr) = stored {
                                    // The value may hold this table, which this write changes.
                                    let is_this = |value: &OriginExpression| {
                                        is_table(value) && value.evidence.contains(created)
                                    };
                                    if any_part(&val_expr, &is_this) {
                                        forget_tables(Arc::make_mut(&mut val_expr), &is_this, inst);
                                    }
                                    let replaces = self.fields.contains_key(&key);
                                    self.incomplete |= replaces;
                                    if self.fields.len() >= MAX_TABLE_FIELDS && !replaces {
                                        self.incomplete = true;
                                    } else {
                                        self.nested.retain(|(held, _)| *held != key);
                                        if contains_table(&val_expr) {
                                            self.nested.push((key.clone(), pc));
                                        }
                                        self.fields.insert(
                                            key,
                                            FollowedField {
                                                key_id,
                                                value: val_expr,
                                                pc,
                                                written_by: inst.id.clone(),
                                            },
                                        );
                                    }
                                } else {
                                    self.fields.remove(&key);
                                    self.incomplete = true;
                                }
                            } else {
                                self.incomplete = true;
                            }
                        }
                        // The key may be that of any field written before.
                        _ => self.last_escape_pc = Some(pc),
                    }
                }
                // Another table now holds this one, as a key or as a value.
                for (position, operand) in inst.operands.iter().enumerate().skip(1) {
                    if matches!(operand, TypedOperand::Register { index } if self.aliases.contains(*index))
                    {
                        self.reachable_elsewhere = true;
                        self.incomplete |= position == 2;
                    }
                }
            }
        }

        if matches!(inst.mnemonic.as_str(), "CALL" | "TAILCALL") {
            let base = register_operand(inst, 0).unwrap_or(0);
            if self.aliases.contains(base) {
                self.reachable_elsewhere = true;
            }
            if let Some((count, variable)) = count_operands(inst).first().copied() {
                if variable {
                    if self.aliases.iter().any(|r| r > base) {
                        self.reachable_elsewhere = true;
                    }
                } else {
                    for arg_idx in 0..count.saturating_sub(1) {
                        if let Some(r) = base
                            .checked_add(1)
                            .and_then(|f| f.checked_add(arg_idx as u8))
                        {
                            if self.aliases.contains(r) {
                                self.reachable_elsewhere = true;
                            }
                        }
                    }
                }
            }
        }

        // The table in the upvalue may be this one, or one that a field holds.
        if inst.mnemonic == "SETTABUP" {
            if self.reachable_elsewhere {
                self.last_escape_pc = Some(pc);
            }
            for (key, _) in self.nested.drain(..) {
                forget_nested_table(&mut self.fields, &key, inst);
            }
        }

        if matches!(
            inst.mnemonic.as_str(),
            "SETGLOBAL" | "SETUPVAL" | "SETTABUP"
        ) {
            if let Some(src) = register_operand(inst, 0) {
                if self.aliases.contains(src) {
                    self.reachable_elsewhere = true;
                    self.last_escape_pc = Some(pc);
                }
            }
        }

        // An iterator is called with the two registers after it.
        if let Some(start) = runs_functions_from(inst) {
            let called_from = match inst.mnemonic.as_str() {
                "TFORLOOP" => Some(start.saturating_sub(2)),
                "TFORCALL" => Some(start.saturating_sub(4)),
                _ => None,
            };
            if let Some(first) = called_from {
                let last = first.saturating_add(2);
                self.reachable_elsewhere |=
                    self.aliases.iter().any(|r| (first..=last).contains(&r));
            }
            // The table may have been put in a captured variable after the closure was made.
            let captured = closure_writes.registers_captured_at(pc);
            self.reachable_elsewhere |= self
                .aliases
                .iter()
                .any(|register| captured.contains(register));
            // A copy in the registers the callee gets may still be there afterwards.
            self.reachable_elsewhere |= self.aliases.iter().any(|register| register >= start);
            if self.reachable_elsewhere {
                self.last_escape_pc = Some(pc);
            }
            for (key, _) in self.nested.drain(..) {
                forget_nested_table(&mut self.fields, &key, inst);
            }
        }

        // A closure keeps what is in the variable when its scope ends.
        if is_close(inst) {
            let kept = closure_writes.registers_captured_at(pc);
            let first = register_operand(inst, 0).unwrap_or(0);
            self.reachable_elsewhere |= self
                .aliases
                .iter()
                .any(|register| register >= first && kept.contains(register));
        }

        // `SELF` also copies the table, to the register after the method it loads.
        let copied = match (register_operand(inst, 0), register_operand(inst, 1)) {
            (Some(dest), Some(src)) if inst.mnemonic == "SELF" => dest.checked_add(1).map(|dest| {
                let newer = self.newer_tables.get(&src).copied();
                let possible = self.possible_aliases.contains(src);
                (dest, self.aliases.contains(src), possible, newer)
            }),
            _ => None,
        };
        if inst.mnemonic == "MOVE" {
            if let (Some(dest), Some(src)) = (register_operand(inst, 0), register_operand(inst, 1))
            {
                if self.aliases.contains(src) {
                    self.aliases.insert(dest);
                } else {
                    self.aliases.remove(dest);
                }
                if self.possible_aliases.contains(src) {
                    self.possible_aliases.insert(dest);
                } else {
                    self.possible_aliases.remove(dest);
                }
                match self.newer_tables.get(&src).copied() {
                    Some(created) => self.newer_tables.insert(dest, created),
                    None => self.newer_tables.remove(&dest),
                };
            }
        } else {
            for target in &inst.writes {
                match target {
                    EffectTarget::Register { index } => {
                        self.aliases.remove(*index);
                        self.possible_aliases.remove(*index);
                        self.newer_tables.remove(index);
                    }
                    EffectTarget::RegisterRange { start, end } => {
                        for r in *start..=*end {
                            self.aliases.remove(r);
                            self.possible_aliases.remove(r);
                            self.newer_tables.remove(&r);
                        }
                    }
                    EffectTarget::RegisterRangeToTop { start } => {
                        // Fewer values may come than would replace every copy up there.
                        if self.aliases.iter().any(|register| register >= *start) {
                            self.reachable_elsewhere = true;
                            self.incomplete = true;
                        }
                        self.aliases = self.aliases.below(*start);
                        if self.reachable_elsewhere {
                            let above = IndexSet::range(*start, u8::MAX);
                            self.possible_aliases = self.possible_aliases.union(above);
                        }
                        self.newer_tables.retain(|r, _| *r < *start);
                    }
                    _ => {}
                }
            }
            if let Some(dest) = register_operand(inst, 0) {
                match inst.mnemonic.as_str() {
                    "NEWTABLE" => {
                        self.newer_tables.insert(dest, pc);
                    }
                    "GETTABLE" | "SELF" | "GETGLOBAL" | "GETTABUP" | "GETUPVAL"
                        if self.reachable_elsewhere =>
                    {
                        self.possible_aliases.insert(dest);
                    }
                    _ => {}
                }
            }
        }

        if let Some((dest, same, possible, newer)) = copied {
            if same {
                self.aliases.insert(dest);
            }
            if possible {
                self.possible_aliases.insert(dest);
            }
            self.newer_tables
                .extend(newer.map(|created| (dest, created)));
        }

        // Reconstructed aliases obey the same lifetime boundary as dataflow.
        // A discarded result does not preserve aliases in callee scratch slots.
        if let Some(start) = runs_functions_from(inst) {
            self.aliases = self.aliases.below(start);
            self.newer_tables.retain(|register, _| *register < start);
            self.possible_aliases = self.possible_aliases.below(start);
            for register in closure_writes.registers_changed_by(pc).iter() {
                self.aliases.remove(register);
                self.newer_tables.remove(&register);
                if self.reachable_elsewhere {
                    self.possible_aliases.insert(register);
                }
            }
            if self.reachable_elsewhere {
                // What the call returned.
                let returned = IndexSet::range(start, u8::MAX);
                self.possible_aliases = self.possible_aliases.union(returned);
            }
        }
    }

    /// The table as an argument in `register`, `steps` instructions after it was created.
    fn describe(
        &self,
        register: u8,
        steps: usize,
        created: &SemanticInstruction,
    ) -> Option<OriginExpression> {
        if self.lost || !self.aliases.contains(register) {
            return None;
        }
        let kept: Vec<(&OriginLiteral, &FollowedField)> = self
            .fields
            .iter()
            .filter(|(_, field)| self.last_escape_pc.is_none_or(|escape| field.pc > escape))
            .collect();
        // Nothing left to say after an escape, so the dataflow's own conservative answer across
        // that call stands instead of an empty table that would read as an empty table.
        if self.last_escape_pc.is_some() && kept.is_empty() {
            return None;
        }
        // The escape itself makes the contents incomplete, not merely the dropping of a
        // field: the holder may have added a key this prototype never writes, so the fields
        // that do survive are a subset of the table and not a description of it.
        let incomplete =
            self.incomplete || self.last_escape_pc.is_some() || steps > MAX_TABLE_SCAN_STEPS;
        if !self.seen_settable && !incomplete {
            return None;
        }
        // Fields that make the table too large to describe are not worth copying.
        let (mut depth, mut nodes) = (0, 1usize);
        for (_, field) in &kept {
            let (field_depth, field_nodes) = expression_size(&field.value);
            depth = depth.max(field_depth);
            nodes = nodes.saturating_add(field_nodes).saturating_add(1);
        }
        if nodes > MAX_EXPRESSION_NODES {
            let hidden = kept
                .iter()
                .find_map(|(_, field)| first_cutoff(&field.value));
            let limit = if depth >= MAX_EXPRESSION_DEPTH {
                OriginUnknownReason::ExpressionDepthLimit
            } else {
                OriginUnknownReason::ExpressionNodeLimit
            };
            return Some(unknown(hidden.unwrap_or(limit), [created.id.clone()]));
        }
        let fields = kept
            .into_iter()
            .map(|(key, field)| TableLiteralField {
                key: key.clone(),
                key_id: field.key_id.clone(),
                value: OriginExpression::clone(&field.value),
                evidence: vec![field.written_by.clone()],
            })
            .collect();
        Some(bounded_expression(
            OriginExpressionKind::TableLiteral { fields, incomplete },
            [created.id.clone()],
        ))
    }
}

/// The description in a register, not copied.
fn shared_origin(value: &FlowValue) -> Arc<OriginExpression> {
    match value {
        FlowValue::Origin(held) => Arc::clone(&held.expression),
        FlowValue::Bottom => Arc::new(origin_from_flow(FlowValue::Bottom)),
    }
}

/// Give up the contents of the table that a field holds, which `instruction` may have changed.
fn forget_nested_table(
    fields: &mut BTreeMap<OriginLiteral, FollowedField>,
    key: &OriginLiteral,
    instruction: &SemanticInstruction,
) {
    if let Some(field) = fields.get_mut(key) {
        forget_tables(Arc::make_mut(&mut field.value), &is_table, instruction);
    }
}
