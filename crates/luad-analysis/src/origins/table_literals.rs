//! The fields of tables that a block builds and passes to its calls.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use luad_core::{model::ConstantValue, EffectTarget, SemanticInstruction, StableId, TypedOperand};

use super::{
    any_part, bounded_expression, contains_table, count_operands, expression_operand,
    expression_size, first_cutoff, forget_tables, is_table, number_key, origin_from_flow,
    origin_literal, proto_from_instruction, register_operand, retained_nodes, unknown,
    ArgumentBudget, FlowValue, NumberKey, OriginExpression, OriginExpressionKind, OriginLiteral,
    OriginUnknownReason, TableLiteralField, MAX_EXPRESSION_DEPTH, MAX_EXPRESSION_NODES,
    NODES_LOOKED_AT_PER_WORK,
};
use crate::call_frame::{changed_in_place, runs_functions_from};
use crate::closure_writes::ClosureWrites;
use crate::handed_tables::Handed;
use crate::later_writes::IndexSet;
use crate::value_view::{captured_variables, hex, immediate_constant, is_close};

/// Instructions after which a table may have more fields than were followed.
const MAX_TABLE_SCAN_STEPS: usize = 64;
const MAX_TABLE_FIELDS: usize = 64;
/// Bytes of a key that take about as long to compare with others as going past an instruction.
const KEY_BYTES_PER_STEP: usize = 64;
/// Steps that a copied node or evidence ID counts for. This bounds the memory that the copies
/// for one file take, not only the time.
const COPIED_NODE_STEPS: usize = 4;

/// What an instruction puts in a table from registers. Constants are in the instruction itself.
pub(super) enum Stored {
    /// By a `SETTABLE`.
    Field {
        /// The key, if it is known to be one literal.
        key: Option<OriginLiteral>,
        value: Option<StoredValue>,
    },
    /// By a `SETLIST`.
    Entries {
        /// The key of the first one.
        first: i64,
        values: Vec<StoredValue>,
        /// Whether others follow that are not in `values`.
        more: bool,
    },
}

/// The value of a register that goes into a table. It is shared with the register.
#[derive(Clone)]
pub(super) struct StoredValue {
    expression: Arc<OriginExpression>,
    /// Whether this is what is known of another table that the block built. Such a value gives
    /// way when the table it is in would get too large to describe.
    is_built: bool,
    /// The nodes and evidence IDs in it.
    cost: usize,
    has_table: bool,
}

/// Most nodes and nesting in the description of a table that goes into another one.
const MAX_BUILT_NODES: usize = 256;
const MAX_BUILT_DEPTH: usize = 8;

/// The tables that one block created, followed from instruction to instruction.
pub(super) struct BlockTables<'a> {
    pcs: &'a [usize],
    instructions: &'a [SemanticInstruction],
    closure_writes: &'a ClosureWrites,
    handed_tables: Option<&'a BTreeMap<usize, Handed>>,
    /// How many of `pcs` came before the current one.
    position: usize,
    /// For each register that holds a table of this block, the position of its `NEWTABLE`.
    created_at: BTreeMap<u8, usize>,
    /// What each `SETTABLE` and `SETLIST` so far took from registers.
    stored: BTreeMap<usize, Stored>,
    /// How many list entries `stored` has for each table, by the position of its `NEWTABLE`.
    listed: BTreeMap<usize, usize>,
    /// The tables asked for so far, by the position of their `NEWTABLE`. Each goes on from
    /// where the last question about it stopped.
    scans: BTreeMap<usize, TableScan>,
    /// The tables that something else got, which may have given them a metatable.
    shared: BTreeSet<usize>,
    /// For each table that is not shared, the tables stored in it.
    holds: BTreeMap<usize, Vec<usize>>,
    /// Where each table was first handed to an instruction that can run a metamethod with it.
    handed_over: BTreeMap<usize, usize>,
}

impl<'a> BlockTables<'a> {
    pub(super) fn new(
        block: &'a crate::BasicBlock,
        instructions: &'a [SemanticInstruction],
        closure_writes: &'a ClosureWrites,
        handed_tables: Option<&'a BTreeMap<usize, Handed>>,
    ) -> Self {
        Self {
            handed_tables,
            pcs: &block.instruction_pcs,
            instructions,
            closure_writes,
            position: 0,
            created_at: BTreeMap::new(),
            stored: BTreeMap::new(),
            listed: BTreeMap::new(),
            scans: BTreeMap::new(),
            shared: BTreeSet::new(),
            holds: BTreeMap::new(),
            handed_over: BTreeMap::new(),
        }
    }

    /// Note that `table`, and with it every table stored in it, is within reach of other code.
    /// `handed_over` says that the instruction at that position can run such code right away.
    fn share(&mut self, table: usize, handed_over: Option<usize>) {
        let mut tables = vec![table];
        while let Some(table) = tables.pop() {
            if let Some(pc) = handed_over {
                self.handed_over.entry(table).or_insert(pc);
            }
            self.shared.insert(table);
            tables.extend(self.holds.remove(&table).unwrap_or_default());
        }
    }

    /// Put the tables in `registers` in the one in `target`. A table without a metatable just
    /// holds them. Any other may have a `__newindex`, which a `SETLIST` does not look for.
    fn hold(&mut self, inst: &SemanticInstruction, target: u8, registers: IndexSet) {
        let outer = self.created_at.get(&target).copied();
        let outer = outer.filter(|table| !self.shared.contains(table));
        let stored: Vec<usize> = self.tables_in(registers).collect();
        match outer {
            Some(outer) => self.holds.entry(outer).or_default().extend(stored),
            None => {
                let runs = (inst.mnemonic != "SETLIST").then_some(inst.pc);
                for table in stored {
                    self.share(table, runs);
                }
            }
        }
    }

    fn tables_in(&self, registers: IndexSet) -> impl Iterator<Item = usize> + '_ {
        let held = self.created_at.iter();
        held.filter(move |(register, _)| registers.contains(**register))
            .map(|(_, table)| *table)
    }

    /// Follow which tables other code can reach after `inst`.
    fn follow_sharing(&mut self, inst: &SemanticInstruction) {
        if self.created_at.is_empty() {
            return;
        }
        let one = |register: Option<u8>| {
            register.map_or_else(IndexSet::default, |r| IndexSet::range(r, r))
        };
        let mut read = IndexSet::default();
        for target in &inst.reads {
            read = read.union(match target {
                EffectTarget::Register { index } => one(Some(*index)),
                EffectTarget::RegisterRange { start, end } => IndexSet::range(*start, *end),
                EffectTarget::RegisterRangeToTop { start } => IndexSet::range(*start, u8::MAX),
                _ => IndexSet::default(),
            });
        }
        let mut reachable = IndexSet::default();
        let mut handed_over = Some(inst.pc);
        match inst.mnemonic.as_str() {
            // These call nothing for a table that has no metatable.
            "MOVE" | "TEST" | "TESTSET" | "NOT" | "LEN" => {}
            "SETTABLE" | "SETLIST" => {
                let target = register_operand(inst, 0);
                let mut stored = IndexSet::default();
                if inst.mnemonic == "SETLIST" {
                    stored = read;
                    stored.remove(target.unwrap_or(0));
                } else {
                    for position in 1..=2 {
                        stored = stored.union(one(register_operand(inst, position)));
                    }
                }
                if let Some(target) = target {
                    self.hold(inst, target, stored);
                }
            }
            "GETTABLE" | "SELF" => {
                // The table read from may give out one that it holds.
                let source = register_operand(inst, 1).and_then(|r| self.created_at.get(&r));
                let held = source.and_then(|table| self.holds.remove(table));
                for table in held.unwrap_or_default() {
                    self.share(table, None);
                }
                reachable = one(register_operand(inst, 2));
            }
            "SETUPVAL" | "RETURN" => {
                reachable = read;
                handed_over = None;
            }
            _ if runs_functions_from(inst).is_some() => {
                let first = match inst.mnemonic.as_str() {
                    "CALL" | "TAILCALL" | "TFORLOOP" | "TFORCALL" => register_operand(inst, 0),
                    _ => runs_functions_from(inst),
                };
                let above = first.map_or_else(IndexSet::default, |r| IndexSet::range(r, u8::MAX));
                reachable = above.union(self.closure_writes.registers_captured_at(inst.pc));
                handed_over = None;
            }
            _ => reachable = read,
        }
        if is_close(inst) {
            let kept = self.closure_writes.registers_captured_at(inst.pc);
            for table in self.tables_in(kept).collect::<Vec<_>>() {
                self.share(table, None);
            }
        }
        for table in self.tables_in(reachable).collect::<Vec<_>>() {
            self.share(table, handed_over);
        }
    }

    /// How many more entries of the list in `register` are worth keeping.
    pub(super) fn entries_to_keep(&self, register: u8) -> usize {
        self.created_at.get(&register).map_or(0, |table| {
            MAX_TABLE_FIELDS - self.listed.get(table).copied().unwrap_or(0)
        })
    }

    /// What an instruction that stores `register` in the table in `target` puts there.
    pub(super) fn stored_value(
        &mut self,
        target: u8,
        register: u8,
        held: &FlowValue,
        budget: &ArgumentBudget,
    ) -> StoredValue {
        let built = if self.created_at.contains_key(&target) && budget.nested_nodes.get() > 0 {
            self.describe(register, budget)
        } else {
            None
        };
        // A larger or partly unknown description could make the outer table unknown.
        let built = built.filter(|built| {
            let (depth, nodes) = expression_size(built);
            depth <= MAX_BUILT_DEPTH
                && nodes <= MAX_BUILT_NODES
                && first_cutoff(built).is_none()
                && budget.build_nested(built)
        });
        match built {
            Some(built) => StoredValue {
                cost: retained_nodes(&built),
                has_table: true,
                expression: Arc::new(built),
                is_built: true,
            },
            None => StoredValue {
                cost: match held {
                    FlowValue::Origin(held) => held.cost,
                    _ => 1,
                },
                has_table: matches!(held, FlowValue::Origin(held) if held.has_table),
                expression: shared_origin(held),
                is_built: false,
            },
        }
    }

    /// Go past the current instruction, which puts `stored` in a table.
    pub(super) fn pass(&mut self, inst: &SemanticInstruction, stored: Option<Stored>) {
        if let Some(Stored::Entries { values, .. }) = &stored {
            let table = register_operand(inst, 0).and_then(|table| self.created_at.get(&table));
            if let Some(&table) = table {
                *self.listed.entry(table).or_default() += values.len();
            }
        }
        if let Some(stored) = stored {
            self.stored.insert(inst.pc, stored);
        }
        self.follow_sharing(inst);
        let destination = register_operand(inst, 0);
        // `SELF` puts the table in the register after the method.
        let object = match inst.mnemonic.as_str() {
            "SELF" => (
                destination.and_then(|method| method.checked_add(1)),
                register_operand(inst, 1).and_then(|from| self.created_at.get(&from).copied()),
            ),
            _ => (None, None),
        };
        let table = match inst.mnemonic.as_str() {
            "NEWTABLE" => Some(self.position),
            "MOVE" => {
                register_operand(inst, 1).and_then(|source| self.created_at.get(&source).copied())
            }
            _ => None,
        };
        // `CONCAT` calls `__concat` for a table, and leaves what that returns in the register.
        if let Some((start, end)) = changed_in_place(inst) {
            self.created_at
                .retain(|register, _| !(start..=end).contains(register));
        }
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
        if let (Some(object), Some(table)) = object {
            self.created_at.insert(object, table);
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
            .or_insert_with(|| TableScan::new(created_at + 1, created));
        while scan.next < self.position {
            let inst = self.pcs.get(scan.next);
            let inst = inst.and_then(|&pc| self.instructions.get(pc));
            let cost = inst.map_or(0, |inst| scan.cost_of(inst, &self.stored));
            if !budget.look_back(1 + cost) {
                return Some(self.at_limit());
            }
            if let Some(inst) = inst {
                if !scan.lost {
                    scan.pass(
                        inst,
                        self.instructions,
                        &self.stored,
                        self.closure_writes,
                        &created.id,
                    );
                    // A metamethod may have changed any field, or how later ones are written.
                    scan.lost |= self.handed_over.get(&created_at) == Some(&inst.pc);
                    let handed = self.handed_tables.and_then(|handed| handed.get(&inst.pc));
                    if handed == Some(&Handed::Shared) {
                        scan.pass_shared_table(inst);
                    }
                }
            }
            scan.next += 1;
        }
        let described = scan.describe(register, self.position - created_at - 1, created)?;
        // Each description copies the values that it shows.
        if !budget.look_back(retained_nodes(&described)) {
            return Some(self.at_limit());
        }
        Some(described)
    }

    fn at_limit(&self) -> OriginExpression {
        let here = self.pcs.get(self.position);
        let here = here.and_then(|&pc| self.instructions.get(pc));
        unknown(
            OriginUnknownReason::AnalysisLimit,
            here.map(|inst| inst.id.clone()),
        )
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
    /// The last point at which any field may have changed: a write with an unknown key, or one
    /// to a register that may hold this table too. A field written before that point is not a
    /// fact at a later call, so only fields written after it survive. This is tracked apart
    /// from `incomplete`, which means a field could not be reconstructed: a consumer reading
    /// fields alongside `incomplete` reasonably takes the fields it was given as known and
    /// only the absent ones as missing, so a possibly-overwritten value must not be one of
    /// the fields it was given.
    last_unknown_write: Option<usize>,
    /// Whether something other than a register refers to the table: another table, a closure,
    /// a global, an upvalue or a callee. From then on, any call may change it.
    reachable_elsewhere: bool,
    /// Registers that hold the table.
    aliases: IndexSet,
    /// Registers that got their value from outside after that, so they may refer to the table.
    possible_aliases: IndexSet,
    /// Where the table in a register was created, for tables newer than this one.
    newer_tables: BTreeMap<u8, usize>,
    fields: BTreeMap<OriginLiteral, StoredField>,
    /// Fields that hold a table, in the order of the writes.
    nested: Vec<(OriginLiteral, usize)>,
    /// By value, the number that each numeric key was last written as.
    number_keys: BTreeMap<NumberKey, OriginLiteral>,
    /// Whether an instruction other than a `SETLIST` wrote a field.
    seen_settable: bool,
}

/// One field of a followed table. The value is shared with the register that it came from.
struct StoredField {
    key_id: Option<StableId>,
    value: Arc<OriginExpression>,
    is_built: bool,
    /// The instruction that wrote it.
    pc: usize,
    written_by: StableId,
    /// Levels and nodes in the value, and the limit that hides a part of it.
    depth: usize,
    nodes: usize,
    cutoff: Option<OriginUnknownReason>,
}

impl StoredField {
    fn new(
        key_id: Option<StableId>,
        value: Arc<OriginExpression>,
        is_built: bool,
        written_by: &SemanticInstruction,
    ) -> Self {
        let (depth, nodes) = expression_size(&value);
        Self {
            key_id,
            cutoff: first_cutoff(&value),
            value,
            is_built,
            pc: written_by.pc,
            written_by: written_by.id.clone(),
            depth,
            nodes,
        }
    }

    /// Give up the contents of the tables in the value, which `instruction` may have changed.
    fn forget_tables(&mut self, instruction: &SemanticInstruction) {
        forget_tables(Arc::make_mut(&mut self.value), &is_table, instruction);
        (self.depth, self.nodes) = expression_size(&self.value);
        self.cutoff = first_cutoff(&self.value);
    }
}

impl TableScan {
    fn new(next: usize, created: &SemanticInstruction) -> Self {
        let register = register_operand(created, 0);
        Self {
            next,
            lost: false,
            incomplete: false,
            last_unknown_write: None,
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

    /// What going past an instruction costs besides one step: comparing the keys that it
    /// writes in this table with the others, and looking for tables in the values.
    fn cost_of(&self, inst: &SemanticInstruction, stored: &BTreeMap<usize, Stored>) -> usize {
        let writes_here = !self.lost
            && matches!(inst.mnemonic.as_str(), "SETTABLE" | "SETLIST")
            && register_operand(inst, 0).is_some_and(|table| self.aliases.contains(table));
        if !writes_here {
            return 0;
        }
        let named = match inst.operands.get(1) {
            Some(TypedOperand::Constant {
                value: ConstantValue::ShortString(key) | ConstantValue::LongString(key),
                ..
            }) => key.raw_bytes.len(),
            _ => 0,
        };
        let work = |value: &StoredValue| {
            // Forgetting a table in it later copies it, and the copy stays for as long as the
            // table is followed.
            if value.has_table {
                value.cost * COPIED_NODE_STEPS
            } else {
                value.cost / NODES_LOOKED_AT_PER_WORK
            }
        };
        let (loaded, values) = match stored.get(&inst.pc) {
            Some(Stored::Field { key, value }) => (
                key.as_ref().map_or(0, literal_bytes),
                value.as_ref().map_or(0, work),
            ),
            Some(Stored::Entries { values, .. }) => {
                (0, values.len() + values.iter().map(work).sum::<usize>())
            }
            None => (0, 0),
        };
        (named + loaded) / KEY_BYTES_PER_STEP + values
    }

    fn pass(
        &mut self,
        inst: &SemanticInstruction,
        instructions: &[SemanticInstruction],
        stored: &BTreeMap<usize, Stored>,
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
                let (count, variable) = count_operands(inst).first().copied().unwrap_or((0, true));
                let read = usize::from(dest) + 1..usize::from(dest) + 1 + count;
                if self
                    .aliases
                    .iter()
                    .any(|r| r > dest && (variable || read.contains(&usize::from(r))))
                {
                    self.reachable_elsewhere = true;
                }
                if self.aliases.contains(dest) {
                    let Some(Stored::Entries {
                        first,
                        values,
                        more,
                    }) = stored.get(&pc)
                    else {
                        self.lost = true;
                        return;
                    };
                    self.store_entries(inst, *first, values, *more, created);
                }
            }
        }

        // A write to another table changes this one if they are the same after all, and may
        // change a table that a field holds.
        if matches!(inst.mnemonic.as_str(), "SETTABLE" | "SETLIST") {
            if let Some(dest) = register_operand(inst, 0).filter(|&r| !self.aliases.contains(r)) {
                if self.possible_aliases.contains(dest) {
                    self.last_unknown_write = Some(pc);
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
                    let (known_key, value) = match stored.get(&pc) {
                        Some(Stored::Field { key, value }) => (key.clone(), value.as_ref()),
                        _ => (None, None),
                    };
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
                        _ => known_key.map(|key| (Some(key), None)),
                    };
                    match key {
                        Some((key, key_id)) => {
                            if let Some(key) = key {
                                let is_built = value.is_some_and(|value| value.is_built);
                                let stored = match value {
                                    Some(value) => Some(Arc::clone(&value.expression)),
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
                                self.store(inst, (key, key_id), stored, is_built, created);
                            } else {
                                self.incomplete = true;
                            }
                        }
                        // The key may be that of any field written before.
                        _ => self.last_unknown_write = Some(pc),
                    }
                }
                // Another table now holds this one, as a key or as a value.
                for operand in inst.operands.iter().skip(1) {
                    if matches!(operand, TypedOperand::Register { index } if self.aliases.contains(*index))
                    {
                        self.reachable_elsewhere = true;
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
                self.last_unknown_write = Some(pc);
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
                    self.last_unknown_write = Some(pc);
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
            // What ran may have changed any field, and may have given the table a `__newindex`
            // that changes what is written from here on.
            if self.reachable_elsewhere {
                self.lost = true;
                return;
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
            if let Some((start, end)) = changed_in_place(inst) {
                for register in start..=end {
                    self.aliases.remove(register);
                    self.newer_tables.remove(&register);
                    if self.reachable_elsewhere {
                        self.possible_aliases.insert(register);
                    }
                }
            }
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

    /// Go past an instruction that handed some table to a metamethod which is not only there.
    /// It may be this one, or one that a field holds.
    fn pass_shared_table(&mut self, inst: &SemanticInstruction) {
        self.lost |= self.reachable_elsewhere;
        for (key, _) in self.nested.drain(..) {
            forget_nested_table(&mut self.fields, &key, inst);
        }
    }

    /// Put `value` under `key`, or an unknown value if there is none.
    fn store(
        &mut self,
        inst: &SemanticInstruction,
        (key, key_id): (OriginLiteral, Option<StableId>),
        value: Option<Arc<OriginExpression>>,
        is_built: bool,
        created: &StableId,
    ) {
        if let Some(number) = number_key(&key) {
            let held = self.number_keys.insert(number, key.clone());
            if let Some(held) = held.filter(|held| *held != key) {
                self.fields.remove(&held);
                self.nested.retain(|(key, _)| *key != held);
            }
        }
        let Some(mut value) = value else {
            self.fields.remove(&key);
            self.incomplete = true;
            return;
        };
        // The value may hold this table, which this write changes.
        let is_this =
            |value: &OriginExpression| is_table(value) && value.evidence.contains(created);
        if any_part(&value, &is_this) {
            forget_tables(Arc::make_mut(&mut value), &is_this, inst);
        }
        let replaces = self.fields.contains_key(&key);
        if self.fields.len() >= MAX_TABLE_FIELDS && !replaces {
            self.incomplete = true;
            return;
        }
        self.nested.retain(|(held, _)| *held != key);
        if contains_table(&value) {
            self.nested.push((key.clone(), inst.pc));
        }
        self.fields
            .insert(key, StoredField::new(key_id, value, is_built, inst));
    }

    /// Put `values` in the list part from the key `first` on.
    fn store_entries(
        &mut self,
        inst: &SemanticInstruction,
        first: i64,
        values: &[StoredValue],
        more: bool,
        created: &StableId,
    ) {
        let base = register_operand(inst, 0).unwrap_or(0);
        let mut position = first;
        for (register, value) in (usize::from(base) + 1..).zip(values) {
            let key = OriginLiteral::Integer {
                value: position,
                raw_hex: hex(position.to_le_bytes()),
            };
            let is_this = u8::try_from(register).is_ok_and(|r| self.aliases.contains(r));
            let expression = if is_this {
                Arc::new(unknown(
                    OriginUnknownReason::UnsupportedValue,
                    [inst.id.clone()],
                ))
            } else {
                Arc::clone(&value.expression)
            };
            self.store(inst, (key, None), Some(expression), value.is_built, created);
            position += 1;
        }
        if more {
            // The others may replace any entry from here on.
            let replaced = |key: &OriginLiteral| matches!(number_key(key), Some(NumberKey::Whole(number)) if number >= position);
            self.fields.retain(|key, _| !replaced(key));
            self.nested.retain(|(key, _)| !replaced(key));
            self.incomplete = true;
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
        let kept: Vec<(&OriginLiteral, &StoredField)> = self
            .fields
            .iter()
            .filter(|(_, field)| self.last_unknown_write.is_none_or(|write| field.pc > write))
            .collect();
        // With no field left, the dataflow's own answer stands. This one would read as an
        // empty table.
        if self.last_unknown_write.is_some() && kept.is_empty() {
            return None;
        }
        // The write may have added a key that no other one here has.
        let incomplete =
            self.incomplete || self.last_unknown_write.is_some() || steps > MAX_TABLE_SCAN_STEPS;
        let is_list = !self.seen_settable && !self.fields.is_empty();
        // The dataflow says what remains of a list, or that the table is empty.
        if (is_list && incomplete) || (!self.seen_settable && !is_list && !incomplete) {
            return None;
        }
        // Decided as in `bounded_expression`, but before anything is copied.
        let (mut depth, mut nodes) = (0, 1usize);
        for (_, field) in kept.iter().filter(|(_, field)| !field.is_built) {
            depth = depth.max(field.depth);
            nodes = nodes.saturating_add(field.nodes).saturating_add(1);
        }
        // A table inside that does not fit as well counts as one unknown value.
        nodes += 2 * kept.iter().filter(|(_, field)| field.is_built).count();
        if is_list && nodes > MAX_EXPRESSION_NODES {
            return None;
        }
        let limit = if let Some(hidden) = kept.iter().find_map(|(_, field)| field.cutoff) {
            Some(hidden)
        } else if depth >= MAX_EXPRESSION_DEPTH {
            Some(OriginUnknownReason::ExpressionDepthLimit)
        } else if nodes > MAX_EXPRESSION_NODES {
            Some(OriginUnknownReason::ExpressionNodeLimit)
        } else {
            None
        };
        if let Some(limit) = limit {
            return Some(unknown(limit, [created.id.clone()]));
        }
        let mut value_of = |field: &StoredField| {
            if field.is_built {
                let more = field.nodes.saturating_sub(1);
                if nodes + more > MAX_EXPRESSION_NODES {
                    return unknown(
                        OriginUnknownReason::UnsupportedValue,
                        [field.written_by.clone()],
                    );
                }
                nodes += more;
            }
            OriginExpression::clone(&field.value)
        };
        if is_list {
            let in_order = (1..).zip(&kept).all(|(position, (key, _))| {
                matches!(key, OriginLiteral::Integer { value, .. } if *value == position)
            });
            let evidence: BTreeSet<StableId> = kept
                .iter()
                .map(|(_, field)| field.written_by.clone())
                .chain([created.id.clone()])
                .collect();
            let entries = kept.iter().map(|(_, field)| value_of(field)).collect();
            return in_order
                .then(|| bounded_expression(OriginExpressionKind::Table { entries }, evidence));
        }
        let fields = kept
            .into_iter()
            .map(|(key, field)| TableLiteralField {
                key: key.clone(),
                key_id: field.key_id.clone(),
                value: value_of(field),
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
    fields: &mut BTreeMap<OriginLiteral, StoredField>,
    key: &OriginLiteral,
    instruction: &SemanticInstruction,
) {
    if let Some(field) = fields.get_mut(key) {
        field.forget_tables(instruction);
    }
}

/// The bytes that comparing a key with another may look at.
fn literal_bytes(key: &OriginLiteral) -> usize {
    match key {
        OriginLiteral::String { value } => value.raw_bytes.len(),
        _ => 0,
    }
}
