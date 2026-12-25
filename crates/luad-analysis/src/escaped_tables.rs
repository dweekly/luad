//! Which tables a metamethod can change that an instruction may run.
//!
//! A table that a function makes is only in its registers at first, or in another such table.
//! Nothing else can change it, or give it a metatable. Once any other code may have got it, luad
//! assumes that every metamethod can.

use std::collections::{BTreeMap, VecDeque};

use luad_core::{EffectTarget, SemanticInstruction, TypedOperand};

use crate::call_frame::{changed_in_place, runs_functions_from};
use crate::later_writes::IndexSet;
use crate::value_view::{captured_variables, is_close};
use crate::ControlFlowGraph;

/// The registers with tables that a metamethod may change.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Changed {
    /// The table in the register itself.
    pub(crate) tables: IndexSet,
    /// That one, or one inside it.
    pub(crate) with_inner: IndexSet,
}

/// How often to go through a block again before assuming the worst of what its registers hold.
const MAX_VISITS: usize = 8;

/// What the registers may hold on any way to an instruction.
///
/// This depends on where tables are made and moved, not on what is known of a value, so that
/// learning more of a value never makes the dataflow forget less.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Held {
    /// Registers that may hold a table which the function made.
    tables: IndexSet,
    /// Registers that hold such a table on every way.
    always: IndexSet,
    /// Registers of `tables` whose table may be in another one, or may have another one in it, or
    /// may be in more than one register. What one of them can reach, others may too.
    linked: IndexSet,
    /// Registers of `linked`, except those whose table only has others in it.
    shared: IndexSet,
    /// Registers of `tables` whose table other code may have.
    escaped: IndexSet,
    /// Registers of `tables` for which that is so of the table or of one in it.
    with_escaped: IndexSet,
    /// Registers of `escaped` whose table may have a metatable, because other code ran since.
    changeable: IndexSet,
    /// Registers that a closure can read. Other code has what they hold only if it runs then.
    captured: IndexSet,
}

impl Held {
    const NOTHING: Self = Self {
        tables: IndexSet::EMPTY,
        always: IndexSet::EMPTY,
        linked: IndexSet::EMPTY,
        shared: IndexSet::EMPTY,
        escaped: IndexSet::EMPTY,
        with_escaped: IndexSet::EMPTY,
        changeable: IndexSet::EMPTY,
        captured: IndexSet::EMPTY,
    };

    const ANYTHING: Self = Self {
        tables: IndexSet::ALL,
        always: IndexSet::EMPTY,
        linked: IndexSet::ALL,
        shared: IndexSet::ALL,
        escaped: IndexSet::ALL,
        with_escaped: IndexSet::ALL,
        changeable: IndexSet::ALL,
        captured: IndexSet::ALL,
    };

    fn join(self, other: Self) -> Self {
        let mut joined = Self {
            tables: self.tables.union(other.tables),
            always: self.always.intersection(other.always),
            linked: self.linked.union(other.linked),
            shared: self.shared.union(other.shared),
            escaped: self.escaped.union(other.escaped),
            with_escaped: self.with_escaped.union(other.with_escaped),
            changeable: self.changeable.union(other.changeable),
            captured: self.captured.union(other.captured),
        };
        joined.escape(IndexSet::EMPTY);
        joined
    }

    /// Other code may get what is in `registers`.
    fn escape(&mut self, registers: IndexSet) {
        self.escaped = self.escaped.union(registers.intersection(self.tables));
        self.with_escaped = self.with_escaped.union(self.escaped);
        if self.linked.intersection(self.with_escaped) != IndexSet::EMPTY {
            self.escaped = self.escaped.union(self.shared);
            self.with_escaped = self.with_escaped.union(self.linked);
        }
    }

    /// The tables in `registers` are now in another table or register too.
    fn share(&mut self, registers: IndexSet) {
        self.shared = self.shared.union(registers.intersection(self.tables));
        self.linked = self.linked.union(self.shared);
        self.escape(IndexSet::EMPTY);
    }

    fn keep(&mut self, registers: IndexSet) {
        self.tables = self.tables.intersection(registers);
        self.always = self.always.intersection(registers);
        self.linked = self.linked.intersection(registers);
        self.shared = self.shared.intersection(registers);
        self.escaped = self.escaped.intersection(registers);
        self.with_escaped = self.with_escaped.intersection(registers);
        self.changeable = self.changeable.intersection(registers);
    }

    /// Whether the register holds a table without a metatable.
    fn is_plain(&self, register: u8) -> bool {
        self.always.contains(register) && !self.changeable.contains(register)
    }

    /// Go past an instruction. Returns what a metamethod that it runs may change in the registers,
    /// from before it writes its results.
    fn pass(&mut self, instruction: &SemanticInstruction, code: &[SemanticInstruction]) -> Changed {
        let name = instruction.mnemonic.as_str();
        let mut operands = instruction.operands.iter();
        let operands = [(); 3].map(|()| match operands.next() {
            Some(TypedOperand::Register { index }) => Some(*index),
            _ => None,
        });
        let one = |r: Option<u8>| r.map_or(IndexSet::EMPTY, |r| IndexSet::range(r, r));
        let is_plain = |held: &Self, r: Option<u8>| r.is_some_and(|r| held.is_plain(r));
        let mut runs_metamethod = false;
        // The register that gets what another one or a table in it holds.
        let mut moved = None;
        match name {
            "MOVE" | "TESTSET" => {
                self.share(one(operands[1]));
                moved = operands[0].zip(operands[1]);
            }
            // The object goes to the register after the method.
            "GETTABLE" | "SELF" => {
                runs_metamethod = !is_plain(self, operands[1]);
                if runs_metamethod {
                    self.escape(one(operands[2]));
                }
                if name == "SELF" {
                    self.share(one(operands[1]));
                }
                let holds = |r: &u8| name == "SELF" || self.linked.contains(*r);
                moved = operands[0].zip(operands[1].filter(holds));
            }
            "SETTABLE" | "SETLIST" => {
                let mut stored = if name == "SETLIST" {
                    registers_read(instruction)
                } else {
                    one(operands[1]).union(one(operands[2]))
                };
                if name == "SETLIST" {
                    operands[0].into_iter().for_each(|r| stored.remove(r));
                }
                if stored.intersection(self.tables) != IndexSet::EMPTY {
                    self.linked = self
                        .linked
                        .union(one(operands[0]).intersection(self.tables));
                    self.share(stored);
                }
                if !is_plain(self, operands[0]) {
                    self.escape(stored);
                    // `SETLIST` does not look for a metatable.
                    runs_metamethod = name == "SETTABLE";
                }
            }
            "LEN" | "UNM" | "BNOT" => runs_metamethod = !is_plain(self, operands[1]),
            "SETUPVAL" => self.escape(one(operands[0])),
            "CLOSURE" => {
                for variable in captured_variables(code, instruction.pc) {
                    if let EffectTarget::Register { index } = variable.variable {
                        self.captured.insert(*index);
                    }
                }
            }
            _ if runs_functions_from(instruction).is_some() => {
                self.escape(registers_read(instruction));
            }
            _ if can_run_metamethod(name) => {
                self.escape(registers_read(instruction));
                if let Some((first, last)) = changed_in_place(instruction) {
                    self.escape(IndexSet::range(first, last));
                }
                runs_metamethod = true;
            }
            _ => {}
        }
        if runs_metamethod || runs_functions_from(instruction).is_some() {
            self.escape(self.captured);
            self.changeable = self.escaped;
        }
        let changed = if runs_metamethod {
            Changed {
                tables: self.escaped,
                with_inner: self.with_escaped,
            }
        } else {
            Changed::default()
        };
        if let (true, Some(from)) = (is_close(instruction), operands[0]) {
            // The closures keep what is in the variables whose scope ends.
            self.escape(self.captured.intersection(IndexSet::range(from, u8::MAX)));
            self.captured = self.captured.below(from);
        }

        let source = *self;
        let mut written = IndexSet::EMPTY;
        for write in &instruction.writes {
            written = written.union(range_of(write));
        }
        if let Some((first, last)) = changed_in_place(instruction) {
            written = written.union(IndexSet::range(first, last));
        }
        if let Some(start) = runs_functions_from(instruction) {
            written = written.union(IndexSet::range(start, u8::MAX));
        }
        if name == "TESTSET" {
            // It may leave what the register held.
            self.always = self.always.intersection(written.complement());
        } else {
            self.keep(written.complement());
        }
        if let ("NEWTABLE", Some(to)) = (name, operands[0]) {
            self.tables.insert(to);
            self.always.insert(to);
        }
        if let Some((to, from)) = moved.filter(|(_, from)| source.tables.contains(*from)) {
            let object = (name == "SELF").then(|| to.checked_add(1)).flatten();
            if name != "SELF" {
                self.receive(to, &source, from);
                if name == "MOVE" && source.always.contains(from) {
                    self.always.insert(to);
                }
            } else if source.linked.contains(from) {
                self.receive(to, &source, from);
            }
            if let Some(object) = object {
                self.receive(object, &source, from);
            }
        }
        changed
    }

    /// Note that `to` may hold the table in `from`, or one in it.
    fn receive(&mut self, to: u8, source: &Self, from: u8) {
        self.tables.insert(to);
        self.share(IndexSet::range(to, to));
        // Also if it is one inside the other that escaped.
        if source.with_escaped.contains(from) {
            self.escape(IndexSet::range(to, to));
        }
        if source.changeable.contains(from) {
            self.changeable.insert(to);
        }
    }
}

/// Whether an instruction can run a metamethod, other than those that `Held::pass` names. Reading a
/// global can, if the table of globals has one.
fn can_run_metamethod(name: &str) -> bool {
    !matches!(
        name,
        "LOADK"
            | "LOADI"
            | "LOADF"
            | "LOADBOOL"
            | "LOADNIL"
            | "GETUPVAL"
            | "NEWTABLE"
            | "NOT"
            | "JMP"
            | "TEST"
            | "EQK"
            | "EQI"
            | "RETURN"
            | "RETURN0"
            | "RETURN1"
            | "FORLOOP"
            | "FORPREP"
            | "TFORPREP"
            | "TFORLOOP"
            | "TBC"
            | "CLOSE"
            | "VARARG"
            | "VARARGPREP"
            | "EXTRAARG"
            // The operator before one of these counts.
            | "MMBIN"
            | "MMBINI"
            | "MMBINK"
    )
}

fn range_of(target: &EffectTarget) -> IndexSet {
    match target {
        EffectTarget::Register { index } => IndexSet::range(*index, *index),
        EffectTarget::RegisterRange { start, end } => IndexSet::range(*start, *end),
        EffectTarget::RegisterRangeToTop { start } => IndexSet::range(*start, u8::MAX),
        _ => IndexSet::EMPTY,
    }
}

fn registers_read(instruction: &SemanticInstruction) -> IndexSet {
    let reads = instruction.reads.iter().map(range_of);
    reads.fold(IndexSet::EMPTY, IndexSet::union)
}

/// For each instruction that may run a metamethod which can change tables of the function, the
/// registers that such a table can be reached from before it.
pub(crate) fn tables_within_reach(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<usize, Changed> {
    let mut found = BTreeMap::new();
    if !instructions.iter().any(|i| i.mnemonic == "NEWTABLE") {
        return found;
    }
    // Nothing, for blocks that no way was found to yet.
    let mut before: Vec<Option<Held>> = vec![None; cfg.blocks.len()];
    let mut visits = vec![0; cfg.blocks.len()];
    let mut queue = VecDeque::new();
    if let Some(first) = before.first_mut() {
        *first = Some(Held::NOTHING);
        queue.push_back(0);
    }
    let mut queued = vec![false; cfg.blocks.len()];
    while let Some(index) = queue.pop_front() {
        queued[index] = false;
        visits[index] += 1;
        if visits[index] > MAX_VISITS {
            before[index] = Some(Held::ANYTHING);
        }
        let Some(mut held) = before[index] else {
            continue;
        };
        let block = &cfg.blocks[index];
        for instruction in block
            .instruction_pcs
            .iter()
            .filter_map(|&pc| instructions.get(pc))
        {
            let changed = held.pass(instruction, instructions);
            if changed.with_inner != IndexSet::EMPTY {
                let known: &mut Changed = found.entry(instruction.pc).or_default();
                known.tables = known.tables.union(changed.tables);
                known.with_inner = known.with_inner.union(changed.with_inner);
            }
        }
        for edge in &block.successors {
            let to = &mut before[edge.to_block];
            let joined = to.map_or(held, |to| to.join(held));
            if *to != Some(joined) {
                *to = Some(joined);
                if !queued[edge.to_block] {
                    queued[edge.to_block] = true;
                    queue.push_back(edge.to_block);
                }
            }
        }
    }
    found
}
