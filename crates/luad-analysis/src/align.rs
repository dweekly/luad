//! Function-aligned comparison of two Lua 5.1 chunks, never behavioral equivalence.
//!
//! Positional comparison reports one deleted function as a change to everything after
//! it. Here functions are paired first, then instructions within each pair are aligned.
//! Operands are compared by meaning: constants by value and jumps by destination.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use luad_core::model::{Chunk, ConstantValue, Prototype};
use luad_core::scalar::{render_byte_string, render_constant};
use luad_core::StableId;
use luad_dialect_lua51::opcodes::{Opcode51, RawInstruction51};
use luad_dialect_lua51::roles::{discover_roles_lua51, Lua51PhysicalRole};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Smallest shared share of instructions that pairs two functions by similarity.
pub const MIN_SIMILARITY: f64 = 0.5;
/// Largest number of added plus removed instructions aligned within one pair.
const MAX_EDITS: usize = 2_000;
/// Total comparison steps across one chunk pair.
const WORK_BUDGET: usize = 200_000_000;
/// Steps charged for each candidate pair, which bounds the pairs held in memory.
const CANDIDATE_COST: usize = 64;
/// Instructions, constants and jumps listed across one report. The rest are counted.
const MAX_LISTED: usize = 50_000;

/// Why two functions were treated as versions of each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MatchBasis {
    /// Both are the main function of their chunk.
    Root,
    /// All compared content is equal, including nested functions.
    Content,
    /// Both are stored under the same global or field name, and no other function left
    /// without an equal counterpart has that name.
    Name,
    /// Best remaining candidate by shared instructions; see `similarity`.
    Similarity,
}

/// Outcome for one function or pair of functions. The first that applies is reported, so a
/// changed or moved function may also have a different `stored_as` on each side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FunctionStatus {
    /// Compared content differs.
    Changed,
    /// Only register numbers or the declared stack size differ.
    RegistersOnly,
    /// Equal content under a different parent function. The name may differ too.
    Moved,
    /// Equal content stored under a different name by the same parent.
    Renamed,
    /// Present only in the new chunk.
    Added,
    /// Present only in the old chunk.
    Removed,
}

/// One function on one side of the comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FunctionRef {
    /// Function ID within its own chunk.
    pub id: StableId,
    /// Global name, or `.field` name, that the parent stores the new closure under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored_as: Option<String>,
    /// Declared first line. Zero when absent.
    pub line_defined: usize,
    /// Number of physical instruction words.
    pub instruction_count: usize,
}

/// One instruction present on only one side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstructionRef {
    /// Physical program counter within the function.
    pub pc: usize,
    /// Absolute byte offset in the input file.
    pub byte_offset: usize,
    /// Bounded description of the instruction.
    pub text: String,
}

/// A run of instructions replaced by another run. Either side may be empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InstructionHunk {
    pub removed: Vec<InstructionRef>,
    pub added: Vec<InstructionRef>,
}

/// Entries left out by the report's size limit.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Omitted {
    pub removed_instructions: usize,
    pub added_instructions: usize,
    pub removed_constants: usize,
    pub added_constants: usize,
    pub jump_changes: usize,
}

/// An aligned jump, or a LOADBOOL that skips, that now lands on a different instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JumpChange {
    pub old_pc: usize,
    pub new_pc: usize,
    pub old_target: usize,
    pub new_target: usize,
    /// Whether the instruction's registers changed too.
    pub registers_differ: bool,
}

/// Comparison of one function, or a function present on one side only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct FunctionDiff {
    pub status: FunctionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<MatchBasis>,
    /// Share of instructions and equal nested functions in common, from 0 to 1, when
    /// paired by similarity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub similarity: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<FunctionRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<FunctionRef>,
    /// Changed declarations, such as parameter count.
    pub header_changes: Vec<String>,
    /// Bounded previews of constant-pool values only in the old function.
    pub constants_removed: Vec<String>,
    /// Bounded previews of constant-pool values only in the new function.
    pub constants_added: Vec<String>,
    pub instruction_hunks: Vec<InstructionHunk>,
    pub jump_changes: Vec<JumpChange>,
    /// Aligned instructions that differ only in register numbers.
    pub register_only_changes: usize,
    /// Present when the report's size limit left entries out of the lists above.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted: Option<Omitted>,
    /// False when a limit stopped instruction alignment, so the hunk is one coarse block.
    pub alignment_complete: bool,
}

impl FunctionDiff {
    fn empty(status: FunctionStatus) -> Self {
        Self {
            status,
            matched_by: None,
            similarity: None,
            old: None,
            new: None,
            header_changes: Vec::new(),
            constants_removed: Vec::new(),
            constants_added: Vec::new(),
            instruction_hunks: Vec::new(),
            jump_changes: Vec::new(),
            register_only_changes: 0,
            omitted: None,
            alignment_complete: true,
        }
    }
}

/// Function counts for the whole comparison.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AlignmentSummary {
    pub old_functions: usize,
    pub new_functions: usize,
    pub unchanged: usize,
    pub changed: usize,
    pub registers_only: usize,
    pub renamed: usize,
    pub moved: usize,
    pub added: usize,
    pub removed: usize,
}

/// Function-aligned comparison report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AlignedDiff {
    pub old_sha256: String,
    pub new_sha256: String,
    pub old_profile: String,
    pub new_profile: String,
    /// Changed chunk-level fields.
    pub header_changes: Vec<String>,
    pub summary: AlignmentSummary,
    /// Functions with a difference, parents before children, removed functions last.
    pub functions: Vec<FunctionDiff>,
    /// No difference in compared content. Never a claim of equal behavior.
    pub is_identical: bool,
    /// False when a limit stopped matching or alignment, or left entries out of the report.
    pub is_complete: bool,
    /// Content this comparison never looks at.
    pub not_compared: Vec<String>,
}

/// Failure to run an aligned comparison.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AlignError {
    #[error("function alignment is defined only for Lua 5.1 chunks, not '{0}'")]
    UnsupportedDialect(String),
}

#[derive(Clone, Copy)]
enum Field {
    Register(u16),
    Constant(usize),
    Upvalue(u16),
    Child(usize),
    Immediate(i64),
    Jump(usize),
    /// Last register of a range, and how far it is past the first. The length is content;
    /// where the range starts is allocation.
    RangeEnd(u16, i64),
}

struct Decoded {
    name: &'static str,
    code: i64,
    fields: Vec<Field>,
}

fn rk(value: u16) -> Field {
    if value & 0x100 == 0 {
        Field::Register(value)
    } else {
        Field::Constant(usize::from(value & 0xff))
    }
}

fn decode(proto: &Prototype, pc: usize, role: Lua51PhysicalRole) -> Decoded {
    use Field::{Child, Constant, Immediate, Jump, RangeEnd, Register, Upvalue};
    let word = &proto.instructions[pc];
    let raw = RawInstruction51::from_word(word);
    let (a, b) = (Register(u16::from(raw.a)), Register(raw.b));
    let imm = |value: u16| Immediate(i64::from(value));
    match role {
        Lua51PhysicalRole::ClosureBinding { .. } => {
            let (name, field) = if raw.opcode == Some(Opcode51::Move) {
                ("capture-register", b)
            } else {
                ("capture-upvalue", Upvalue(raw.b))
            };
            return Decoded {
                name,
                code: 100,
                fields: vec![field],
            };
        }
        Lua51PhysicalRole::SetlistExtra { .. } => {
            return Decoded {
                name: "setlist-extra",
                code: 101,
                fields: vec![Immediate(i64::from(word.raw_word))],
            };
        }
        Lua51PhysicalRole::Instruction => {}
    }
    let Some(op) = raw.opcode else {
        return Decoded {
            name: "UNKNOWN",
            code: 102,
            fields: vec![Immediate(i64::from(word.raw_word))],
        };
    };
    let jump = Jump(usize::try_from(pc as i64 + 1 + i64::from(raw.sbx)).unwrap_or(usize::MAX));
    let fields = match op {
        Opcode51::Move | Opcode51::Unm | Opcode51::Not | Opcode51::Len => vec![a, b],
        Opcode51::LoadK | Opcode51::GetGlobal | Opcode51::SetGlobal => {
            vec![a, Constant(raw.bx as usize)]
        }
        Opcode51::LoadBool => vec![a, imm(raw.b), imm(raw.c)],
        Opcode51::LoadNil => {
            vec![a, RangeEnd(raw.b, i64::from(raw.b) - i64::from(raw.a))]
        }
        Opcode51::GetUpval | Opcode51::SetUpval => vec![a, Upvalue(raw.b)],
        Opcode51::GetTable | Opcode51::SelfOp => vec![a, b, rk(raw.c)],
        Opcode51::SetTable
        | Opcode51::Add
        | Opcode51::Sub
        | Opcode51::Mul
        | Opcode51::Div
        | Opcode51::Mod
        | Opcode51::Pow => vec![a, rk(raw.b), rk(raw.c)],
        Opcode51::NewTable | Opcode51::Call | Opcode51::TailCall | Opcode51::SetList => {
            vec![a, imm(raw.b), imm(raw.c)]
        }
        Opcode51::Concat => {
            vec![a, b, RangeEnd(raw.c, i64::from(raw.c) - i64::from(raw.b))]
        }
        Opcode51::Jmp => vec![jump],
        Opcode51::Eq | Opcode51::Lt | Opcode51::Le => {
            vec![Immediate(i64::from(raw.a)), rk(raw.b), rk(raw.c)]
        }
        Opcode51::Test => vec![a, imm(raw.c)],
        Opcode51::TestSet => vec![a, b, imm(raw.c)],
        Opcode51::Return | Opcode51::VarArg => vec![a, imm(raw.b)],
        Opcode51::ForLoop | Opcode51::ForPrep => vec![a, jump],
        Opcode51::TForLoop => vec![a, imm(raw.c)],
        Opcode51::Close => vec![a],
        Opcode51::Closure => vec![a, Child(raw.bx as usize)],
    };
    Decoded {
        name: op.name(),
        code: op as i64,
        fields,
    }
}

/// Assigns equal small numbers to equal content across both chunks.
#[derive(Default)]
struct Interner {
    constants: HashMap<Vec<u8>, u32>,
    tokens: HashMap<Vec<i64>, u32>,
}

impl Interner {
    fn token(&mut self, key: Vec<i64>) -> u32 {
        let next = self.tokens.len() as u32;
        *self.tokens.entry(key).or_insert(next)
    }

    fn constant(&mut self, value: &ConstantValue, unify_numbers: bool) -> u32 {
        let next = self.constants.len() as u32;
        let key = constant_key(value, unify_numbers);
        *self.constants.entry(key).or_insert(next)
    }
}

/// Bytes that are equal exactly when two constants count as equal.
fn constant_key(value: &ConstantValue, unify_numbers: bool) -> Vec<u8> {
    let number = |tag: u8, bits: u64| {
        let mut key = vec![tag];
        key.extend_from_slice(&bits.to_be_bytes());
        key
    };
    match value {
        ConstantValue::Nil => vec![0],
        ConstantValue::Boolean(v) => vec![1, u8::from(*v)],
        // Profiles that store whole numbers differently still mean the same number.
        ConstantValue::Integer { val, .. }
            if unify_numbers && (*val as f64) as i128 == i128::from(*val) =>
        {
            number(3, (*val as f64).to_bits())
        }
        ConstantValue::Integer { val, .. } => number(2, *val as u64),
        // Widening a 4-byte NaN can change its bits, so the stored bytes count too.
        ConstantValue::Float {
            val,
            raw_hex,
            is_nan,
            ..
        } => {
            let mut key = number(3, val.to_bits());
            if *is_nan {
                key.extend_from_slice(raw_hex.as_bytes());
            }
            key
        }
        ConstantValue::ShortString(s) | ConstantValue::LongString(s) => {
            let mut key = vec![4];
            key.extend_from_slice(&s.raw_bytes);
            key
        }
    }
}

/// Where the parent stores a new closure. Compared by exact constant, never by preview.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct StoredName {
    is_field: bool,
    constant: u32,
}

struct Function<'a> {
    proto: &'a Prototype,
    children: Vec<usize>,
    name: Option<StoredName>,
    /// Bounded display form of `name`.
    stored_as: Option<String>,
    constants: Vec<u32>,
    /// Instruction content without register numbers, jump distances or child identity.
    shape: Vec<u32>,
    /// `shape` with register numbers.
    placed: Vec<u32>,
    /// Child index for CLOSURE instructions.
    child_at: BTreeMap<usize, usize>,
    jump_at: BTreeMap<usize, usize>,
    /// Content of this function and everything nested in it.
    digest: u32,
    /// Orders functions by content. Unlike `digest`, it doesn't depend on which function was
    /// read first. Functions with equal digests can differ here, so it never decides equality.
    rank: [u8; 32],
    /// Children in the order CLOSURE instructions first reach them, then the unreached
    /// ones by content. Independent of how the compiler numbered them.
    ordered_children: Vec<usize>,
}

fn stored_name(
    proto: &Prototype,
    constants: &[u32],
    roles: &[Lua51PhysicalRole],
    pc: usize,
) -> Option<(StoredName, String)> {
    let register = RawInstruction51::from_word(&proto.instructions[pc]).a;
    let store_pc = (pc + 1..roles.len()).find(|&next| roles[next].is_executable())?;
    let raw = RawInstruction51::from_word(&proto.instructions[store_pc]);
    let (is_field, index) = match raw.opcode? {
        Opcode51::SetGlobal if raw.a == register => (false, raw.bx as usize),
        Opcode51::SetTable if raw.c == u16::from(register) && raw.b & 0x100 != 0 => {
            (true, usize::from(raw.b & 0xff))
        }
        _ => return None,
    };
    let (ConstantValue::ShortString(s) | ConstantValue::LongString(s)) =
        &proto.constants.get(index)?.value
    else {
        return None;
    };
    let is_plain = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let text = if s.raw_bytes.len() <= 64 && s.raw_bytes.iter().all(is_plain) {
        String::from_utf8_lossy(&s.raw_bytes).into_owned()
    } else {
        render_byte_string(&s.raw_bytes)
    };
    let name = StoredName {
        is_field,
        constant: constants[index],
    };
    Some((name, if is_field { format!(".{text}") } else { text }))
}

fn index<'a>(
    proto: &'a Prototype,
    stored: Option<(StoredName, String)>,
    unify_numbers: bool,
    interner: &mut Interner,
    out: &mut Vec<Function<'a>>,
) -> usize {
    let slot = out.len();
    let (name, stored_as) = stored.unzip();
    out.push(Function {
        proto,
        children: Vec::new(),
        name,
        stored_as,
        constants: Vec::new(),
        shape: Vec::new(),
        placed: Vec::new(),
        child_at: BTreeMap::new(),
        jump_at: BTreeMap::new(),
        digest: 0,
        rank: [0; 32],
        ordered_children: Vec::new(),
    });
    let roles = discover_roles_lua51(proto).roles;
    let constants: Vec<u32> = proto
        .constants
        .iter()
        .map(|k| interner.constant(&k.value, unify_numbers))
        .collect();
    let (mut shape, mut placed) = (Vec::new(), Vec::new());
    let (mut child_at, mut jump_at) = (BTreeMap::new(), BTreeMap::new());
    let mut names: Vec<Option<(StoredName, String)>> = vec![None; proto.protos.len()];
    for (pc, role) in roles.iter().enumerate() {
        let decoded = decode(proto, pc, *role);
        let skips = decoded.code == Opcode51::LoadBool as i64
            && RawInstruction51::from_word(&proto.instructions[pc]).c != 0;
        if skips {
            jump_at.insert(pc, pc + 2);
        }
        let mut key = vec![decoded.code];
        let mut placed_key = vec![-1];
        for field in &decoded.fields {
            let (tag, value) = match *field {
                Field::Register(r) => {
                    placed_key.push(i64::from(r));
                    (0, 0)
                }
                Field::Constant(k) => match constants.get(k) {
                    Some(id) => (1, i64::from(*id)),
                    None => (2, k as i64),
                },
                Field::Upvalue(u) => (3, i64::from(u)),
                Field::Immediate(v) => (4, v),
                Field::RangeEnd(_, length) => (7, length),
                Field::Child(child) => {
                    child_at.insert(pc, child);
                    if let Some(name @ None) = names.get_mut(child) {
                        *name = stored_name(proto, &constants, &roles, pc);
                    }
                    (5, 0)
                }
                Field::Jump(target) => {
                    jump_at.insert(pc, target);
                    (6, 0)
                }
            };
            key.extend([tag, value]);
        }
        let token = interner.token(key);
        placed_key.push(i64::from(token));
        shape.push(token);
        placed.push(interner.token(placed_key));
    }
    let children: Vec<usize> = proto
        .protos
        .iter()
        .zip(names)
        .map(|(child, name)| index(child, name, unify_numbers, interner, out))
        .collect();

    let mut pool = constants.clone();
    pool.sort_unstable();
    let mut key = vec![
        -2,
        i64::from(proto.numparams),
        i64::from(proto.is_vararg),
        i64::from(proto.maxstacksize),
        proto.upvalues.len() as i64,
        pool.len() as i64,
    ];
    key.extend(pool.iter().map(|&k| i64::from(k)));
    // Two instructions that create the same child differ from two that create equal
    // children, so each site also records which child it means, numbered by first use.
    let mut first_use: HashMap<usize, i64> = HashMap::new();
    let mut ordered_children = Vec::new();
    for (pc, token) in placed.iter().enumerate() {
        key.push(i64::from(*token));
        if let Some(target) = jump_at.get(&pc) {
            key.push(*target as i64 - pc as i64);
        }
        if let Some(&child) = child_at.get(&pc).and_then(|&c| children.get(c)) {
            let next = first_use.len() as i64;
            let ordinal = *first_use.entry(child).or_insert_with(|| {
                ordered_children.push(child);
                next
            });
            key.extend([ordinal, i64::from(out[child].digest)]);
        }
    }
    let mut unreached: Vec<usize> = children.clone();
    unreached.retain(|child| !first_use.contains_key(child));
    unreached.sort_by_key(|&child| out[child].digest);
    key.push(-3);
    key.extend(unreached.iter().map(|&child| i64::from(out[child].digest)));
    unreached.sort_by_key(|&child| out[child].rank);
    let mut rank = Sha256::new();
    for size in [
        usize::from(proto.numparams),
        usize::from(proto.is_vararg),
        usize::from(proto.maxstacksize),
        proto.upvalues.len(),
        proto.constants.len(),
        proto.instructions.len(),
    ] {
        rank.update((size as u64).to_be_bytes());
    }
    for constant in &proto.constants {
        let bytes = constant_key(&constant.value, unify_numbers);
        rank.update((bytes.len() as u64).to_be_bytes());
        rank.update(bytes);
    }
    for (pc, word) in proto.instructions.iter().enumerate() {
        match child_at.get(&pc).and_then(|&c| children.get(c)) {
            Some(child) => {
                rank.update((word.raw_word & 0x3fff).to_be_bytes());
                rank.update(first_use[child].to_be_bytes());
                rank.update(out[*child].rank);
            }
            None => rank.update(word.raw_word.to_be_bytes()),
        }
    }
    for &child in &unreached {
        rank.update(out[child].rank);
    }
    ordered_children.extend(unreached);
    let digest = interner.token(key);
    let function = &mut out[slot];
    function.children = children;
    function.constants = constants;
    function.shape = shape;
    function.placed = placed;
    function.child_at = child_at;
    function.jump_at = jump_at;
    function.digest = digest;
    function.rank = rank.finalize().into();
    function.ordered_children = ordered_children;
    slot
}

struct Pairing {
    old: usize,
    new: usize,
    basis: MatchBasis,
    similarity: Option<f64>,
}

/// What is left of the limits shared by the whole comparison.
struct Budget {
    work: usize,
    listed: usize,
}

impl Budget {
    /// How many of `wanted` entries may still be listed, and how many must be left out.
    fn list(&mut self, wanted: usize) -> (usize, usize) {
        let shown = wanted.min(self.listed);
        self.listed -= shown;
        (shown, wanted - shown)
    }
}

struct Matcher<'a, 'b> {
    old: &'b [Function<'a>],
    new: &'b [Function<'a>],
    old_unpaired: Unpaired,
    new_unpaired: Unpaired,
    budget: Budget,
    complete: bool,
}

/// How many copies of each content one side still has to pair, in total and by name.
#[derive(Default)]
struct Unpaired {
    copies: HashMap<u32, usize>,
    named: HashMap<(u32, Option<StoredName>), usize>,
}

impl Unpaired {
    fn new(functions: &[Function<'_>]) -> Self {
        let mut unpaired = Self::default();
        for f in functions {
            *unpaired.copies.entry(f.digest).or_default() += 1;
            *unpaired.named.entry((f.digest, f.name)).or_default() += 1;
        }
        unpaired
    }

    fn remove(&mut self, f: &Function<'_>) {
        for count in [
            self.copies.get_mut(&f.digest),
            self.named.get_mut(&(f.digest, f.name)),
        ]
        .into_iter()
        .flatten()
        {
            *count = count.saturating_sub(1);
        }
    }

    /// The functions in `left` that `self`'s side can spare for an inexact match, because
    /// the `other` side has too few exact copies for all of them. A copy is spared only when
    /// the other side also lacks one with its name.
    fn spare(&self, other: &Self, functions: &[Function<'_>], left: &[usize]) -> Vec<usize> {
        let copies = |side: &Self, digest| side.copies.get(&digest).copied().unwrap_or(0);
        let named = |side: &Self, key| side.named.get(&key).copied().unwrap_or(0);
        let (mut surplus, mut unnamed) = (HashMap::new(), HashMap::new());
        let mut spared = Vec::new();
        // Among equals the first ones created keep the exact copies.
        for &f in left.iter().rev() {
            let digest = functions[f].digest;
            let key = (digest, functions[f].name);
            let surplus = surplus
                .entry(digest)
                .or_insert_with(|| copies(self, digest).saturating_sub(copies(other, digest)));
            let unnamed = unnamed
                .entry(key)
                .or_insert_with(|| named(self, key).saturating_sub(named(other, key)));
            if *surplus > 0 && *unnamed > 0 {
                *surplus -= 1;
                *unnamed -= 1;
                spared.push(f);
            }
        }
        spared.reverse();
        spared
    }
}

impl Matcher<'_, '_> {
    fn spend(&mut self, steps: usize) -> bool {
        if self.budget.work < steps {
            self.complete = false;
            return false;
        }
        self.budget.work -= steps;
        true
    }

    /// Pair the children of two paired functions. Unpaired children stay unpaired.
    fn pair_children(&mut self, old_parent: usize, new_parent: usize) -> Vec<Pairing> {
        let (olds, news) = (self.old, self.new);
        let mut old_left = olds[old_parent].ordered_children.clone();
        let mut new_left = news[new_parent].ordered_children.clone();
        let mut pairs = Vec::new();

        // How many instructions that match, child identity aside, create both children.
        let shape = |f: &Function<'_>| -> Vec<u64> { f.shape.iter().map(|&t| t.into()).collect() };
        let (a, b) = (&olds[old_parent], &news[new_parent]);
        let mut shared_sites: HashMap<(usize, usize), usize> = HashMap::new();
        if !old_left.is_empty() && !new_left.is_empty() {
            let sites = align(&shape(a), &shape(b), &mut self.budget.work).unwrap_or_default();
            let child = |f: &Function<'_>, pc| {
                f.child_at
                    .get(&pc)
                    .and_then(|&c| f.children.get(c))
                    .copied()
            };
            for (x, y) in sites {
                if let (Some(o), Some(n)) = (child(a, x), child(b, y)) {
                    *shared_sites.entry((o, n)).or_default() += 1;
                }
            }
        }
        let place = |children: &[usize]| -> HashMap<usize, usize> {
            children
                .iter()
                .enumerate()
                .map(|(at, &f)| (f, at))
                .collect()
        };
        let (old_place, new_place) = (place(&old_left), place(&new_left));
        let mut by_sites: Vec<(usize, usize)> = shared_sites
            .keys()
            .copied()
            .filter(|&(o, n)| olds[o].digest == news[n].digest)
            .collect();
        by_sites.sort_unstable_by_key(|pair| {
            let sites = std::cmp::Reverse(shared_sites[pair]);
            (sites, old_place[&pair.0], new_place[&pair.1])
        });

        // Equal content first. Among equal functions prefer the same name, then the most
        // shared creating instructions, then order of first use.
        let (mut used_old, mut used_new) = (HashSet::new(), HashSet::new());
        for by_name in [true, false] {
            let key = |f: &Function<'_>| (f.digest, if by_name { f.name } else { None });
            let mut exact = Vec::new();
            for &(o, n) in &by_sites {
                if key(&olds[o]) == key(&news[n])
                    && !used_old.contains(&o)
                    && !used_new.contains(&n)
                {
                    used_old.insert(o);
                    used_new.insert(n);
                    exact.push((o, n));
                }
            }
            let mut waiting: HashMap<_, VecDeque<usize>> = HashMap::new();
            for &n in new_left.iter().filter(|n| !used_new.contains(n)) {
                waiting.entry(key(&news[n])).or_default().push_back(n);
            }
            for &o in &old_left {
                if used_old.contains(&o) {
                    continue;
                }
                let queue = waiting.get_mut(&key(&olds[o]));
                if let Some(n) = queue.and_then(VecDeque::pop_front) {
                    used_old.insert(o);
                    used_new.insert(n);
                    exact.push((o, n));
                }
            }
            for (o, n) in exact {
                for f in subtree(olds, o) {
                    self.old_unpaired.remove(&olds[f]);
                }
                for f in subtree(news, n) {
                    self.new_unpaired.remove(&news[f]);
                }
                pairs.push(Pairing {
                    old: o,
                    new: n,
                    basis: MatchBasis::Content,
                    similarity: None,
                });
            }
        }
        old_left.retain(|o| !used_old.contains(o));
        new_left.retain(|n| !used_new.contains(n));

        let unique = |functions: &[Function<'_>], left: &[usize]| {
            let mut names: HashMap<StoredName, Option<usize>> = HashMap::new();
            for &f in left {
                if let Some(name) = functions[f].name {
                    names
                        .entry(name)
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(f));
                }
            }
            names
        };
        let new_names = unique(news, &new_left);
        let old_names = unique(olds, &old_left);
        let mut taken = HashSet::new();
        old_left.retain(|&o| {
            let Some(name) = olds[o].name else {
                return true;
            };
            match (old_names.get(&name), new_names.get(&name)) {
                (Some(Some(_)), Some(Some(n))) => {
                    taken.insert(*n);
                    self.old_unpaired.remove(&olds[o]);
                    self.new_unpaired.remove(&news[*n]);
                    pairs.push(Pairing {
                        old: o,
                        new: *n,
                        basis: MatchBasis::Name,
                        similarity: None,
                    });
                    false
                }
                _ => true,
            }
        });
        new_left.retain(|n| !taken.contains(n));

        // A function whose exact copy sits under another parent has moved. Reserve both ends
        // of the move, so that a merely similar neighbor can't claim either.
        let spare_old = self.old_unpaired.spare(&self.new_unpaired, olds, &old_left);
        let spare_new = self.new_unpaired.spare(&self.old_unpaired, news, &new_left);
        let (old_left, new_left) = (spare_old, spare_new);

        let mut candidates = Vec::new();
        let sorted = |functions: &[Function<'_>], f: usize| {
            let mut tokens = functions[f].shape.clone();
            tokens.extend(functions[f].children.iter().map(|&c| functions[c].digest));
            tokens.sort_unstable();
            tokens
        };
        let total = |functions: &[Function<'_>], left: &[usize]| -> usize {
            let sizes = left.iter().map(|&f| &functions[f]);
            sizes.map(|f| f.shape.len() + f.children.len()).sum()
        };
        // Reading both token lists for every pair, plus storing and sorting the pair.
        let cost = total(olds, &old_left)
            .saturating_mul(new_left.len())
            .saturating_add(total(news, &new_left).saturating_mul(old_left.len()))
            .saturating_add(
                old_left
                    .len()
                    .saturating_mul(new_left.len())
                    .saturating_mul(CANDIDATE_COST),
            );
        if !old_left.is_empty() && !new_left.is_empty() && self.spend(cost) {
            let old_tokens: Vec<_> = old_left.iter().map(|&o| sorted(olds, o)).collect();
            let new_tokens: Vec<_> = new_left.iter().map(|&n| sorted(news, n)).collect();
            for (i, a) in old_tokens.iter().enumerate() {
                for (j, b) in new_tokens.iter().enumerate() {
                    let score = shared_share(a, b);
                    if score >= MIN_SIMILARITY {
                        let pair = (old_left[i], new_left[j]);
                        let sites = shared_sites.get(&pair).copied().unwrap_or(0);
                        candidates.push((score, sites, i, j));
                    }
                }
            }
        }
        // Ties go to the candidates nearest in order, whichever file is the old one.
        candidates.sort_by(|a, b| {
            let order = |c: &(f64, usize, usize, usize)| (c.2.abs_diff(c.3), c.2 + c.3, c.2);
            let better = b.0.total_cmp(&a.0).then(b.1.cmp(&a.1));
            better.then_with(|| order(a).cmp(&order(b)))
        });
        let (mut used_old, mut used_new) =
            (vec![false; old_left.len()], vec![false; new_left.len()]);
        for (score, _, i, j) in candidates {
            if used_old[i] || used_new[j] {
                continue;
            }
            (used_old[i], used_new[j]) = (true, true);
            self.old_unpaired.remove(&olds[old_left[i]]);
            self.new_unpaired.remove(&news[new_left[j]]);
            pairs.push(Pairing {
                old: old_left[i],
                new: new_left[j],
                basis: MatchBasis::Similarity,
                similarity: Some((score * 1000.0).round() / 1000.0),
            });
        }
        pairs
    }
}

/// Twice the shared token count over the total token count, for sorted inputs.
fn shared_share(a: &[u32], b: &[u32]) -> f64 {
    let (mut i, mut j, mut shared) = (0, 0, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
        }
    }
    2.0 * shared as f64 / (a.len() + b.len()).max(1) as f64
}

/// Shortest edit alignment: pairs of equal positions in increasing order.
/// `None` when the edit or step limit is reached.
fn align(a: &[u64], b: &[u64], work: &mut usize) -> Option<Vec<(usize, usize)>> {
    let prefix = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let suffix = a[prefix..]
        .iter()
        .rev()
        .zip(b[prefix..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let (am, bm) = (&a[prefix..a.len() - suffix], &b[prefix..b.len() - suffix]);
    let (n, m) = (am.len(), bm.len());
    let mut matches: Vec<(usize, usize)> = (0..prefix).map(|i| (i, i)).collect();

    // Myers' greedy algorithm. Row d holds the furthest old position on each diagonal.
    let mut rows: Vec<Vec<usize>> = Vec::new();
    let mut found = None;
    'search: for d in 0..=(n + m).min(MAX_EDITS) {
        let mut row = vec![0usize; 2 * d + 1];
        for step in 0..=d {
            let k = 2 * step; // diagonal k - d
            let mut x = match rows.last() {
                None => 0,
                Some(previous) => {
                    // Previous row covers diagonals -(d-1)..=(d-1).
                    let down = previous.get(k).copied();
                    let right = k
                        .checked_sub(2)
                        .and_then(|i| previous.get(i))
                        .map(|x| x + 1);
                    match (down, right) {
                        (Some(down), Some(right)) => down.max(right),
                        (Some(down), None) => down,
                        (None, Some(right)) => right,
                        (None, None) => 0,
                    }
                }
            };
            // y = x - diagonal; an x past either end cannot extend.
            let y_of = |x: usize| (x + d).checked_sub(k);
            let start = x;
            while let Some(y) = y_of(x) {
                if x < n && y < m && am[x] == bm[y] {
                    x += 1;
                } else {
                    break;
                }
            }
            *work = work.checked_sub(x.saturating_sub(start) + 1)?;
            row[k] = x;
            if x == n && y_of(x) == Some(m) {
                rows.push(row);
                found = Some((d, k));
                break 'search;
            }
        }
        rows.push(row);
    }
    let (mut d, mut k) = found?;
    let mut middle = Vec::new();
    let mut x = rows[d][k];
    loop {
        let entry = if d == 0 {
            0
        } else {
            let previous = &rows[d - 1];
            let down = previous.get(k).copied();
            let right = k
                .checked_sub(2)
                .and_then(|i| previous.get(i))
                .map(|x| x + 1);
            down.max(right).unwrap_or(0)
        };
        while x > entry {
            x -= 1;
            middle.push((prefix + x, prefix + x + d - k));
        }
        if d == 0 {
            break;
        }
        let previous = &rows[d - 1];
        let down = previous.get(k).copied();
        let right = k
            .checked_sub(2)
            .and_then(|i| previous.get(i))
            .map(|x| x + 1);
        if right.is_some() && right >= down {
            k -= 2;
            x = entry - 1;
        } else {
            x = entry;
        }
        d -= 1;
    }
    middle.reverse();
    matches.extend(middle);
    matches.extend((0..suffix).map(|i| (a.len() - suffix + i, b.len() - suffix + i)));
    Some(matches)
}

fn describe(proto: &Prototype, roles: &[Lua51PhysicalRole], pc: usize) -> InstructionRef {
    let decoded = decode(proto, pc, roles[pc]);
    let mut text = decoded.name.to_string();
    for field in decoded.fields {
        text.push(' ');
        text.push_str(&match field {
            Field::Register(r) | Field::RangeEnd(r, _) => format!("R{r}"),
            Field::Constant(k) => proto
                .constants
                .get(k)
                .map_or_else(|| format!("K{k}?"), |c| preview(&c.value)),
            Field::Upvalue(u) => format!("U{u}"),
            Field::Child(c) => format!("{}", proto.path.child(c)),
            Field::Immediate(v) => v.to_string(),
            Field::Jump(target) => format!("->{target}"),
        });
    }
    InstructionRef {
        pc,
        byte_offset: proto.instructions[pc].source.byte_offset,
        text,
    }
}

fn function_ref(function: &Function<'_>) -> FunctionRef {
    FunctionRef {
        id: function.proto.id.clone(),
        stored_as: function.stored_as.clone(),
        line_defined: function.proto.line_defined,
        instruction_count: function.proto.instructions.len(),
    }
}

/// Bounded constant preview. NaN has many encodings, so it also shows its stored bytes.
fn preview(value: &ConstantValue) -> String {
    let text = render_constant(value);
    match value {
        ConstantValue::Float {
            is_nan: true,
            raw_hex,
            ..
        } => format!("{text} (0x{raw_hex})"),
        _ => text,
    }
}

/// Constant values with more copies in `a` than in `b`, in pool order, and how many more
/// the budget left out.
fn only_in(
    a: &Function<'_>,
    b: Option<&Function<'_>>,
    budget: &mut Budget,
) -> (Vec<String>, usize) {
    let mut other: HashMap<u32, usize> = HashMap::new();
    for id in b.iter().flat_map(|b| &b.constants) {
        *other.entry(*id).or_default() += 1;
    }
    let (mut list, mut omitted) = (Vec::new(), 0);
    for (id, constant) in a.constants.iter().zip(&a.proto.constants) {
        match other.get_mut(id) {
            Some(count) if *count > 0 => *count -= 1,
            _ if budget.list(1).0 == 1 => list.push(preview(&constant.value)),
            _ => omitted += 1,
        }
    }
    (list, omitted)
}

fn one_sided(function: &Function<'_>, status: FunctionStatus, budget: &mut Budget) -> FunctionDiff {
    let (constants, left_out) = only_in(function, None, budget);
    let mut diff = FunctionDiff::empty(status);
    let mut omitted = Omitted::default();
    if status == FunctionStatus::Added {
        diff.new = Some(function_ref(function));
        diff.constants_added = constants;
        omitted.added_constants = left_out;
    } else {
        diff.old = Some(function_ref(function));
        diff.constants_removed = constants;
        omitted.removed_constants = left_out;
    }
    diff.omitted = Some(omitted).filter(|omitted| *omitted != Omitted::default());
    diff
}

/// Compare one pair. `None` means no difference beyond nested functions.
fn compare_pair(
    a: &Function<'_>,
    b: &Function<'_>,
    pair: &Pairing,
    child_ids: (&HashMap<usize, u64>, &HashMap<usize, u64>),
    budget: &mut Budget,
) -> Option<FunctionDiff> {
    let tokens = |f: &Function<'_>, ids: &HashMap<usize, u64>, side: u64| -> Vec<u64> {
        let mut tokens: Vec<u64> = f.shape.iter().map(|&t| u64::from(t)).collect();
        for (&pc, &child) in &f.child_at {
            tokens[pc] = f.children.get(child).map_or(side << 61, |slot| {
                ids.get(slot).copied().unwrap_or(side << 61 | *slot as u64)
            });
        }
        tokens
    };
    let a_tokens = tokens(a, child_ids.0, 1);
    let b_tokens = tokens(b, child_ids.1, 2);
    let aligned = align(&a_tokens, &b_tokens, &mut budget.work);
    let alignment_complete = aligned.is_some();
    let matches = aligned.unwrap_or_default();

    let mut header_changes = Vec::new();
    let mut header = |name: &str, old: usize, new: usize| {
        if old != new {
            header_changes.push(format!("{name}: {old} -> {new}"));
        }
    };
    header(
        "parameters",
        a.proto.numparams.into(),
        b.proto.numparams.into(),
    );
    header(
        "vararg flags",
        a.proto.is_vararg.into(),
        b.proto.is_vararg.into(),
    );
    header(
        "captured variables",
        a.proto.upvalues.len(),
        b.proto.upvalues.len(),
    );
    let content_header_changes = !header_changes.is_empty();
    let stack = (a.proto.maxstacksize, b.proto.maxstacksize);
    if stack.0 != stack.1 {
        header_changes.push(format!("stack size: {} -> {}", stack.0, stack.1));
    }

    let mut omitted = Omitted::default();
    let mut instruction_hunks = Vec::new();
    let mut register_only_changes = 0;
    let mut jump_changes = Vec::new();
    let a_roles = discover_roles_lua51(a.proto).roles;
    let b_roles = discover_roles_lua51(b.proto).roles;
    let (mut i, mut j) = (0, 0);
    let end = (a_tokens.len(), b_tokens.len());
    for &(next_i, next_j) in matches.iter().chain(std::iter::once(&end)) {
        if i < next_i || j < next_j {
            let mut list = |proto: &Prototype, roles: &[Lua51PhysicalRole], from, to| {
                let (shown, left_out) = budget.list(to - from);
                let list: Vec<_> = (from..from + shown)
                    .map(|pc| describe(proto, roles, pc))
                    .collect();
                (list, left_out)
            };
            let (removed, left_out) = list(a.proto, &a_roles, i, next_i);
            omitted.removed_instructions += left_out;
            let (added, left_out) = list(b.proto, &b_roles, j, next_j);
            omitted.added_instructions += left_out;
            if !removed.is_empty() || !added.is_empty() {
                instruction_hunks.push(InstructionHunk { removed, added });
            }
        }
        (i, j) = (next_i + 1, next_j + 1);
    }
    // Where a jump lands: an aligned instruction, or a position within an unaligned run.
    // Replacing the instruction a jump lands on keeps the position and is no jump change.
    let landing = |target: usize, side: fn(&(usize, usize)) -> usize| {
        let at = matches.partition_point(|m| side(m) < target);
        if matches.get(at).is_some_and(|m| side(m) == target) {
            return (at, None);
        }
        let run_start = at.checked_sub(1).map_or(0, |last| side(&matches[last]) + 1);
        (at, Some(target - run_start))
    };
    for &(x, y) in &matches {
        if let (Some(&old_target), Some(&new_target)) = (a.jump_at.get(&x), b.jump_at.get(&y)) {
            if landing(old_target, |m| m.0) != landing(new_target, |m| m.1) {
                if budget.list(1).0 == 1 {
                    jump_changes.push(JumpChange {
                        old_pc: x,
                        new_pc: y,
                        old_target,
                        new_target,
                        registers_differ: a.placed[x] != b.placed[y],
                    });
                } else {
                    omitted.jump_changes += 1;
                }
                continue;
            }
        }
        if a.placed[x] != b.placed[y] {
            register_only_changes += 1;
        }
    }
    let (constants_removed, left_out) = only_in(a, Some(b), budget);
    omitted.removed_constants = left_out;
    let (constants_added, left_out) = only_in(b, Some(a), budget);
    omitted.added_constants = left_out;
    let omitted = Some(omitted).filter(|omitted| *omitted != Omitted::default());

    let changed = content_header_changes
        || omitted.is_some()
        || !instruction_hunks.is_empty()
        || !jump_changes.is_empty()
        || !constants_removed.is_empty()
        || !constants_added.is_empty();
    let status = if changed {
        FunctionStatus::Changed
    } else if register_only_changes > 0 || stack.0 != stack.1 {
        FunctionStatus::RegistersOnly
    } else if a.name != b.name {
        FunctionStatus::Renamed
    } else {
        return None;
    };
    Some(FunctionDiff {
        status,
        matched_by: Some(pair.basis),
        similarity: pair.similarity,
        old: Some(function_ref(a)),
        new: Some(function_ref(b)),
        header_changes,
        constants_removed,
        constants_added,
        instruction_hunks,
        jump_changes,
        register_only_changes,
        omitted,
        alignment_complete,
    })
}

fn path(function: &FunctionRef) -> Vec<usize> {
    match &function.id {
        StableId::Proto(path) => path.0.clone(),
        _ => Vec::new(),
    }
}

fn subtree(functions: &[Function<'_>], root: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut pending = vec![root];
    while let Some(f) = pending.pop() {
        out.push(f);
        pending.extend(functions[f].ordered_children.iter().rev());
    }
    out
}

/// Number of functions in each function's subtree. Children follow their parent.
fn subtree_sizes(functions: &[Function<'_>]) -> Vec<usize> {
    let mut sizes = vec![1; functions.len()];
    for f in (0..functions.len()).rev() {
        sizes[f] += functions[f]
            .children
            .iter()
            .map(|&c| sizes[c])
            .sum::<usize>();
    }
    sizes
}

/// Compare two parsed and validated Lua 5.1 chunks function by function.
///
/// Callers must validate both chunks first, as for every other analysis.
pub fn align_chunks(old: &Chunk, new: &Chunk) -> Result<AlignedDiff, AlignError> {
    for chunk in [old, new] {
        if !luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
            return Err(AlignError::UnsupportedDialect(chunk.dialect.clone()));
        }
    }
    let unify_numbers = old.dialect != new.dialect;
    let mut interner = Interner::default();
    let (mut olds, mut news): (Vec<Function<'_>>, Vec<Function<'_>>) = (Vec::new(), Vec::new());
    index(
        &old.main_proto,
        None,
        unify_numbers,
        &mut interner,
        &mut olds,
    );
    index(
        &new.main_proto,
        None,
        unify_numbers,
        &mut interner,
        &mut news,
    );
    drop(interner);

    let mut header_changes = Vec::new();
    if old.dialect != new.dialect {
        header_changes.push(format!("profile: {} -> {}", old.dialect, new.dialect));
    }
    let layout = |chunk: &Chunk| {
        let interpretation = chunk.interpretation.as_ref();
        interpretation.and_then(|i| i.validated_layout.clone())
    };
    if layout(old) != layout(new) {
        let shown = |chunk: &Chunk| layout(chunk).unwrap_or_else(|| "unknown".to_string());
        header_changes.push(format!("layout: {} -> {}", shown(old), shown(new)));
    }
    if old.trailing_bytes != new.trailing_bytes {
        header_changes.push("trailing bytes changed".to_string());
    }

    let mut summary = AlignmentSummary {
        old_functions: olds.len(),
        new_functions: news.len(),
        ..AlignmentSummary::default()
    };
    let mut matcher = Matcher {
        old: &olds,
        new: &news,
        old_unpaired: Unpaired::new(&olds),
        new_unpaired: Unpaired::new(&news),
        budget: Budget {
            work: WORK_BUDGET,
            listed: MAX_LISTED,
        },
        complete: true,
    };
    let mut functions = Vec::new();
    let (mut lost, mut gained): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
    let mut next_pair_id = 0u64;
    let mut pending = vec![Pairing {
        old: 0,
        new: 0,
        basis: MatchBasis::Root,
        similarity: None,
    }];
    while let Some(pair) = pending.pop() {
        let (a, b) = (&olds[pair.old], &news[pair.new]);
        if a.digest == b.digest {
            // Equal content, nested functions included, so only the name can differ.
            let size = subtree(&olds, pair.old).len();
            if a.name == b.name {
                summary.unchanged += size;
            } else {
                summary.unchanged += size - 1;
                functions.push(FunctionDiff {
                    matched_by: Some(pair.basis),
                    similarity: pair.similarity,
                    old: Some(function_ref(a)),
                    new: Some(function_ref(b)),
                    ..FunctionDiff::empty(FunctionStatus::Renamed)
                });
            }
            continue;
        }
        let mut children = matcher.pair_children(pair.old, pair.new);
        // Pairing one parent's children can use up copies another parent would match, so
        // parents take their turn in order of first use, not in the order they are numbered.
        let turn: HashMap<usize, usize> = b.ordered_children.iter().copied().zip(0..).collect();
        children.sort_by_key(|p| turn[&p.new]);
        let (mut old_ids, mut new_ids) = (HashMap::new(), HashMap::new());
        for child in &children {
            next_pair_id += 1;
            let id = 1 << 59 | next_pair_id;
            old_ids.insert(child.old, id);
            new_ids.insert(child.new, id);
        }
        lost.extend(
            a.ordered_children
                .iter()
                .filter(|c| !old_ids.contains_key(c)),
        );
        gained.extend(
            b.ordered_children
                .iter()
                .filter(|c| !new_ids.contains_key(c)),
        );
        match compare_pair(a, b, &pair, (&old_ids, &new_ids), &mut matcher.budget) {
            Some(diff) => {
                matcher.complete &= diff.alignment_complete;
                functions.push(diff);
            }
            None => summary.unchanged += 1,
        }
        pending.extend(children.into_iter().rev());
    }

    // Whole functions that only changed parent, which may itself be new or gone. Largest
    // first, so that a function moves together with everything nested in it.
    let all_within = |side: &[Function<'_>], roots: &[usize]| -> Vec<usize> {
        roots.iter().flat_map(|&root| subtree(side, root)).collect()
    };
    let lost = all_within(&olds, &lost);
    let gained = all_within(&news, &gained);
    let old_sizes = subtree_sizes(&olds);
    let mut by_size = lost.clone();
    by_size.sort_by_key(|&o| std::cmp::Reverse(old_sizes[o]));
    let (mut left, mut arrived) = (HashSet::new(), HashSet::new());
    let queues = |by_name: bool| {
        let key = move |f: &Function<'_>| (f.digest, if by_name { f.name } else { None });
        let mut queues: HashMap<_, VecDeque<usize>> = HashMap::new();
        for &n in &gained {
            queues.entry(key(&news[n])).or_default().push_back(n);
        }
        (key, queues)
    };
    let (named, unnamed) = (queues(true), queues(false));
    let mut passes = [named, unnamed];
    for group in by_size.chunk_by(|&a, &b| old_sizes[a] == old_sizes[b]) {
        // Within one size, everything that can keep its name does so first.
        for (key, queues) in &mut passes {
            for &o in group {
                if left.contains(&o) {
                    continue;
                }
                let Some(queue) = queues.get_mut(&key(&olds[o])) else {
                    continue;
                };
                let next = std::iter::from_fn(|| queue.pop_front());
                let Some(n) = next.into_iter().find(|n| !arrived.contains(n)) else {
                    continue;
                };
                left.extend(subtree(&olds, o));
                arrived.extend(subtree(&news, n));
                summary.unchanged += old_sizes[o] - 1;
                functions.push(FunctionDiff {
                    matched_by: Some(MatchBasis::Content),
                    old: Some(function_ref(&olds[o])),
                    new: Some(function_ref(&news[n])),
                    ..FunctionDiff::empty(FunctionStatus::Moved)
                });
            }
        }
    }
    for &o in lost.iter().filter(|o| !left.contains(o)) {
        functions.push(one_sided(
            &olds[o],
            FunctionStatus::Removed,
            &mut matcher.budget,
        ));
    }
    for &n in gained.iter().filter(|n| !arrived.contains(n)) {
        functions.push(one_sided(
            &news[n],
            FunctionStatus::Added,
            &mut matcher.budget,
        ));
    }
    // Parents precede their children in both files. Removed functions come last.
    functions
        .sort_by_cached_key(|f| (f.new.is_none(), f.new.as_ref().or(f.old.as_ref()).map(path)));
    let same_content = olds[0].digest == news[0].digest;
    debug_assert_eq!(same_content, functions.is_empty());
    let is_complete = matcher.complete && functions.iter().all(|f| f.omitted.is_none());
    for function in &functions {
        *match function.status {
            FunctionStatus::Changed => &mut summary.changed,
            FunctionStatus::RegistersOnly => &mut summary.registers_only,
            FunctionStatus::Renamed => &mut summary.renamed,
            FunctionStatus::Moved => &mut summary.moved,
            FunctionStatus::Added => &mut summary.added,
            FunctionStatus::Removed => &mut summary.removed,
        } += 1;
    }
    Ok(AlignedDiff {
        old_sha256: old.sha256.clone(),
        new_sha256: new.sha256.clone(),
        old_profile: old.dialect.clone(),
        new_profile: new.dialect.clone(),
        is_identical: header_changes.is_empty() && same_content,
        is_complete,
        header_changes,
        summary,
        functions,
        not_compared: [
            "source names, line numbers, and names of local and captured variables",
            "unused instruction bits",
            "how a constant's value is encoded, such as a nonstandard byte for true",
            "constant-pool order and function numbering",
        ]
        .map(String::from)
        .to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::align;

    /// Longest common subsequence length by the textbook table.
    fn longest_common(a: &[u64], b: &[u64]) -> usize {
        let mut table = vec![vec![0; b.len() + 1]; a.len() + 1];
        for i in 0..a.len() {
            for j in 0..b.len() {
                table[i + 1][j + 1] = if a[i] == b[j] {
                    table[i][j] + 1
                } else {
                    table[i][j + 1].max(table[i + 1][j])
                };
            }
        }
        table[a.len()][b.len()]
    }

    #[test]
    fn alignment_is_ordered_equal_and_longest() {
        let mut state = 1u64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 33) % bound
        };
        for _ in 0..4_000 {
            let symbols = 1 + next(5);
            let a: Vec<u64> = (0..next(14)).map(|_| next(symbols)).collect();
            let b: Vec<u64> = (0..next(14)).map(|_| next(symbols)).collect();
            let mut work = usize::MAX;
            let matches = align(&a, &b, &mut work).expect("no limit reached");
            assert!(matches.iter().all(|&(i, j)| a[i] == b[j]), "{a:?} {b:?}");
            assert!(
                matches
                    .windows(2)
                    .all(|w| w[0].0 < w[1].0 && w[0].1 < w[1].1),
                "{a:?} {b:?} {matches:?}"
            );
            assert_eq!(matches.len(), longest_common(&a, &b), "{a:?} {b:?}");
        }
    }

    #[test]
    fn alignment_stops_at_its_limits() {
        let (a, b): (Vec<u64>, Vec<u64>) = ((0..3_000).collect(), (5_000..8_000).collect());
        assert!(align(&a, &b, &mut usize::MAX.clone()).is_none());
        assert!(align(&a[..50], &b[..50], &mut 100).is_none());
    }
}
