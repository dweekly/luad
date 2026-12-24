//! Bounded, evidence-linked Lua 5.1 call-argument origin analysis.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory};
use luad_core::{
    model::{ConstantValue, LuaString, Prototype},
    scalar::{render_byte_string, render_float, render_integer},
    EffectTarget, ImplicitEffect, ProtoPath, SemanticInstruction, StableId, TypedOperand,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::callees::{exceeds_state_slots, ValueWork};
use crate::cfg::reverse_postorder;
use crate::later_writes::LaterWrites;
use crate::merge_tree::MergeTree;
use crate::ControlFlowGraph;

const MAX_EXPRESSION_DEPTH: usize = 24;
const MAX_EXPRESSION_NODES: usize = 512;
const MAX_REGISTER_WINDOW: usize = 256;
const MAX_TRANSFER_STEPS: usize = 1_000_000;
const MAX_TABLE_SCAN_STEPS: usize = 64;
const MAX_TABLE_FIELDS: usize = 64;
const MAX_ALTERNATIVES: usize = 8;
/// Instructions one file may have looked back over to describe tables passed to calls.
const MAX_TABLE_LOOKBACK_STEPS: usize = 20_000_000;
/// Expression nodes and evidence IDs one file may keep for the arguments of its calls.
const MAX_ARGUMENT_NODES: usize = 2_000_000;

/// Most arguments of one chunk listed as `analysis-limit` after [`MAX_ARGUMENT_NODES`], so that
/// a call still lists its arguments. Calls past this report only how many there are.
const MAX_ARGUMENT_PLACEHOLDERS: usize = 500_000;
/// How many times a block's outgoing state may change before its still-moving slots are
/// widened to `Unknown`.
///
/// The origin lattice has unbounded height: a loop-carried `i = i + 1` merges to
/// `Alternatives[0, ADD(0, 1)]`, whose transfer yields `ADD(Alternatives[..], 1)`, which
/// the next merge adds as a further option. Each pass is strictly larger than the last, so
/// the worklist never reaches a fixpoint and terminates only by exhausting its step budget,
/// which reports every call in the prototype as `analysis-limit`. Widening bounds the
/// iteration instead, so a prototype containing a loop still resolves the expressions that
/// do converge.
const MAX_BLOCK_REVISITS: usize = 8;

/// How many entries of a list each `SETLIST` but the last stores, `LFIELDS_PER_FLUSH` in Lua.
const LIST_BATCH: usize = 50;

/// A lossless literal suitable for structural equality in an origin graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum OriginLiteral {
    Nil,
    Boolean {
        value: bool,
    },
    Integer {
        value: i64,
        raw_hex: String,
    },
    Float {
        raw_hex: String,
        is_nan: bool,
        is_inf: bool,
    },
    String {
        value: LuaString,
    },
}

impl OriginLiteral {
    /// Render one preserved origin literal in the text form the origin expressions use.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            OriginLiteral::Nil => "nil".to_string(),
            OriginLiteral::Boolean { value } => value.to_string(),
            OriginLiteral::Integer { value, .. } => render_integer(*value),
            // `OriginLiteral::Float` stores only the preserved bytes because the
            // enum derives `Eq`. Decode them back to binary64 so the scalar
            // authority owns this spelling too; a byte width other than the
            // declared four or eight is not a float this renderer can speak
            // for, so it shows the bytes.
            OriginLiteral::Float { raw_hex, .. } => match float_from_raw_hex(raw_hex) {
                Some(value) => render_float(value),
                None => format!("float({raw_hex})"),
            },
            OriginLiteral::String { value } => render_byte_string(&value.raw_bytes),
        }
    }
}

/// Decode a preserved little-endian `lua_Number` constant back to its value.
///
/// A Lua 5.1 header declares `sizeof(lua_Number)` as 4 or 8. The parser widens a
/// four-byte binary32 to binary64 exactly (`f64::from(f32)`), and this helper
/// repeats that widening so both widths reach the scalar authority as the same
/// `f64` the typed constant carries.
fn float_from_raw_hex(raw_hex: &str) -> Option<f64> {
    let bytes = hex::decode(raw_hex).ok()?;
    match bytes.len() {
        4 => {
            let bytes: [u8; 4] = bytes.try_into().ok()?;
            Some(f64::from(f32::from_bits(u32::from_le_bytes(bytes))))
        }
        8 => {
            let bytes: [u8; 8] = bytes.try_into().ok()?;
            Some(f64::from_bits(u64::from_le_bytes(bytes)))
        }
        _ => None,
    }
}

/// Closed reasons why the analysis cannot describe a value expression.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum OriginUnknownReason {
    MissingDefinition,
    ControlFlowConflict,
    DynamicKey,
    Overwritten,
    OpenArgumentWindow,
    OpenResultWindow,
    VarargValue,
    UnsupportedValue,
    UnsupportedInstruction,
    MutableCapture,
    AmbiguousCapture,
    ExpressionDepthLimit,
    ExpressionNodeLimit,
    RegisterWindowLimit,
    AnalysisLimit,
    Unreachable,
}

/// One eager, cycle-free value-expression node.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct OriginExpression {
    #[serde(flatten)]
    pub kind: OriginExpressionKind,
    /// Stable bytecode facts that establish this node.
    pub evidence: Vec<StableId>,
}

/// Factual expression kinds. Operation nodes do not imply security policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum OriginExpressionKind {
    Literal {
        #[serde(skip_serializing_if = "Option::is_none")]
        constant_id: Option<StableId>,
        value: OriginLiteral,
    },
    Parameter {
        owner: ProtoPath,
        index: u8,
    },
    Upvalue {
        owner: ProtoPath,
        index: u8,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<Arc<str>>,
    },
    Prototype {
        prototype: ProtoPath,
    },
    Global {
        name: LuaString,
    },
    Field {
        base: Box<OriginExpression>,
        key: OriginLiteral,
        #[serde(skip_serializing_if = "Option::is_none")]
        key_id: Option<StableId>,
    },
    CallResult {
        call_id: StableId,
        result_index: usize,
    },
    /// A variable of a `for` loop, described by what the loop goes over.
    LoopVariable {
        /// The instruction that starts a numeric loop, or that calls a generic loop's
        /// iterator.
        loop_id: StableId,
        loop_kind: LoopKind,
        /// Position among the variables a generic loop declares. 0 for a numeric loop.
        variable_index: usize,
        /// Start, limit and step of a numeric loop. For a generic loop, the iterator and its
        /// state, or the iterator alone when one call such as `pairs(t)` returned both.
        over: Vec<OriginExpression>,
    },
    Concat {
        parts: Vec<OriginExpression>,
    },
    Table {
        entries: Vec<OriginExpression>,
    },
    TableLiteral {
        fields: Vec<TableLiteralField>,
        incomplete: bool,
    },
    Unary {
        operator: String,
        operand: Box<OriginExpression>,
    },
    Binary {
        operator: String,
        left: Box<OriginExpression>,
        right: Box<OriginExpression>,
    },
    Alternatives {
        options: Vec<OriginExpression>,
    },
    Unknown {
        reason: OriginUnknownReason,
    },
}

/// The two forms of Lua's `for`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum LoopKind {
    /// `for i = start, limit, step do`
    Numeric,
    /// `for k, v in iterator, state do`
    Generic,
}

/// One constant-key field in a reconstructed table literal expression.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct TableLiteralField {
    pub key: OriginLiteral,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<StableId>,
    pub value: OriginExpression,
    pub evidence: Vec<StableId>,
}

/// One fixed argument position and its pre-call origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FixedArgumentOrigin {
    pub argument_index: usize,
    pub register: u8,
    pub origin: OriginExpression,
}

/// The argument window represented by a call fact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CallArgumentWindow {
    Fixed {
        arguments: Vec<FixedArgumentOrigin>,
    },
    Open {
        reason: OriginUnknownReason,
        /// Arguments at fixed registers before the open tail begins, in position order.
        ///
        /// The window stays open: this is a prefix, never the whole argument list, and is
        /// empty when the first argument is already top-dependent. A call such as
        /// `sink(cmd, "flag", helper())` has two determinable arguments that reporting only
        /// the reason discards, and for a call whose first argument is the interesting one
        /// that is the entire fact a reader wanted.
        arguments: Vec<FixedArgumentOrigin>,
        /// How many arguments the instruction passes, when it fixes the number but a limit
        /// kept them from being listed. Absent when the number itself is not known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        argument_count: Option<usize>,
    },
}

impl CallArgumentWindow {
    /// How many arguments the call passes, or `None` when the bytecode does not fix it.
    #[must_use]
    pub fn argument_count(&self) -> Option<usize> {
        match self {
            Self::Fixed { arguments } => Some(arguments.len()),
            Self::Open { argument_count, .. } => *argument_count,
        }
    }
}

/// Auditable origins for one physical `CALL` or `TAILCALL` instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CallOriginFact {
    pub call_id: StableId,
    pub proto_path: ProtoPath,
    pub pc: usize,
    pub call_kind: String,
    pub callee_register: u8,
    pub argument_window: CallArgumentWindow,
    /// Origin of the called value. Not part of the serialized fact, which leaves naming the
    /// callee to `callees`.
    #[serde(skip)]
    #[schemars(skip)]
    pub callee_origin: Option<OriginExpression>,
}

/// Whether a parameter-rooted table access reads the key or writes it.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum ParameterFieldAccess {
    Read,
    Write,
}

/// One constant-key table access whose base is a parameter of the enclosing prototype.
///
/// This is the input contract of a prototype that takes a table: which keys it reads out of
/// which parameter, and which it writes back. The base is resolved to a parameter by the same
/// dataflow that resolves call-argument origins, so a reassigned or branch-dependent base is
/// judged rather than assumed from the register number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParameterFieldFact {
    pub access_id: StableId,
    pub proto_path: ProtoPath,
    pub pc: usize,
    pub mnemonic: String,
    pub access: ParameterFieldAccess,
    /// Parameter index the accessed value is rooted at.
    pub parameter_index: u8,
    /// Path of field keys from the parameter to the accessed key, outermost first. A direct
    /// `params.name` has an empty path; `params.opts.name` has `["opts"]`.
    pub base_path: Vec<OriginLiteral>,
    pub key: OriginLiteral,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<StableId>,
    pub evidence: Vec<StableId>,
}

/// Call-argument origins for one prototype.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OriginAnalysis {
    pub proto_id: StableId,
    pub calls: Vec<CallOriginFact>,
    /// Constant-key accesses rooted at a parameter, ordered by program counter.
    pub parameter_fields: Vec<ParameterFieldFact>,
    /// True when a limit stopped the search for these accesses, so some may be missing.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub parameter_fields_incomplete: bool,
}

/// Call-argument origins for every prototype in one chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChunkOriginAnalysis {
    pub prototypes: Vec<OriginAnalysis>,
}

impl ChunkOriginAnalysis {
    /// Says that parameter field accesses may be missing, if a limit ended the search for them
    /// in any function. Unlike a call, an access that is not listed leaves nothing to carry the reason.
    #[must_use]
    pub fn limit_diagnostic(&self) -> Option<Diagnostic> {
        let mut incomplete = self
            .prototypes
            .iter()
            .filter(|prototype| prototype.parameter_fields_incomplete);
        let first = incomplete.next()?;
        let count = 1 + incomplete.count();
        Some(Diagnostic::error(
            "ANA-LIMIT-003",
            DiagnosticCategory::Analysis,
            first.proto_id.clone(),
            format!(
                "Parameter field accesses may be missing: {count} function(s) reached an analysis limit"
            ),
        ))
    }
}

type CaptureEnvironment = BTreeMap<u8, OriginExpression>;
type RegisterState = Vec<FlowValue>;

/// What the transfer of one prototype's instructions may rely on.
#[derive(Default)]
struct Environment {
    captures: CaptureEnvironment,
    /// Per call, and per write to a shared table, the registers holding a table that no other
    /// value can refer to yet.
    private_tables: BTreeMap<usize, Registers>,
    /// Per register some closure captures, the first instruction that can run afterwards.
    captured_from: BTreeMap<u8, usize>,
}

/// A set of registers that costs nothing to copy, because one is kept for every call.
#[derive(Clone, Copy, Default)]
struct Registers([u64; 4]);

impl Registers {
    fn position(register: u8) -> (usize, u64) {
        (usize::from(register / 64), 1 << (register % 64))
    }

    fn insert(&mut self, register: u8) {
        let (word, bit) = Self::position(register);
        self.0[word] |= bit;
    }

    fn remove(&mut self, register: u8) {
        let (word, bit) = Self::position(register);
        self.0[word] &= !bit;
    }

    fn contains(&self, register: u8) -> bool {
        let (word, bit) = Self::position(register);
        self.0[word] & bit != 0
    }

    fn is_empty(&self) -> bool {
        self.0 == [0; 4]
    }
}

/// Find when each register is first captured by a closure.
///
/// The closure keeps the register's variable, so it can reach any table put there later.
/// "Later" includes code above the closure that a loop runs again.
fn captured_registers(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<u8, usize> {
    let mut captured = BTreeMap::new();
    let mut creating = 0;
    for instruction in instructions {
        if instruction.mnemonic == "CLOSURE" {
            creating = instruction.pc;
        }
        // Only a binding that captures a local reads a register.
        if is_closure_binding(instruction) {
            for read in &instruction.reads {
                if let EffectTarget::Register { index } = read {
                    captured.entry(*index).or_insert(creating);
                }
            }
        }
    }
    if captured.is_empty() {
        return captured;
    }
    let mut jumps_back: Vec<(usize, usize)> = cfg
        .blocks
        .iter()
        .flat_map(|block| {
            block
                .successors
                .iter()
                .map(|edge| (block.end_pc, cfg.blocks[edge.to_block].start_pc))
        })
        .filter(|(from, to)| to <= from)
        .collect();
    // Latest first, so that each jump is tried once everything that leads to it is known.
    jumps_back.sort_unstable_by(|left, right| right.cmp(left));
    for first in captured.values_mut() {
        for (from, to) in &jumps_back {
            if from >= first {
                *first = (*first).min(*to);
            }
        }
    }
    captured
}

/// Find tables that a call cannot change, such as `{a, f(b), c}` while `f` runs.
///
/// A table is private from its `NEWTABLE` until an instruction reads it other than to fill
/// it. Only straight-line code is followed, so no other path can have shared the table.
fn private_tables(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
) -> BTreeMap<usize, Registers> {
    // A closure keeps its variable's register, so a table put there later is shared too.
    let mut captured = Registers::default();
    instructions
        .iter()
        .filter(|instruction| is_closure_binding(instruction))
        .filter_map(|instruction| register_operand(instruction, 0))
        .for_each(|register| captured.insert(register));
    let mut found = BTreeMap::new();
    for block in &cfg.blocks {
        let mut private = Registers::default();
        for instruction in block
            .instruction_pcs
            .iter()
            .filter_map(|&pc| instructions.get(pc))
        {
            if private.is_empty()
                && !matches!(
                    instruction.mnemonic.as_str(),
                    "NEWTABLE" | "SETTABLE" | "SETLIST"
                )
            {
                continue;
            }
            let base = register_operand(instruction, 0);
            let fills = matches!(instruction.mnemonic.as_str(), "SETTABLE" | "SETLIST")
                && !is_closure_binding(instruction);
            let filled = base.filter(|&base| fills && private.contains(base));
            let stores_itself = instruction.operands.iter().skip(1).any(|operand| {
                matches!(operand, TypedOperand::Register { index } if Some(*index) == filled)
            });
            for operand in &instruction.operands {
                if let TypedOperand::Register { index } = operand {
                    private.remove(*index);
                }
            }
            for effect in instruction.reads.iter().chain(&instruction.writes) {
                match effect {
                    EffectTarget::Register { index } => {
                        private.remove(*index);
                    }
                    EffectTarget::RegisterRange { start, end } => {
                        (*start..=*end).for_each(|register| private.remove(register));
                    }
                    EffectTarget::RegisterRangeToTop { start } => {
                        (*start..=u8::MAX).for_each(|register| private.remove(register));
                    }
                    _ => {}
                }
            }
            // `{a, b, f()}` stores every register above the table's.
            let takes_open = instruction.operands.iter().any(|operand| {
                matches!(
                    operand,
                    TypedOperand::Count {
                        is_variable: true,
                        ..
                    }
                )
            });
            if let (true, "SETLIST", Some(base)) = (takes_open, instruction.mnemonic.as_str(), base)
            {
                (base..=u8::MAX)
                    .skip(1)
                    .for_each(|register| private.remove(register));
            }
            match (instruction.mnemonic.as_str(), base) {
                ("CALL", _) if !private.is_empty() => {
                    found.insert(instruction.pc, private);
                }
                ("SETTABLE" | "SETLIST", _)
                    if filled.is_none() && !is_closure_binding(instruction) =>
                {
                    found.insert(instruction.pc, private);
                }
                ("NEWTABLE", Some(base)) if !captured.contains(base) => {
                    private.insert(base);
                }
                _ => {}
            }
            if let Some(filled) = filled.filter(|_| !stores_itself) {
                private.insert(filled);
            }
        }
    }
    found
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowValue {
    Bottom,
    /// Shared, because most values cross most instructions and blocks unchanged.
    Origin(Arc<OriginExpression>),
}

impl FlowValue {
    fn origin(expression: OriginExpression) -> Self {
        Self::Origin(Arc::new(expression))
    }
}

/// Work and memory still available for the call arguments of one file.
struct ArgumentBudget {
    lookback_steps: Cell<usize>,
    nodes: Cell<usize>,
    /// Arguments that can still be listed without their origin once `nodes` runs out.
    placeholders: Cell<usize>,
}

impl ArgumentBudget {
    fn new() -> Self {
        Self {
            lookback_steps: Cell::new(MAX_TABLE_LOOKBACK_STEPS),
            nodes: Cell::new(MAX_ARGUMENT_NODES),
            placeholders: Cell::new(MAX_ARGUMENT_PLACEHOLDERS),
        }
    }

    fn look_back_one(&self) -> bool {
        Self::charge(&self.lookback_steps, 1)
    }

    fn keep(&self, expression: &OriginExpression) -> bool {
        Self::charge(&self.nodes, retained_nodes(expression))
    }

    fn keep_placeholder(&self) -> bool {
        Self::charge(&self.placeholders, 1)
    }

    /// Once anything does not fit, nothing later does, so results do not depend on the sizes
    /// of what follows.
    fn charge(remaining: &Cell<usize>, amount: usize) -> bool {
        let left = remaining.get().checked_sub(amount);
        remaining.set(left.unwrap_or(0));
        left.is_some()
    }
}

/// What building this value cost, or nothing if it is an existing value passed along.
fn value_cost(value: &FlowValue) -> usize {
    match value {
        FlowValue::Origin(expression) if Arc::strong_count(expression) == 1 => {
            retained_nodes(expression)
        }
        _ => 0,
    }
}

struct DataflowResult {
    in_states: Vec<RegisterState>,
    exhausted: bool,
}

/// Analyze every prototype in structural order with conservative closure captures.
#[must_use]
pub fn analyze_chunk_origins(chunk: &luad_core::model::Chunk) -> ChunkOriginAnalysis {
    let summary = crate::capture_mutation::CaptureMutationSummary::build(
        chunk,
        crate::callees::DEFAULT_CAPTURE_MUTATION_BUDGET,
    );
    let mut prototypes = Vec::new();
    let root_captures = root_capture_environment(&chunk.main_proto);
    analyze_proto_tree(
        &chunk.dialect,
        &chunk.main_proto,
        &root_captures,
        &summary,
        &ArgumentBudget::new(),
        &mut prototypes,
    );
    ChunkOriginAnalysis { prototypes }
}

fn analyze_proto_tree(
    dialect: &str,
    proto: &Prototype,
    captures: &CaptureEnvironment,
    summary: &crate::capture_mutation::CaptureMutationSummary,
    budget: &ArgumentBudget,
    results: &mut Vec<OriginAnalysis>,
) {
    let mut instructions = crate::lift_proto_for_dialect(dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    summary.add_captured_local_writes(proto, &cfg, &mut instructions);
    let captures = &Environment {
        captures: captures.clone(),
        private_tables: private_tables(&instructions, &cfg),
        captured_from: captured_registers(&instructions, &cfg),
    };
    let dataflow = run_dataflow(proto, &instructions, &cfg, captures);
    let calls = if dataflow.exhausted {
        enumerate_calls_with_reason(
            proto,
            &instructions,
            OriginUnknownReason::AnalysisLimit,
            budget,
        )
    } else {
        collect_calls(
            proto,
            &instructions,
            &cfg,
            &dataflow.in_states,
            captures,
            budget,
        )
    };
    let parameter_fields = if dataflow.exhausted {
        Vec::new()
    } else {
        collect_parameter_fields(proto, &instructions, &cfg, &dataflow.in_states, captures)
    };
    let parameter_fields_incomplete =
        dataflow.exhausted && may_access_parameter_fields(proto, &instructions);
    results.push(OriginAnalysis {
        proto_id: proto.id.clone(),
        calls,
        parameter_fields,
        parameter_fields_incomplete,
    });

    let children = derive_child_captures(
        proto,
        &instructions,
        &cfg,
        &dataflow,
        captures,
        summary,
        budget,
    );
    // Freed before going deeper, so nesting does not hold one function's registers per level.
    drop((instructions, cfg, dataflow));
    for (index, child) in proto.protos.iter().enumerate() {
        let environment = children
            .get(&index)
            .cloned()
            .unwrap_or_else(|| unknown_capture_environment(child));
        analyze_proto_tree(dialect, child, &environment, summary, budget, results);
    }
}

fn run_dataflow(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    captures: &Environment,
) -> DataflowResult {
    let frame_size = usize::from(proto.maxstacksize);
    if frame_size > MAX_REGISTER_WINDOW || exceeds_state_slots(cfg, frame_size) {
        return DataflowResult {
            in_states: vec![vec![]; cfg.blocks.len()],
            exhausted: true,
        };
    }

    // Lua sets every register that isn't a parameter to nil before it runs a function, and its
    // compiler leaves out a first `local x` for that reason.
    let nil = OriginExpressionKind::Literal {
        constant_id: None,
        value: OriginLiteral::Nil,
    };
    let mut entry = vec![FlowValue::origin(expression(nil, [proto.id.clone()])); frame_size];
    // Code built for Lua 5.0's `arg` finds a table of extra arguments after the parameters.
    const NEEDS_ARG: u8 = 4;
    if proto.is_vararg & NEEDS_ARG != 0 {
        if let Some(slot) = entry.get_mut(usize::from(proto.numparams)) {
            *slot = FlowValue::origin(unknown(OriginUnknownReason::MissingDefinition, []));
        }
    }
    for (index, slot) in entry
        .iter_mut()
        .enumerate()
        .take(usize::from(proto.numparams).min(frame_size))
    {
        *slot = FlowValue::origin(expression(
            OriginExpressionKind::Parameter {
                owner: proto.path.clone(),
                index: index as u8,
            },
            [proto.id.clone()],
        ));
    }
    let bottom = vec![FlowValue::Bottom; frame_size];
    let mut in_states = vec![bottom.clone(); cfg.blocks.len()];
    let mut out_states = vec![bottom; cfg.blocks.len()];
    // The out-state for a block whose last instruction writes conditionally, as seen by the
    // successor on the edge where that write does not happen. `None` for every other block.
    let mut skip_states: Vec<Option<EdgeState>> = vec![None; cfg.blocks.len()];
    if let Some(entry_index) = cfg.blocks.iter().position(|block| block.is_entry) {
        in_states[entry_index] = entry;
    }

    let mut worklist: VecDeque<usize> = reverse_postorder(cfg).into();
    let mut queued: BTreeSet<usize> = worklist.iter().copied().collect();
    let mut steps = 0usize;
    let mut exhausted = false;
    let mut work = ValueWork::default();
    let mut revisits = vec![0usize; cfg.blocks.len()];
    while let Some(block_index) = worklist.pop_front() {
        queued.remove(&block_index);
        let block = &cfg.blocks[block_index];
        if !block.is_reachable {
            continue;
        }
        let incoming = if block.is_entry {
            in_states[block_index].clone()
        } else {
            meet_predecessors(block, &cfg.blocks, &out_states, &skip_states, frame_size)
        };
        work.charge(incoming.iter().map(value_cost).sum());
        in_states[block_index] = incoming.clone();
        let mut state = incoming;
        let mut skip_state: Option<EdgeState> = None;
        for &pc in &block.instruction_pcs {
            steps = steps.saturating_add(1);
            if steps > MAX_TRANSFER_STEPS {
                exhausted = true;
                break;
            }
            if let Some(instruction) = instructions.get(pc) {
                // `TESTSET` only writes a register, and one of its outgoing edges skips that.
                // The state entering that successor is therefore the state right here,
                // before the write.
                if instruction.mnemonic == "TESTSET" {
                    skip_state = Some((crate::CfgEdgeKind::ConditionalSkip, state.clone()));
                }
                // `FORLOOP` sets the loop's variable only when it goes round again.
                let variable = loop_variable_register(instruction)
                    .map(|register| (register, get_register(&state, register)));
                transfer(instruction, &mut state, captures, frame_size);
                if let Some((register, value)) = variable {
                    let mut ended = state.clone();
                    set_register(&mut ended, register, value);
                    skip_state = Some((crate::CfgEdgeKind::Fallthrough, ended));
                }
                if let Some(value) =
                    register_operand(instruction, 0).and_then(|index| state.get(usize::from(index)))
                {
                    work.charge(value_cost(value));
                }
            }
            if work.exceeded() {
                exhausted = true;
                break;
            }
        }
        if exhausted {
            break;
        }
        if state != out_states[block_index] || skip_state != skip_states[block_index] {
            revisits[block_index] = revisits[block_index].saturating_add(1);
            if revisits[block_index] > MAX_BLOCK_REVISITS {
                // Widen: every slot still moving at this point is loop-carried and is not
                // going to settle, so raise it to the top of the lattice. Slots that have
                // already converged keep their exact expression.
                for (slot, previous) in state.iter_mut().zip(out_states[block_index].iter()) {
                    if slot != previous {
                        let evidence = match (&slot, previous) {
                            (FlowValue::Origin(next), FlowValue::Origin(prior)) => next
                                .evidence
                                .iter()
                                .chain(prior.evidence.iter())
                                .cloned()
                                .collect::<Vec<_>>(),
                            (FlowValue::Origin(next), _) => next.evidence.clone(),
                            (_, FlowValue::Origin(prior)) => prior.evidence.clone(),
                            _ => Vec::new(),
                        };
                        *slot = FlowValue::origin(unknown(
                            OriginUnknownReason::ControlFlowConflict,
                            evidence,
                        ));
                    }
                }
            }
            // Widening can restore the state already stored, and then nothing has changed.
            if state == out_states[block_index] && skip_state == skip_states[block_index] {
                continue;
            }
            out_states[block_index] = state;
            skip_states[block_index] = skip_state;
            for edge in &block.successors {
                if cfg.blocks[edge.to_block].is_reachable && queued.insert(edge.to_block) {
                    worklist.push_back(edge.to_block);
                }
            }
        }
    }
    DataflowResult {
        in_states,
        exhausted,
    }
}

/// A state that only holds on edges of one kind.
type EdgeState = (crate::CfgEdgeKind, RegisterState);

/// The register a numeric loop shows its body, unless both ways out of this `FORLOOP` lead to
/// the same place, where the register may or may not have been set.
fn loop_variable_register(instruction: &SemanticInstruction) -> Option<u8> {
    if instruction.mnemonic != "FORLOOP" || instruction.jump_target == Some(instruction.pc + 1) {
        return None;
    }
    register_operand(instruction, 0)?.checked_add(3)
}

/// Join the states reaching a block, selecting each predecessor's out-state by edge kind.
///
/// A predecessor ending in an instruction whose write is conditional has two distinct
/// out-states, and which one reaches this block is a property of the edge, not of the
/// predecessor. `skip_states` holds the state for the one kind of edge that differs, where
/// there is one; every other edge takes the ordinary out-state.
fn meet_predecessors(
    block: &crate::BasicBlock,
    blocks: &[crate::BasicBlock],
    out_states: &[RegisterState],
    skip_states: &[Option<EdgeState>],
    frame_size: usize,
) -> RegisterState {
    let mut result = vec![FlowValue::Bottom; frame_size];
    for predecessor in &block.predecessors {
        let skipped = skip_states
            .get(*predecessor)
            .and_then(Option::as_ref)
            .filter(|(kind, _)| {
                blocks.get(*predecessor).is_some_and(|previous| {
                    let mut edges = previous.successors.iter();
                    edges.any(|edge| edge.to_block == block.index && edge.kind == *kind)
                })
            });
        let state = match skipped {
            Some((_, state)) => Some(state),
            None => out_states.get(*predecessor),
        };
        if let Some(state) = state {
            for (slot, incoming) in result.iter_mut().zip(state) {
                *slot = meet_value(slot, incoming);
            }
        }
    }
    result
}

fn meet_value(left: &FlowValue, right: &FlowValue) -> FlowValue {
    match (left, right) {
        (FlowValue::Bottom, value) | (value, FlowValue::Bottom) => value.clone(),
        (FlowValue::Origin(same), FlowValue::Origin(right)) if Arc::ptr_eq(same, right) => {
            left.clone()
        }
        (FlowValue::Origin(left), FlowValue::Origin(right)) => {
            if let Some(merged) = merge_equal(left, right) {
                if merged == **left {
                    return FlowValue::Origin(Arc::clone(left));
                }
                return FlowValue::origin(merged);
            }
            if let Some(cutoff) = first_cutoff(left).or_else(|| first_cutoff(right)) {
                return FlowValue::origin(unknown(
                    cutoff,
                    left.evidence.iter().chain(&right.evidence).cloned(),
                ));
            }
            // `ControlFlowConflict` is the top of the lattice and absorbs the join. It is the
            // marker the loop widening at `MAX_BLOCK_REVISITS` writes, and termination depends
            // on it absorbing: a widened slot that instead became one option of a set would
            // feed a strictly larger set on every pass, so the worklist would never reach a
            // fixpoint and would stop by exhausting its step budget, reporting every call in
            // the prototype as `analysis-limit` including the ones that converged at once.
            //
            // Every other reason survives as an option instead of being flattened into this
            // one. Those reasons come from a transfer function rather than from iteration, so
            // a set holding them is bounded by the number of reaching definitions and does not
            // grow per pass; a slot that does keep moving is widened to the conflict above and
            // absorbs from then on. Keeping them lets a consumer see which branch resolved and
            // why the other did not, which the flattening made unrecoverable: the conservative
            // answer is still derivable from the set with `has_unknown`, the resolved side is
            // not derivable from a bare `control-flow-conflict`.
            if has_control_flow_conflict(left) || has_control_flow_conflict(right) {
                return FlowValue::origin(unknown(
                    OriginUnknownReason::ControlFlowConflict,
                    left.evidence.iter().chain(&right.evidence).cloned(),
                ));
            }
            let mut candidates = Vec::new();
            collect_candidate_options(left, &mut candidates);
            collect_candidate_options(right, &mut candidates);

            let mut deduplicated: Vec<OriginExpression> = Vec::new();
            for candidate in candidates {
                if let Some(existing) = deduplicated
                    .iter_mut()
                    .find(|existing| same_shape(existing, &candidate))
                {
                    union_expression_evidence(existing, &candidate);
                } else {
                    deduplicated.push(candidate);
                }
            }

            let mut outer_evidence: BTreeSet<StableId> = left
                .evidence
                .iter()
                .chain(&right.evidence)
                .cloned()
                .collect();
            for opt in &deduplicated {
                outer_evidence.extend(opt.evidence.iter().cloned());
            }
            let outer_evidence: Vec<StableId> = outer_evidence.into_iter().collect();

            if deduplicated.len() == 1 {
                let single = deduplicated.into_iter().next().unwrap();
                return FlowValue::origin(add_expression_evidence(single, outer_evidence));
            }

            if deduplicated.len() > MAX_ALTERNATIVES {
                return FlowValue::origin(unknown(
                    OriginUnknownReason::AnalysisLimit,
                    outer_evidence,
                ));
            }

            deduplicated.sort();

            let result = bounded_expression(
                OriginExpressionKind::Alternatives {
                    options: deduplicated,
                },
                outer_evidence,
            );
            FlowValue::origin(result)
        }
    }
}

fn transfer(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    captures: &Environment,
    frame_size: usize,
) {
    if is_closure_binding(instruction) {
        return;
    }
    if !is_known_lua51_mnemonic(&instruction.mnemonic) {
        invalidate_all(
            state,
            OriginUnknownReason::UnsupportedInstruction,
            [instruction.id.clone()],
        );
        return;
    }

    let before = state.clone();
    invalidate_writes(instruction, state, frame_size);
    if let Some(start) = crate::call_frame::invalidation_start(instruction) {
        invalidate_from(
            state,
            start,
            frame_size,
            OriginUnknownReason::Overwritten,
            [instruction.id.clone()],
        );
    }
    match instruction.mnemonic.as_str() {
        "MOVE" => {
            if let (Some(destination), Some(source)) = (
                register_operand(instruction, 0),
                register_operand(instruction, 1),
            ) {
                set_register(
                    state,
                    destination,
                    add_evidence(get_register(&before, source), &instruction.id),
                );
            }
        }
        // `R(A) := R(B)`, which is the outcome on the edge the CFG classifies as
        // `Fallthrough`. On the `ConditionalSkip` edge the assignment does not happen and
        // `R(A)` keeps what it held, which the worklist supplies as a separate out-state
        // rather than being folded in here: folding both outcomes into one state would put
        // the retained value on the taken edge too, where it cannot occur. Without any model
        // the write falls through to the unmodeled-write default, so the `a or b` and
        // `a and b` idiom over locals loses its tested branch to `overwritten`.
        "TESTSET" => {
            if let (Some(destination), Some(source)) = (
                register_operand(instruction, 0),
                register_operand(instruction, 1),
            ) {
                set_register(
                    state,
                    destination,
                    add_evidence(get_register(&before, source), &instruction.id),
                );
            }
        }
        "LOADK" => {
            if let (Some(destination), Some((index, value))) = (
                register_operand(instruction, 0),
                constant_operand(instruction, 0),
            ) {
                let constant_id =
                    StableId::constant(proto_from_instruction(&instruction.id), index);
                set_register(
                    state,
                    destination,
                    FlowValue::origin(literal(
                        Some(constant_id.clone()),
                        &value,
                        [constant_id, instruction.id.clone()],
                    )),
                );
            }
        }
        "LOADBOOL" => {
            if let (Some(destination), Some(value)) = (
                register_operand(instruction, 0),
                instruction
                    .operands
                    .iter()
                    .find_map(|operand| match operand {
                        TypedOperand::Flag { value } => Some(*value),
                        _ => None,
                    }),
            ) {
                set_register(
                    state,
                    destination,
                    FlowValue::origin(expression(
                        OriginExpressionKind::Literal {
                            constant_id: None,
                            value: OriginLiteral::Boolean { value },
                        },
                        [instruction.id.clone()],
                    )),
                );
            }
        }
        "LOADNIL" => {
            for target in written_registers(instruction, frame_size) {
                set_register(
                    state,
                    target,
                    FlowValue::origin(expression(
                        OriginExpressionKind::Literal {
                            constant_id: None,
                            value: OriginLiteral::Nil,
                        },
                        [instruction.id.clone()],
                    )),
                );
            }
        }
        "GETUPVAL" => {
            if let (Some(destination), Some((index, name))) = (
                register_operand(instruction, 0),
                upvalue_operand(instruction),
            ) {
                let value = captures.captures.get(&index).cloned().unwrap_or_else(|| {
                    unknown(
                        OriginUnknownReason::AmbiguousCapture,
                        [instruction.id.clone()],
                    )
                });
                set_register(
                    state,
                    destination,
                    FlowValue::origin(add_expression_evidence(
                        value,
                        [
                            StableId::upvalue(
                                proto_from_instruction(&instruction.id),
                                index as usize,
                            ),
                            instruction.id.clone(),
                        ],
                    )),
                );
                let _ = name;
            }
        }
        "GETGLOBAL" => {
            if let (Some(destination), Some((index, value))) = (
                register_operand(instruction, 0),
                constant_operand(instruction, 0),
            ) {
                if let Some(name) = string_literal(&value) {
                    let constant_id =
                        StableId::constant(proto_from_instruction(&instruction.id), index);
                    set_register(
                        state,
                        destination,
                        FlowValue::origin(expression(
                            OriginExpressionKind::Global { name },
                            [constant_id, instruction.id.clone()],
                        )),
                    );
                }
            }
        }
        "GETTABLE" => transfer_gettable(instruction, &before, state, false),
        "SELF" => transfer_gettable(instruction, &before, state, true),
        "NEWTABLE" => {
            if let Some(destination) = register_operand(instruction, 0) {
                set_register(
                    state,
                    destination,
                    FlowValue::origin(expression(
                        OriginExpressionKind::Table { entries: vec![] },
                        [instruction.id.clone()],
                    )),
                );
            }
        }
        "CLOSURE" => {
            if let (Some(destination), Some(child_path)) = (
                register_operand(instruction, 0),
                instruction
                    .operands
                    .iter()
                    .find_map(|operand| match operand {
                        TypedOperand::Prototype { path, .. } => Some(path.clone()),
                        _ => None,
                    }),
            ) {
                let result = bounded_expression(
                    OriginExpressionKind::Prototype {
                        prototype: child_path,
                    },
                    [instruction.id.clone()],
                );
                set_register(state, destination, FlowValue::origin(result));
            }
        }
        "SETLIST" => transfer_setlist(instruction, &before, state, captures),
        "SETTABLE" => invalidate_written_table(state, &before, instruction, captures),
        "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "POW" => {
            transfer_binary(instruction, &before, state)
        }
        "UNM" | "NOT" | "LEN" => transfer_unary(instruction, &before, state),
        "CONCAT" => transfer_concat(instruction, &before, state),
        // The loop calls its iterator, which can be any function.
        "TFORLOOP" => invalidate_table_values(state, instruction, captures),
        "CALL" => {
            invalidate_table_values(state, instruction, captures);
            transfer_call_results(instruction, state, frame_size);
        }
        "VARARG" => transfer_vararg(instruction, state, frame_size),
        "FORPREP" => transfer_forprep(instruction, &before, state),
        "FORLOOP" => transfer_forloop(instruction, &before, state),
        "TFORLOOP" => {
            // The iterator is a call like any other, and can change tables.
            invalidate_table_values(state, instruction, captures);
            transfer_tforloop(instruction, &before, state);
        }
        _ => {}
    }
}

/// The loop's hidden counter stands for its variable until `FORLOOP` copies it there.
fn transfer_forprep(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let Some(base) = register_operand(instruction, 0) else {
        return;
    };
    let over = (0..3)
        .filter_map(|offset| base.checked_add(offset))
        .map(|register| origin_from_flow(get_register(before, register)))
        .collect();
    let counter = bounded_expression(
        OriginExpressionKind::LoopVariable {
            loop_id: instruction.id.clone(),
            loop_kind: LoopKind::Numeric,
            variable_index: 0,
            over,
        },
        [instruction.id.clone()],
    );
    set_register(state, base, FlowValue::origin(counter));
}

fn transfer_forloop(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let Some(base) = register_operand(instruction, 0) else {
        return;
    };
    let mut counters = Vec::new();
    collect_candidate_options(&origin_from_flow(get_register(before, base)), &mut counters);
    // Every way here has to come from the same start of the same loop.
    let same_start = |counter: &OriginExpression| match (&counter.kind, &counters[0].kind) {
        (
            OriginExpressionKind::LoopVariable {
                loop_id: left,
                loop_kind: LoopKind::Numeric,
                over,
                ..
            },
            OriginExpressionKind::LoopVariable {
                loop_id: right,
                over: first,
                ..
            },
        ) => left == right && same_shape(&over[0], &first[0]),
        _ => false,
    };
    if !counters.iter().all(same_start) {
        return;
    }
    let mut counter = counters.swap_remove(0);
    if let OriginExpressionKind::LoopVariable { over, .. } = &mut counter.kind {
        // The limit and step are read again each time round.
        for (offset, value) in (1..).zip(&mut over[1..]) {
            if let Some(register) = base.checked_add(offset) {
                *value = origin_from_flow(get_register(before, register));
            }
        }
    }
    counter.evidence.push(instruction.id.clone());
    counter.evidence.extend(
        counters
            .into_iter()
            .flat_map(|counter| counter.evidence.into_iter()),
    );
    let counter = FlowValue::origin(bounded_expression(counter.kind, counter.evidence));
    set_register(state, base, counter.clone());
    if let Some(variable) = loop_variable_register(instruction) {
        set_register(state, variable, counter);
    }
}

fn transfer_tforloop(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let (Some(base), Some(TypedOperand::Count { value: count, .. })) = (
        register_operand(instruction, 0),
        instruction.operands.get(1),
    ) else {
        return;
    };
    let value = |offset: u8| {
        let register = base.checked_add(offset)?;
        Some(origin_from_flow(get_register(before, register)))
    };
    let (Some(iterator), Some(iterator_state)) = (value(0), value(1)) else {
        return;
    };
    let from_one_call = matches!(
        (&iterator.kind, &iterator_state.kind),
        (
            OriginExpressionKind::CallResult { call_id: left, result_index: 0 },
            OriginExpressionKind::CallResult { call_id: right, result_index: 1 },
        ) if left == right
    );
    let mut over = vec![iterator];
    over.extend((!from_one_call).then_some(iterator_state));
    for index in 0..*count {
        let register = u8::try_from(index)
            .ok()
            .and_then(|index| base.checked_add(3)?.checked_add(index));
        let Some(register) = register else { break };
        let variable = bounded_expression(
            OriginExpressionKind::LoopVariable {
                loop_id: instruction.id.clone(),
                loop_kind: LoopKind::Generic,
                variable_index: index,
                over: over.clone(),
            },
            [instruction.id.clone()],
        );
        set_register(state, register, FlowValue::origin(variable));
    }
}

fn transfer_gettable(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
    is_self: bool,
) {
    let Some(destination) = register_operand(instruction, 0) else {
        return;
    };
    let Some(source) = register_operand(instruction, 1) else {
        return;
    };
    if is_self {
        set_register(
            state,
            destination.saturating_add(1),
            get_register(before, source),
        );
    }
    let Some((constant_index, constant)) = constant_operand(instruction, 0) else {
        // The key is a register rather than a constant operand, but the register may still
        // hold a bounded set of reaching definitions, as it does for `local k = "dir"` or a
        // key chosen by a branch. `dynamic-key` is reserved for a key that is genuinely not
        // determinable, so the field is reconstructed where the key is.
        let key_origin = register_operand(instruction, 2)
            .map(|key_register| origin_from_flow(get_register(before, key_register)));
        let base = origin_from_flow(get_register(before, source));
        let resolved = key_origin
            .as_ref()
            .and_then(|key| field_over_literal_keys(&base, key, instruction));
        set_register(
            state,
            destination,
            FlowValue::origin(resolved.unwrap_or_else(|| {
                unknown(
                    OriginUnknownReason::DynamicKey,
                    key_origin
                        .iter()
                        .flat_map(|key| key.evidence.iter().cloned())
                        .chain([instruction.id.clone()]),
                )
            })),
        );
        return;
    };
    let Some(key) = origin_literal(&constant) else {
        set_register(
            state,
            destination,
            FlowValue::origin(unknown(
                OriginUnknownReason::UnsupportedValue,
                [instruction.id.clone()],
            )),
        );
        return;
    };
    let base = origin_from_flow(get_register(before, source));
    let key_id = StableId::constant(proto_from_instruction(&instruction.id), constant_index);
    let result = bounded_expression(
        OriginExpressionKind::Field {
            base: Box::new(base),
            key,
            key_id: Some(key_id.clone()),
        },
        [key_id, instruction.id.clone()],
    );
    set_register(state, destination, FlowValue::origin(result));
}

/// Reconstruct a field access whose key came from a register, when every value that key
/// register can hold is a literal.
///
/// One literal yields one field. A bounded set of literal keys yields one field per key,
/// which is the same answer as a key resolved from a constant operand taken once per
/// candidate. Anything else -- a key that is itself unresolved, computed, or a non-literal
/// value such as a table -- returns `None`, leaving the access to report `dynamic-key`,
/// because a field cannot be named without naming its key.
fn field_over_literal_keys(
    base: &OriginExpression,
    key: &OriginExpression,
    instruction: &SemanticInstruction,
) -> Option<OriginExpression> {
    let field = |value: &OriginLiteral, evidence: &[StableId]| {
        bounded_expression(
            OriginExpressionKind::Field {
                base: Box::new(base.clone()),
                key: value.clone(),
                // No constant id: the key is a reaching definition of a register, not this
                // instruction's own constant operand.
                key_id: None,
            },
            evidence
                .iter()
                .cloned()
                .chain([instruction.id.clone()])
                .collect::<Vec<_>>(),
        )
    };
    match &key.kind {
        OriginExpressionKind::Literal { value, .. } => Some(field(value, &key.evidence)),
        OriginExpressionKind::Alternatives { options } => {
            let fields = options
                .iter()
                .map(|option| match &option.kind {
                    OriginExpressionKind::Literal { value, .. } => {
                        Some(field(value, &option.evidence))
                    }
                    _ => None,
                })
                .collect::<Option<Vec<_>>>()?;
            Some(bounded_expression(
                OriginExpressionKind::Alternatives { options: fields },
                key.evidence
                    .iter()
                    .cloned()
                    .chain([instruction.id.clone()])
                    .collect::<Vec<_>>(),
            ))
        }
        _ => None,
    }
}

fn transfer_binary(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let Some(destination) = register_operand(instruction, 0) else {
        return;
    };
    let Some(left) = expression_operand(instruction, 1, before) else {
        return;
    };
    let Some(right) = expression_operand(instruction, 2, before) else {
        return;
    };
    let result = bounded_expression(
        OriginExpressionKind::Binary {
            operator: instruction.mnemonic.clone(),
            left: Box::new(left),
            right: Box::new(right),
        },
        [instruction.id.clone()],
    );
    set_register(state, destination, FlowValue::origin(result));
}

fn transfer_unary(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let (Some(destination), Some(source)) = (
        register_operand(instruction, 0),
        register_operand(instruction, 1),
    ) else {
        return;
    };
    let result = bounded_expression(
        OriginExpressionKind::Unary {
            operator: instruction.mnemonic.clone(),
            operand: Box::new(origin_from_flow(get_register(before, source))),
        },
        [instruction.id.clone()],
    );
    set_register(state, destination, FlowValue::origin(result));
}

fn transfer_concat(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) {
    let registers: Vec<_> = instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        })
        .collect();
    let [destination, start, end] = registers.as_slice() else {
        return;
    };
    if start > end || usize::from(*end) >= before.len() {
        set_register(
            state,
            *destination,
            FlowValue::origin(unknown(
                OriginUnknownReason::RegisterWindowLimit,
                [instruction.id.clone()],
            )),
        );
        return;
    }
    let parts = (*start..=*end)
        .map(|register| origin_from_flow(get_register(before, register)))
        .collect();
    let result = bounded_expression(
        OriginExpressionKind::Concat { parts },
        [instruction.id.clone()],
    );
    set_register(state, *destination, FlowValue::origin(result));
}

/// Whether a table's last entry stands for any number of values.
fn is_open_tail(entry: &OriginExpression) -> bool {
    matches!(
        entry.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::OpenResultWindow | OriginUnknownReason::OpenArgumentWindow,
        }
    )
}

fn transfer_setlist(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
    environment: &Environment,
) {
    let Some(base) = register_operand(instruction, 0) else {
        return;
    };
    let counts = count_operands(instruction);
    let Some((count, variable)) = counts.first().copied() else {
        return;
    };
    let count = if variable {
        determinable_prefix_length(before, base, before.len()).len()
    } else {
        count
    };
    if variable {
        close_open_window(state, base, instruction);
    }
    invalidate_written_table(state, before, instruction, environment);
    let table = origin_from_flow(get_register(before, base));
    let mut table_evidence = table.evidence.clone();
    let batch = counts.get(1).map_or(0, |(batch, _)| *batch);
    let mut entries = match table.kind {
        // Each write says which positions it fills. Any but the next ones would replace
        // entries, leave a gap or, after an open list, start at an unknown place.
        OriginExpressionKind::Table { entries }
            if batch.checked_sub(1).map(|filled| filled * LIST_BATCH) == Some(entries.len())
                && !entries.last().is_some_and(is_open_tail) =>
        {
            entries
        }
        _ => {
            set_register(
                state,
                base,
                FlowValue::origin(unknown(
                    OriginUnknownReason::UnsupportedValue,
                    [instruction.id.clone()],
                )),
            );
            return;
        }
    };
    for offset in 0..count {
        let Some(register) = base
            .checked_add(1)
            .and_then(|first| first.checked_add(offset as u8))
        else {
            set_register(
                state,
                base,
                FlowValue::origin(unknown(
                    OriginUnknownReason::RegisterWindowLimit,
                    [instruction.id.clone()],
                )),
            );
            return;
        };
        entries.push(origin_from_flow(get_register(before, register)));
    }
    if variable {
        // One last entry stands for however many values the open tail holds.
        let tail = before
            .get(usize::from(base) + 1 + count)
            .cloned()
            .map(origin_from_flow)
            .filter(|tail| {
                let reason = OriginUnknownReason::OpenResultWindow;
                tail.kind == OriginExpressionKind::Unknown { reason }
            });
        entries.push(tail.unwrap_or_else(|| {
            unknown(
                OriginUnknownReason::OpenArgumentWindow,
                [instruction.id.clone()],
            )
        }));
    }
    table_evidence.push(instruction.id.clone());
    set_register(
        state,
        base,
        FlowValue::origin(bounded_expression(
            OriginExpressionKind::Table { entries },
            table_evidence,
        )),
    );
}

/// Mark the registers a `SETLIST` took an open result list from.
///
/// What is left there are single results, no longer the whole list. The second piece of
/// evidence tells them apart from the entry that stands for the list.
fn close_open_window(state: &mut RegisterState, base: u8, instruction: &SemanticInstruction) {
    for value in state.iter_mut().skip(usize::from(base) + 1) {
        let FlowValue::Origin(origin) = value else {
            continue;
        };
        let reason = OriginUnknownReason::OpenResultWindow;
        if origin.kind == (OriginExpressionKind::Unknown { reason }) {
            let mut evidence = origin.evidence.clone();
            evidence.push(instruction.id.clone());
            *value = FlowValue::origin(unknown(reason, evidence));
        }
    }
}

/// Forget what is known of every table that a `SETTABLE` or `SETLIST` may write to.
fn invalidate_written_table(
    state: &mut RegisterState,
    before: &RegisterState,
    instruction: &SemanticInstruction,
    environment: &Environment,
) {
    let base = register_operand(instruction, 0);
    let is_shared = environment.private_tables.contains_key(&instruction.pc);
    // A list being built that nothing else refers to can hold only its own entries.
    if instruction.mnemonic == "SETLIST" && !is_shared {
        return;
    }
    invalidate_table_aliases(state, before, base, instruction);
    let mut written = Vec::new();
    if let Some(base) = base {
        let value = origin_from_flow(get_register(before, base));
        collect_candidate_options(&value, &mut written);
    }
    let is_known = written.iter().all(|value| {
        matches!(
            value.kind,
            OriginExpressionKind::Table { .. } | OriginExpressionKind::TableLiteral { .. }
        )
    });
    // `t.k[1] = x` can write to any table that is stored somewhere.
    if !is_known && is_shared {
        invalidate_table_values(state, instruction, environment);
    }
}

fn invalidate_table_aliases(
    state: &mut RegisterState,
    before: &RegisterState,
    base: Option<u8>,
    instruction: &SemanticInstruction,
) {
    let Some(base) = base else {
        return;
    };
    let base = origin_from_flow(get_register(before, base));
    // The mutated register may itself hold a set of reaching definitions, in which case the
    // write goes through whichever one the branch selected. Every table option is therefore a
    // possible alias and each has to be matched; comparing against the set as a whole matches
    // only a candidate that happens to share its exact shape.
    let mut aliases = Vec::new();
    collect_candidate_options(&base, &mut aliases);
    aliases.retain(contains_table);
    if aliases.is_empty() {
        return;
    }
    for (slot, previous) in state.iter_mut().zip(before) {
        if let FlowValue::Origin(candidate) = previous {
            if !contains_table(candidate) {
                continue;
            }
            let mut rewritten = OriginExpression::clone(candidate);
            let mut invalidated = false;
            for alias in &aliases {
                if invalidate_aliased_subexpressions(&mut rewritten, alias, instruction) {
                    invalidated = true;
                }
            }
            if invalidated {
                *slot = FlowValue::origin(rewritten);
            }
        }
    }
}

/// Replace every subexpression that is the table this instruction mutates, reporting whether
/// anything was replaced.
///
/// Recursive rather than whole-slot: an aliased table can sit inside a larger expression, most
/// visibly as one option of an `Alternatives` set reaching a partly resolved join. Comparing
/// only the whole slot left such an option advertising the contents the table held before the
/// write, which is a resolved candidate that is simply wrong. The `contains_table` guard keeps
/// an unresolved base from matching unrelated unknowns by shape.
fn invalidate_aliased_subexpressions(
    expression: &mut OriginExpression,
    base: &OriginExpression,
    instruction: &SemanticInstruction,
) -> bool {
    if same_shape(expression, base) && contains_table(expression) {
        *expression = unknown(
            OriginUnknownReason::UnsupportedValue,
            [instruction.id.clone()],
        );
        return true;
    }
    let mut invalidated = false;
    let mut recurse = |child: &mut OriginExpression| {
        if invalidate_aliased_subexpressions(child, base, instruction) {
            invalidated = true;
        }
    };
    match &mut expression.kind {
        OriginExpressionKind::Field { base: inner, .. }
        | OriginExpressionKind::Unary { operand: inner, .. } => recurse(inner),
        OriginExpressionKind::Binary { left, right, .. } => {
            recurse(left);
            recurse(right);
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter_mut().for_each(recurse);
        }
        OriginExpressionKind::TableLiteral { fields, .. } => {
            fields
                .iter_mut()
                .for_each(|field| recurse(&mut field.value));
        }
        OriginExpressionKind::Alternatives { options } => {
            options.iter_mut().for_each(recurse);
        }
        _ => {}
    }
    invalidated
}

fn invalidate_table_values(
    state: &mut RegisterState,
    instruction: &SemanticInstruction,
    environment: &Environment,
) {
    let private = environment.private_tables.get(&instruction.pc);
    for (register, value) in state.iter_mut().enumerate() {
        let FlowValue::Origin(expression) = value else {
            continue;
        };
        let is_private = u8::try_from(register)
            .is_ok_and(|register| private.is_some_and(|tables| tables.contains(register)));
        let changeable = match &expression.kind {
            // The call can still change other tables stored in a private one.
            OriginExpressionKind::Table { entries } if is_private => {
                entries.iter().any(contains_table)
            }
            _ => contains_table(expression),
        };
        if changeable {
            *value = FlowValue::origin(unknown(
                OriginUnknownReason::UnsupportedValue,
                [instruction.id.clone()],
            ));
        }
    }
}

fn transfer_call_results(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    frame_size: usize,
) {
    let Some(base) = register_operand(instruction, 0) else {
        return;
    };
    let counts = count_operands(instruction);
    let Some((result_count, variable)) = counts.get(1).copied() else {
        return;
    };
    if variable {
        invalidate_from(
            state,
            base,
            frame_size,
            OriginUnknownReason::OpenResultWindow,
            [instruction.id.clone()],
        );
    } else if result_count > 1 {
        for result_index in 0..result_count - 1 {
            let Some(register) = base.checked_add(result_index as u8) else {
                break;
            };
            set_register(
                state,
                register,
                FlowValue::origin(expression(
                    OriginExpressionKind::CallResult {
                        call_id: instruction.id.clone(),
                        result_index,
                    },
                    [instruction.id.clone()],
                )),
            );
        }
    }
}

fn transfer_vararg(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    frame_size: usize,
) {
    let Some(base) = register_operand(instruction, 0) else {
        return;
    };
    let Some((count, variable)) = count_operands(instruction).first().copied() else {
        return;
    };
    if variable {
        invalidate_from(
            state,
            base,
            frame_size,
            OriginUnknownReason::OpenResultWindow,
            [instruction.id.clone()],
        );
    } else if count > 1 {
        for index in 0..count - 1 {
            if let Some(register) = base.checked_add(index as u8) {
                set_register(
                    state,
                    register,
                    FlowValue::origin(unknown(
                        OriginUnknownReason::VarargValue,
                        [instruction.id.clone()],
                    )),
                );
            }
        }
    }
}

fn invalidate_writes(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    frame_size: usize,
) {
    if instruction.mnemonic == "SETLIST" {
        return;
    }
    for write in &instruction.writes {
        match write {
            EffectTarget::Register { index } => set_register(
                state,
                *index,
                FlowValue::origin(unknown(
                    OriginUnknownReason::Overwritten,
                    [instruction.id.clone()],
                )),
            ),
            EffectTarget::RegisterRange { start, end } => {
                for register in *start..=*end {
                    set_register(
                        state,
                        register,
                        FlowValue::origin(unknown(
                            OriginUnknownReason::Overwritten,
                            [instruction.id.clone()],
                        )),
                    );
                }
            }
            EffectTarget::RegisterRangeToTop { start } => invalidate_from(
                state,
                *start,
                frame_size,
                OriginUnknownReason::OpenResultWindow,
                [instruction.id.clone()],
            ),
            _ => {}
        }
    }
}

fn reads_register(instruction: &SemanticInstruction, register: u8) -> bool {
    instruction.reads.iter().any(|read| match read {
        EffectTarget::Register { index } => *index == register,
        EffectTarget::RegisterRange { start, end } => (*start..=*end).contains(&register),
        EffectTarget::RegisterRangeToTop { start } => *start <= register,
        _ => false,
    })
}

/// Tables stored in the fields of the table being described.
///
/// A field's value was recorded when it was stored. A table there can still change later,
/// through any other reference to it. One built for its field, as in `{k = {"x"}}`, has
/// none until something reads it back.
#[derive(Default)]
struct NestedTables {
    /// Registers holding a table built within the scan that nothing else refers to.
    unshared: BTreeSet<u8>,
    fields: BTreeMap<OriginLiteral, NestedTable>,
    /// The field each register's table was stored in, while nothing else refers to it.
    sources: BTreeMap<u8, OriginLiteral>,
    /// The last instruction that gave other code a way to reach every field.
    all_shared_at: Option<usize>,
    last_change: Option<NestedChange>,
}

struct NestedTable {
    stored_at: usize,
    shared_at: Option<usize>,
}

/// An instruction that may change any shared table.
struct NestedChange {
    pc: usize,
    id: StableId,
    /// `all_shared_at` as it was then.
    all_shared_at: Option<usize>,
}

impl NestedTables {
    /// Account for what `instruction` reads and what it may change, before its own store.
    fn observe(&mut self, instruction: &SemanticInstruction, aliases: &BTreeSet<u8>) {
        let mnemonic = instruction.mnemonic.as_str();
        let is_fill = matches!(mnemonic, "SETTABLE" | "SETLIST");
        let filled = register_operand(instruction, 0).filter(|_| is_fill);
        let fills_described = filled.is_some_and(|dest| aliases.contains(&dest));
        let fills_unshared = filled.is_some_and(|dest| self.unshared.contains(&dest));

        let reads_described = mnemonic != "MOVE"
            && !fills_described
            && aliases
                .iter()
                .any(|&alias| reads_register(instruction, alias));
        if reads_described {
            self.all_shared_at = Some(instruction.pc);
        }
        let fields = &mut self.fields;
        self.sources.retain(|&register, key| {
            let is_read = reads_register(instruction, register);
            if let Some(table) = fields.get_mut(key).filter(|_| is_read) {
                table.shared_at.get_or_insert(instruction.pc);
            }
            !is_read
        });
        if !fills_described {
            self.unshared.retain(|&register| {
                Some(register) == filled || !reads_register(instruction, register)
            });
        }

        let may_change_others = matches!(mnemonic, "CALL" | "TAILCALL")
            || is_fill && !fills_described && !fills_unshared;
        if may_change_others {
            self.last_change = Some(NestedChange {
                pc: instruction.pc,
                id: instruction.id.clone(),
                all_shared_at: self.all_shared_at,
            });
        }
    }

    /// Record that `instruction` stored `value` in the field `key`.
    fn store(
        &mut self,
        key: &OriginLiteral,
        instruction: &SemanticInstruction,
        value: Option<&OriginExpression>,
    ) {
        self.forget(key);
        let Some(TypedOperand::Register { index: source }) = instruction.operands.get(2) else {
            return;
        };
        let unshared = self.unshared.remove(source);
        let Some(value) = value.filter(|value| contains_table(value)) else {
            return;
        };
        // What an unshared table itself holds may have come from anywhere.
        let holds_only_plain_values = matches!(
            &value.kind,
            OriginExpressionKind::Table { entries } if !entries.iter().any(contains_table)
        );
        let is_shared = !unshared || !holds_only_plain_values;
        if !is_shared {
            self.sources.insert(*source, key.clone());
        }
        self.fields.insert(
            key.clone(),
            NestedTable {
                stored_at: instruction.pc,
                shared_at: is_shared.then_some(instruction.pc),
            },
        );
    }

    fn forget(&mut self, key: &OriginLiteral) {
        if self.fields.remove(key).is_some() {
            self.sources.retain(|_, field| field != key);
        }
    }

    /// Record that `instruction` stored tables somewhere other than in a known field.
    fn store_elsewhere(&mut self, instruction: &SemanticInstruction) {
        self.unshared
            .retain(|&register| !reads_register(instruction, register));
    }

    /// Account for the registers `instruction` replaces. A table built in a register that a
    /// closure captured is shared from the start.
    fn forget_overwritten(
        &mut self,
        instruction: &SemanticInstruction,
        captured: impl Fn(u8) -> bool,
    ) {
        let overwritten = |register: u8| {
            let target = EffectTarget::Register { index: register };
            crate::call_frame::may_clobber(instruction, &target)
                || instruction.writes.iter().any(|write| match write {
                    EffectTarget::Register { index } => *index == register,
                    EffectTarget::RegisterRange { start, end } => {
                        (*start..=*end).contains(&register)
                    }
                    EffectTarget::RegisterRangeToTop { start } => *start <= register,
                    _ => false,
                })
        };
        self.unshared.retain(|&register| !overwritten(register));
        self.sources.retain(|&register, _| !overwritten(register));
        if instruction.mnemonic == "NEWTABLE" {
            self.unshared
                .extend(register_operand(instruction, 0).filter(|&register| !captured(register)));
        }
    }

    /// The fields whose table may have changed since it was stored, with a possible cause.
    fn changed(&self) -> impl Iterator<Item = (&OriginLiteral, &StableId)> {
        self.last_change.iter().flat_map(|change| {
            self.fields
                .iter()
                .filter(|(_, table)| {
                    // A store at the change itself came after what that instruction could do.
                    table.stored_at < change.pc
                        && (table.shared_at.is_some_and(|pc| pc <= change.pc)
                            || change.all_shared_at.is_some_and(|pc| pc > table.stored_at))
                })
                .map(|(key, _)| (key, &change.id))
        })
    }
}

/// The block being walked, with what describing a table built in it needs to know.
struct BlockSoFar<'a> {
    block: &'a crate::BasicBlock,
    /// What each earlier `SETTABLE` of the block stored from a register.
    stored_values: BTreeMap<usize, FlowValue>,
    captured_from: &'a BTreeMap<u8, usize>,
}

/// Describe the table in `arg_register` at `call_pc` by the fields its block stored in it.
fn reconstruct_table_literal(
    walked: &BlockSoFar<'_>,
    instructions: &[SemanticInstruction],
    call_pc: usize,
    arg_register: u8,
    budget: &ArgumentBudget,
) -> Option<OriginExpression> {
    let BlockSoFar {
        block,
        stored_values,
        captured_from,
    } = walked;
    let limit = || {
        Some(unknown(
            OriginUnknownReason::AnalysisLimit,
            instructions.get(call_pc).map(|call| call.id.clone()),
        ))
    };
    let pcs_before =
        &block.instruction_pcs[..block.instruction_pcs.partition_point(|&pc| pc < call_pc)];

    let mut current_reg = arg_register;
    let mut newtable_pc = None;
    let mut newtable_inst = None;

    for &pc in pcs_before.iter().rev() {
        if !budget.look_back_one() {
            return limit();
        }
        let Some(inst) = instructions.get(pc) else {
            continue;
        };
        let writes_current_reg =
            crate::call_frame::may_clobber(inst, &EffectTarget::Register { index: current_reg })
                || inst.writes.iter().any(|target| match target {
                    EffectTarget::Register { index } => *index == current_reg,
                    EffectTarget::RegisterRange { start, end } => {
                        (*start..=*end).contains(&current_reg)
                    }
                    EffectTarget::RegisterRangeToTop { start } => *start <= current_reg,
                    _ => false,
                });

        if writes_current_reg {
            if inst.mnemonic == "MOVE" {
                if let (Some(dest), Some(src)) =
                    (register_operand(inst, 0), register_operand(inst, 1))
                {
                    if dest == current_reg {
                        current_reg = src;
                        continue;
                    }
                }
            } else if inst.mnemonic == "NEWTABLE" {
                if let Some(dest) = register_operand(inst, 0) {
                    if dest == current_reg {
                        newtable_pc = Some(pc);
                        newtable_inst = Some(inst);
                        break;
                    }
                }
            }
            return None;
        }
    }

    let (Some(newtable_pc), Some(newtable_inst)) = (newtable_pc, newtable_inst) else {
        return None;
    };

    let span_pcs = &pcs_before[pcs_before.partition_point(|&pc| pc <= newtable_pc)..];

    let mut incomplete = false;
    // The last point at which something other than this prototype's own registers could have
    // written the table: when it gained a reference (as an argument, a capture, or a store to
    // a global, an upvalue or another table), or any later call or unrecognized table write.
    // A field written before that
    // point is not a fact at the call site, because the holder may have written
    // to the same key, so only fields written after it survive. This is tracked apart from
    // `incomplete`, which means a field could not be reconstructed: a consumer reading
    // fields alongside `incomplete` reasonably takes the fields it was given as known and
    // only the absent ones as missing, so a possibly-overwritten value must not be one of
    // the fields it was given.
    let mut last_escape_pc: Option<usize> = None;
    let captured =
        |register: u8, pc: usize| captured_from.get(&register).is_some_and(|&from| from <= pc);
    if span_pcs.len() > MAX_TABLE_SCAN_STEPS {
        incomplete = true;
    }

    let initial_reg = register_operand(newtable_inst, 0).unwrap_or(current_reg);
    let mut aliases = BTreeSet::new();
    aliases.insert(initial_reg);
    // Whether a closure made earlier shares a variable that has held the table. Nothing has
    // happened to the table yet, but any later call may write to it.
    let mut is_captured = captured(initial_reg, newtable_pc);

    let mut fields: BTreeMap<OriginLiteral, TableLiteralField> = BTreeMap::new();
    let mut field_pcs: BTreeMap<OriginLiteral, usize> = BTreeMap::new();
    let mut nested = NestedTables::default();
    // The last write whose key isn't known. It may have replaced any earlier field.
    let mut last_unknown_key_pc: Option<usize> = None;
    let mut seen_settable = false;

    for &pc in span_pcs {
        if !budget.look_back_one() {
            return limit();
        }
        let Some(inst) = instructions.get(pc) else {
            continue;
        };

        nested.observe(inst, &aliases);

        if inst.mnemonic == "SETLIST" {
            if let Some(dest) = register_operand(inst, 0) {
                if aliases.contains(&dest) {
                    return None;
                }
                // Another table's array part now holds this one.
                if aliases.iter().any(|&alias| reads_register(inst, alias))
                    || is_captured
                    || last_escape_pc.is_some()
                {
                    last_escape_pc = Some(pc);
                }
            }
        }

        if inst.mnemonic == "SETTABLE" {
            // As a key, a table can be found again with `next`.
            let stores_table = inst.operands.iter().skip(1).any(
                |operand| matches!(operand, TypedOperand::Register { index } if aliases.contains(index)),
            );
            if let Some(dest) = register_operand(inst, 0) {
                if aliases.contains(&dest) {
                    seen_settable = true;
                    // A table stored in itself can be reached and changed through that field.
                    if stores_table {
                        last_escape_pc = Some(pc);
                    }
                    match inst.operands.get(1) {
                        Some(TypedOperand::Constant { index, value }) => {
                            let key_id =
                                Some(StableId::constant(proto_from_instruction(&inst.id), *index));
                            if let Some(key) = origin_literal(value) {
                                let stored = match stored_values.get(&pc) {
                                    Some(value) => Some(origin_from_flow(value.clone())),
                                    None => expression_operand(inst, 2, &[]),
                                };
                                fields.retain(|field, _| {
                                    let is_replaced = is_same_key(field, &key);
                                    if is_replaced {
                                        nested.forget(field);
                                        incomplete = true;
                                    }
                                    !is_replaced
                                });
                                nested.store(&key, inst, stored.as_ref());
                                if let Some(val_expr) = stored {
                                    if fields.len() >= MAX_TABLE_FIELDS {
                                        incomplete = true;
                                    } else {
                                        field_pcs.insert(key.clone(), pc);
                                        fields.insert(
                                            key.clone(),
                                            TableLiteralField {
                                                key,
                                                key_id,
                                                value: val_expr,
                                                evidence: vec![inst.id.clone()],
                                            },
                                        );
                                    }
                                } else {
                                    incomplete = true;
                                }
                            } else {
                                incomplete = true;
                                nested.store_elsewhere(inst);
                            }
                        }
                        _ => {
                            incomplete = true;
                            last_unknown_key_pc = Some(pc);
                            nested.store_elsewhere(inst);
                        }
                    }
                } else {
                    // Once another holder exists, a write through a register this scan does
                    // not recognize may reach the table by way of that holder.
                    if stores_table || is_captured || last_escape_pc.is_some() {
                        last_escape_pc = Some(pc);
                    }
                }
            }
        }

        // The registers a CLOSURE reads are the locals it captures.
        if inst.mnemonic == "CLOSURE"
            && inst.reads.iter().any(
                |read| matches!(read, EffectTarget::Register { index } if aliases.contains(index)),
            )
        {
            last_escape_pc = Some(pc);
        }

        if matches!(inst.mnemonic.as_str(), "CALL" | "TAILCALL") {
            let base = register_operand(inst, 0).unwrap_or(0);
            // Any call may write the table through a holder that already exists.
            if aliases.contains(&base) || is_captured || last_escape_pc.is_some() {
                last_escape_pc = Some(pc);
            }
            if let Some((count, variable)) = count_operands(inst).first().copied() {
                if variable {
                    if aliases.iter().any(|&r| r > base) {
                        last_escape_pc = Some(pc);
                    }
                } else {
                    for arg_idx in 0..count.saturating_sub(1) {
                        if let Some(r) = base
                            .checked_add(1)
                            .and_then(|f| f.checked_add(arg_idx as u8))
                        {
                            if aliases.contains(&r) {
                                last_escape_pc = Some(pc);
                            }
                        }
                    }
                }
            }
        }

        if matches!(inst.mnemonic.as_str(), "SETGLOBAL" | "SETUPVAL") {
            if let Some(src) = register_operand(inst, 0) {
                if aliases.contains(&src) {
                    last_escape_pc = Some(pc);
                }
            }
        }

        if inst.mnemonic == "MOVE" {
            if let (Some(dest), Some(src)) = (register_operand(inst, 0), register_operand(inst, 1))
            {
                if aliases.contains(&src) {
                    aliases.insert(dest);
                    is_captured |= captured(dest, pc);
                } else {
                    aliases.remove(&dest);
                }
            }
        } else {
            let receiver_is_table =
                register_operand(inst, 1).is_some_and(|source| aliases.contains(&source));
            for target in &inst.writes {
                match target {
                    EffectTarget::Register { index } => {
                        aliases.remove(index);
                    }
                    EffectTarget::RegisterRange { start, end } => {
                        for r in *start..=*end {
                            aliases.remove(&r);
                        }
                    }
                    EffectTarget::RegisterRangeToTop { start } => {
                        aliases.retain(|r| *r < *start);
                    }
                    _ => {}
                }
            }
            // SELF also copies its receiver to A+1, where the call receives it.
            if inst.mnemonic == "SELF" && receiver_is_table {
                if let Some(copy) = register_operand(inst, 0).and_then(|a| a.checked_add(1)) {
                    aliases.insert(copy);
                    is_captured |= captured(copy, pc);
                }
            }
        }

        nested.forget_overwritten(inst, |register| captured(register, pc));

        // Reconstructed aliases obey the same lifetime boundary as dataflow.
        // A discarded result does not preserve aliases in callee scratch slots.
        if let Some(start) = crate::call_frame::invalidation_start(inst) {
            aliases.retain(|register| *register < start);
        }
    }

    if !aliases.contains(&arg_register) {
        return None;
    }

    for (key, instruction) in nested.changed() {
        if let Some(field) = fields.get_mut(key) {
            field.value = unknown(OriginUnknownReason::UnsupportedValue, [instruction.clone()]);
        }
    }

    if let Some(escape_pc) = last_escape_pc.max(last_unknown_key_pc) {
        fields.retain(|key, _| field_pcs.get(key).is_some_and(|pc| *pc > escape_pc));
        // The escape itself makes the contents incomplete, not merely the dropping of a
        // field: the holder may have added a key this prototype never writes, so the fields
        // that do survive are a subset of the table and not a description of it. Keying this
        // off whether anything was dropped reports a table whose every field postdates the
        // escape as completely described, which is a stronger claim than before the retention
        // step existed.
        incomplete = true;
        // Nothing left to say, so the dataflow's own conservative answer across that call
        // stands instead of an empty table that would read as an empty table.
        if fields.is_empty() {
            return None;
        }
    }

    if !seen_settable && !incomplete {
        return None;
    }

    let field_vec: Vec<TableLiteralField> = fields.into_values().collect();
    Some(bounded_expression(
        OriginExpressionKind::TableLiteral {
            fields: field_vec,
            incomplete,
        },
        [newtable_inst.id.clone()],
    ))
}

/// Resolve a parameter root and the field path leading to it, if the expression is one.
///
/// Returns the parameter index and the keys from the parameter outward, so `params.opts`
/// yields `(0, ["opts"])`. Anything whose root is not a parameter of this prototype, or whose
/// path passes through a non-constant key, yields `None`: a key read off an unknown base says
/// nothing about any parameter's contract.
fn parameter_root_path(
    expression: &OriginExpression,
    owner: &ProtoPath,
) -> Option<(u8, Vec<OriginLiteral>)> {
    match &expression.kind {
        OriginExpressionKind::Parameter { owner: at, index } if at == owner => {
            Some((*index, Vec::new()))
        }
        OriginExpressionKind::Field { base, key, .. } => {
            let (index, mut path) = parameter_root_path(base, owner)?;
            path.push(key.clone());
            Some((index, path))
        }
        _ => None,
    }
}

/// Constant-key table accesses whose base resolves to a parameter of this prototype.
fn collect_parameter_fields(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    in_states: &[RegisterState],
    captures: &Environment,
) -> Vec<ParameterFieldFact> {
    let frame_size = usize::from(proto.maxstacksize);
    let mut facts = Vec::new();
    for block in cfg.blocks.iter().filter(|block| block.is_reachable) {
        let mut state = in_states[block.index].clone();
        for &pc in &block.instruction_pcs {
            let Some(instruction) = instructions.get(pc) else {
                continue;
            };
            let access = match instruction.mnemonic.as_str() {
                // `SELF` reads a method name off its base exactly as `GETTABLE` reads a key.
                "GETTABLE" | "SELF" => Some(ParameterFieldAccess::Read),
                "SETTABLE" => Some(ParameterFieldAccess::Write),
                _ => None,
            };
            if let Some(access) = access {
                if let Some(fact) = parameter_field_fact(proto, instruction, &state, access) {
                    facts.push(fact);
                }
            }
            transfer(instruction, &mut state, captures, frame_size);
        }
    }
    facts.sort_by_key(|fact| fact.pc);
    facts
}

/// The constant at an exact operand position, or `None` if that operand is not a constant.
///
/// Distinct from `constant_operand`, which returns the nth constant anywhere in the
/// instruction. Where an instruction has two `RK` operands only a positional lookup can say
/// which one was read: `SETTABLE A B C` with a register key and a constant value has exactly
/// one constant, and it is the value.
fn constant_at(
    instruction: &SemanticInstruction,
    position: usize,
) -> Option<(usize, ConstantValue)> {
    match instruction.operands.get(position) {
        Some(TypedOperand::Constant { index, value }) => Some((*index, value.clone())),
        _ => None,
    }
}

fn parameter_field_fact(
    proto: &Prototype,
    instruction: &SemanticInstruction,
    state: &RegisterState,
    access: ParameterFieldAccess,
) -> Option<ParameterFieldFact> {
    // `GETTABLE A B C` and `SELF A B C` read the table in B and the key in C; `SETTABLE A B C`
    // writes the table in A with the key in B and the value in C. Both the key and the value
    // can be constants, so the key is read by position: taking the first constant anywhere in
    // the instruction reports the assigned value as the key whenever the key is a register.
    let (base_register, key_position) = match access {
        ParameterFieldAccess::Read => (register_operand(instruction, 1)?, 2),
        ParameterFieldAccess::Write => (register_operand(instruction, 0)?, 1),
    };
    let base = origin_from_flow(get_register(state, base_register));
    let (parameter_index, base_path) = parameter_root_path(&base, &proto.path)?;
    let (constant_index, constant) = constant_at(instruction, key_position)?;
    let key = origin_literal(&constant)?;
    let key_id = StableId::constant(proto_from_instruction(&instruction.id), constant_index);
    Some(ParameterFieldFact {
        access_id: instruction.id.clone(),
        proto_path: proto.path.clone(),
        pc: instruction.pc,
        mnemonic: instruction.mnemonic.clone(),
        access,
        parameter_index,
        base_path,
        key,
        key_id: Some(key_id.clone()),
        evidence: vec![instruction.id.clone(), key_id],
    })
}

/// Whether the function has a parameter and an instruction that could access a field of it.
fn may_access_parameter_fields(proto: &Prototype, instructions: &[SemanticInstruction]) -> bool {
    proto.numparams > 0
        && instructions.iter().any(|instruction| {
            let key_position = match instruction.mnemonic.as_str() {
                "GETTABLE" | "SELF" => 2,
                "SETTABLE" => 1,
                _ => return false,
            };
            constant_at(instruction, key_position).is_some()
        })
}

fn collect_calls(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    in_states: &[RegisterState],
    captures: &Environment,
    budget: &ArgumentBudget,
) -> Vec<CallOriginFact> {
    let mut calls = Vec::new();
    let reachable_pcs: BTreeSet<_> = cfg
        .blocks
        .iter()
        .filter(|block| block.is_reachable)
        .flat_map(|block| block.instruction_pcs.iter().copied())
        .collect();
    for block in cfg.blocks.iter().filter(|block| block.is_reachable) {
        let mut state = in_states[block.index].clone();
        let mut walked = BlockSoFar {
            block,
            stored_values: BTreeMap::new(),
            captured_from: &captures.captured_from,
        };
        for &pc in &block.instruction_pcs {
            let Some(instruction) = instructions.get(pc) else {
                continue;
            };
            if is_call(instruction) {
                calls.push(call_fact(
                    proto,
                    instruction,
                    instructions,
                    &state,
                    Ok(&walked),
                    budget,
                ));
            }
            if let ("SETTABLE", Some(TypedOperand::Register { index })) =
                (instruction.mnemonic.as_str(), instruction.operands.get(2))
            {
                walked
                    .stored_values
                    .insert(pc, get_register(&state, *index));
            }
            transfer(
                instruction,
                &mut state,
                captures,
                usize::from(proto.maxstacksize),
            );
        }
    }
    for instruction in instructions
        .iter()
        .filter(|instruction| is_call(instruction))
    {
        if !reachable_pcs.contains(&instruction.pc) {
            calls.push(call_fact(
                proto,
                instruction,
                instructions,
                &[],
                Err(OriginUnknownReason::Unreachable),
                budget,
            ));
        }
    }
    calls.sort_by_key(|call| call.pc);
    calls
}

fn enumerate_calls_with_reason(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    reason: OriginUnknownReason,
    budget: &ArgumentBudget,
) -> Vec<CallOriginFact> {
    instructions
        .iter()
        .filter(|instruction| is_call(instruction))
        .map(|instruction| call_fact(proto, instruction, instructions, &[], Err(reason), budget))
        .collect()
}

/// Argument indices at fixed registers before an open window's top-dependent tail.
///
/// The tail starts at the destination of the instruction that produced an unknown number of
/// results, and that instruction already marked every register from there upward with
/// `OpenResultWindow`. The first such register above the callee therefore bounds the
/// determinable prefix.
///
/// Finding that marker is required, not merely used when present. Without it there is
/// nothing to say where the argument list ends, and counting registers up to the frame size
/// instead would report arguments the call does not have. An unmodeled instruction that
/// invalidated the frame under a different reason is exactly that case, so the absence of the
/// marker yields an empty prefix and the window reports only its reason.
fn determinable_prefix_length(
    state: &[FlowValue],
    base: u8,
    frame_size: usize,
) -> std::ops::Range<usize> {
    let first = match base.checked_add(1) {
        Some(first) => usize::from(first),
        None => return 0..0,
    };
    let tail = (first..frame_size).find(|register| {
        matches!(
            state.get(*register),
            Some(FlowValue::Origin(value)) if matches!(
                value.kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::OpenResultWindow,
                }
            )
        )
    });
    match tail {
        Some(tail) => 0..tail.saturating_sub(first),
        None => 0..0,
    }
}

/// The arguments of one call. `context` is the block being walked, or the reason no argument
/// of this call can be known.
fn call_fact(
    proto: &Prototype,
    instruction: &SemanticInstruction,
    instructions: &[SemanticInstruction],
    state: &[FlowValue],
    context: Result<&BlockSoFar<'_>, OriginUnknownReason>,
    budget: &ArgumentBudget,
) -> CallOriginFact {
    let base = register_operand(instruction, 0).unwrap_or(0);
    let argument_count = count_operands(instruction).first().copied();
    let frame_size = usize::from(proto.maxstacksize);
    let fixed_argument = |argument_index: usize| {
        let register = base
            .checked_add(1)
            .and_then(|first| first.checked_add(argument_index as u8))
            .unwrap_or(u8::MAX);
        let origin = match context {
            Ok(block) => {
                reconstruct_table_literal(block, instructions, instruction.pc, register, budget)
                    .unwrap_or_else(|| origin_from_flow(get_register(state, register)))
            }
            Err(reason) => unknown(reason, [instruction.id.clone()]),
        };
        let origin = if budget.keep(&origin) {
            origin
        } else if budget.keep_placeholder() {
            unknown(OriginUnknownReason::AnalysisLimit, [])
        } else {
            return None;
        };
        Some(FixedArgumentOrigin {
            argument_index,
            register,
            origin,
        })
    };
    // Every argument or none: a shorter list would read as a call with fewer arguments.
    let over_budget = |argument_count| CallArgumentWindow::Open {
        reason: OriginUnknownReason::AnalysisLimit,
        arguments: Vec::new(),
        argument_count,
    };
    let argument_window = match argument_count {
        Some((_, true)) => determinable_prefix_length(state, base, frame_size)
            .map(fixed_argument)
            .collect::<Option<Vec<_>>>()
            .map_or_else(
                || over_budget(None),
                |arguments| CallArgumentWindow::Open {
                    reason: context
                        .err()
                        .unwrap_or(OriginUnknownReason::OpenArgumentWindow),
                    arguments,
                    argument_count: None,
                },
            ),
        Some((count, false)) => (0..count.saturating_sub(1))
            .map(fixed_argument)
            .collect::<Option<Vec<_>>>()
            .map_or_else(
                || over_budget(Some(count.saturating_sub(1))),
                |arguments| CallArgumentWindow::Fixed { arguments },
            ),
        None => CallArgumentWindow::Open {
            reason: context
                .err()
                .unwrap_or(OriginUnknownReason::UnsupportedInstruction),
            arguments: Vec::new(),
            argument_count: None,
        },
    };
    CallOriginFact {
        call_id: instruction.id.clone(),
        proto_path: proto.path.clone(),
        pc: instruction.pc,
        call_kind: instruction.mnemonic.clone(),
        callee_register: base,
        argument_window,
        callee_origin: context
            .is_ok()
            .then(|| origin_from_flow(get_register(state, base)))
            .filter(|origin| budget.keep(origin)),
    }
}

fn derive_child_captures(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    dataflow: &DataflowResult,
    parent_captures: &Environment,
    summary: &crate::capture_mutation::CaptureMutationSummary,
    budget: &ArgumentBudget,
) -> BTreeMap<usize, CaptureEnvironment> {
    if dataflow.exhausted {
        return BTreeMap::new();
    }
    let mut environments: BTreeMap<usize, BTreeMap<u8, MergeTree<OriginExpression>>> =
        BTreeMap::new();
    let later_writes = LaterWrites::new(instructions, cfg, is_closure_binding);
    let mut cursor = StateCursor::new(
        cfg,
        &dataflow.in_states,
        instructions,
        parent_captures,
        usize::from(proto.maxstacksize),
    );
    // Block and position of each closure, in program order.
    let closures: BTreeMap<usize, (usize, usize)> = cfg
        .blocks
        .iter()
        .filter(|block| block.is_reachable)
        .flat_map(|block| {
            let pcs = block.instruction_pcs.iter().enumerate();
            pcs.map(|(position, &pc)| (pc, (block.index, position)))
        })
        .filter(|(pc, _)| {
            instructions
                .get(*pc)
                .is_some_and(|instruction| instruction.mnemonic == "CLOSURE")
        })
        .collect();
    for (pc, (block, position)) in closures {
        let closure = &instructions[pc];
        let Some(child_index) = closure.operands.iter().find_map(|operand| match operand {
            TypedOperand::Prototype { index, .. } => Some(*index),
            _ => None,
        }) else {
            continue;
        };
        let Some(child) = proto.protos.get(child_index) else {
            continue;
        };
        let state = cursor.before(block, position);
        let destination = register_operand(closure, 0);
        let candidate = environments.entry(child_index).or_default();
        for slot in 0..child.upvalues.len() {
            let descriptor_pc = closure.pc + 1 + slot;
            let value = instructions
                .get(descriptor_pc)
                .map(|descriptor| {
                    capture_from_descriptor(
                        proto,
                        child,
                        slot as u8,
                        closure,
                        destination,
                        descriptor,
                        state,
                        &later_writes,
                        parent_captures,
                        summary,
                    )
                })
                .unwrap_or_else(|| {
                    unknown(
                        OriginUnknownReason::AmbiguousCapture,
                        [StableId::upvalue(child.path.clone(), slot)],
                    )
                });
            let value = if budget.keep(&value) {
                value
            } else {
                unknown(OriginUnknownReason::AnalysisLimit, [])
            };
            candidate
                .entry(slot as u8)
                .or_default()
                .push(value, join_capture);
        }
    }
    environments
        .into_iter()
        .map(|(child, slots)| {
            let environment = slots
                .into_iter()
                .filter_map(|(slot, values)| Some((slot, values.finish(join_capture)?)))
                .collect();
            (child, environment)
        })
        .collect()
}

/// What a slot captures when several closures of one prototype capture different things.
fn join_capture(left: &OriginExpression, right: &OriginExpression) -> OriginExpression {
    merge_equal(left, right).unwrap_or_else(|| {
        unknown(
            OriginUnknownReason::AmbiguousCapture,
            left.evidence.iter().chain(&right.evidence).cloned(),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn capture_from_descriptor(
    parent: &Prototype,
    child: &Prototype,
    slot: u8,
    closure: &SemanticInstruction,
    closure_destination: Option<u8>,
    descriptor: &SemanticInstruction,
    state: &RegisterState,
    later_writes: &LaterWrites,
    parent_captures: &Environment,
    summary: &crate::capture_mutation::CaptureMutationSummary,
) -> OriginExpression {
    let child_id = StableId::upvalue(child.path.clone(), slot as usize);
    if summary.is_child_slot_mutated(&child.path, slot) || !is_closure_binding(descriptor) {
        return unknown(
            OriginUnknownReason::MutableCapture,
            [child_id, closure.id.clone(), descriptor.id.clone()],
        );
    }
    let value = match descriptor.reads.first() {
        Some(EffectTarget::Register { index }) => {
            if Some(*index) == closure_destination
                || summary.is_local_register_mutated(&parent.path, *index)
                || later_writes.may_write_register(closure.pc, *index)
            {
                unknown(OriginUnknownReason::MutableCapture, [])
            } else {
                origin_from_flow(get_register(state, *index))
            }
        }
        Some(EffectTarget::Upvalue { index, .. }) => {
            if summary.is_upvalue_slot_mutated(&parent.path, *index)
                || later_writes.may_write_upvalue(closure.pc, *index)
            {
                unknown(OriginUnknownReason::MutableCapture, [])
            } else {
                parent_captures
                    .captures
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| unknown(OriginUnknownReason::AmbiguousCapture, []))
            }
        }
        _ => unknown(OriginUnknownReason::AmbiguousCapture, []),
    };
    if contains_table(&value) {
        return unknown(
            OriginUnknownReason::MutableCapture,
            [child_id, closure.id.clone(), descriptor.id.clone()],
        );
    }
    if contains_alternatives(&value) {
        return unknown(
            OriginUnknownReason::AmbiguousCapture,
            [child_id, closure.id.clone(), descriptor.id.clone()],
        );
    }
    add_expression_evidence(value, [child_id, closure.id.clone(), descriptor.id.clone()])
}

/// Replays blocks up to chosen instructions, going on from the last one where it can.
struct StateCursor<'a> {
    cfg: &'a ControlFlowGraph,
    in_states: &'a [RegisterState],
    instructions: &'a [SemanticInstruction],
    captures: &'a Environment,
    frame_size: usize,
    block: usize,
    /// How many instructions of `block` have been applied to `state`.
    applied: usize,
    state: RegisterState,
}

impl<'a> StateCursor<'a> {
    fn new(
        cfg: &'a ControlFlowGraph,
        in_states: &'a [RegisterState],
        instructions: &'a [SemanticInstruction],
        captures: &'a Environment,
        frame_size: usize,
    ) -> Self {
        Self {
            cfg,
            in_states,
            instructions,
            captures,
            frame_size,
            block: usize::MAX,
            applied: 0,
            state: RegisterState::default(),
        }
    }

    /// The registers just before the instruction at `position` in `block`.
    fn before(&mut self, block: usize, position: usize) -> &RegisterState {
        if self.block != block || self.applied > position {
            self.block = block;
            self.applied = 0;
            self.state = self.in_states[block].clone();
        }
        for &pc in &self.cfg.blocks[block].instruction_pcs[self.applied..position] {
            if let Some(instruction) = self.instructions.get(pc) {
                transfer(instruction, &mut self.state, self.captures, self.frame_size);
            }
        }
        self.applied = position;
        &self.state
    }
}

fn root_capture_environment(proto: &Prototype) -> CaptureEnvironment {
    proto
        .upvalues
        .iter()
        .enumerate()
        .map(|(index, upvalue)| {
            let id = StableId::upvalue(proto.path.clone(), index);
            (
                index as u8,
                expression(
                    OriginExpressionKind::Upvalue {
                        owner: proto.path.clone(),
                        index: index as u8,
                        name: upvalue.name.as_ref().map(|name| name.display.clone()),
                    },
                    [id],
                ),
            )
        })
        .collect()
}

fn unknown_capture_environment(proto: &Prototype) -> CaptureEnvironment {
    proto
        .upvalues
        .iter()
        .enumerate()
        .map(|(index, _)| {
            (
                index as u8,
                unknown(
                    OriginUnknownReason::AmbiguousCapture,
                    [StableId::upvalue(proto.path.clone(), index)],
                ),
            )
        })
        .collect()
}

fn expression_operand(
    instruction: &SemanticInstruction,
    operand_index: usize,
    state: &[FlowValue],
) -> Option<OriginExpression> {
    match instruction.operands.get(operand_index)? {
        TypedOperand::Register { index } => Some(origin_from_flow(get_register(state, *index))),
        TypedOperand::Constant { index, value } => {
            let id = StableId::constant(proto_from_instruction(&instruction.id), *index);
            Some(literal(
                Some(id.clone()),
                value,
                [id, instruction.id.clone()],
            ))
        }
        _ => None,
    }
}

fn literal(
    constant_id: Option<StableId>,
    value: &ConstantValue,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    let evidence: Vec<_> = evidence.into_iter().collect();
    origin_literal(value).map_or_else(
        || {
            unknown(
                OriginUnknownReason::UnsupportedValue,
                evidence.iter().cloned(),
            )
        },
        |value| {
            expression(
                OriginExpressionKind::Literal { constant_id, value },
                evidence.iter().cloned(),
            )
        },
    )
}

fn origin_literal(value: &ConstantValue) -> Option<OriginLiteral> {
    match value {
        ConstantValue::Nil => Some(OriginLiteral::Nil),
        ConstantValue::Boolean(value) => Some(OriginLiteral::Boolean { value: *value }),
        ConstantValue::Integer { val, raw_hex } => Some(OriginLiteral::Integer {
            value: *val,
            raw_hex: raw_hex.clone(),
        }),
        ConstantValue::Float {
            raw_hex,
            is_nan,
            is_inf,
            ..
        } => Some(OriginLiteral::Float {
            raw_hex: raw_hex.clone(),
            is_nan: *is_nan,
            is_inf: *is_inf,
        }),
        ConstantValue::ShortString(value) | ConstantValue::LongString(value) => {
            Some(OriginLiteral::String {
                value: value.clone(),
            })
        }
    }
}

/// Whether Lua uses one table slot for both keys. Numbers compare by value, so `0` and `-0`
/// are one key, and so is a whole number stored as an integer or as a float.
fn is_same_key(left: &OriginLiteral, right: &OriginLiteral) -> bool {
    let number = |key: &OriginLiteral| match key {
        // Integers too large for a float to hold can only look equal, never different.
        #[allow(clippy::cast_precision_loss)]
        OriginLiteral::Integer { value, .. } => Some(*value as f64),
        OriginLiteral::Float { raw_hex, .. } => float_from_raw_hex(raw_hex),
        _ => None,
    };
    left == right || number(left).is_some_and(|left| number(right) == Some(left))
}

fn string_literal(value: &ConstantValue) -> Option<LuaString> {
    match value {
        ConstantValue::ShortString(value) | ConstantValue::LongString(value) => Some(value.clone()),
        _ => None,
    }
}

fn expression(
    kind: OriginExpressionKind,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    OriginExpression {
        kind,
        evidence: evidence
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

fn unknown(
    reason: OriginUnknownReason,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    expression(OriginExpressionKind::Unknown { reason }, evidence)
}

fn bounded_expression(
    kind: OriginExpressionKind,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    let candidate = expression(kind, evidence);
    if let Some(reason) = first_cutoff(&candidate) {
        return unknown(reason, candidate.evidence);
    }
    let (depth, nodes) = expression_size(&candidate);
    if depth > MAX_EXPRESSION_DEPTH {
        unknown(
            OriginUnknownReason::ExpressionDepthLimit,
            candidate.evidence,
        )
    } else if nodes > MAX_EXPRESSION_NODES {
        unknown(OriginUnknownReason::ExpressionNodeLimit, candidate.evidence)
    } else {
        candidate
    }
}

fn first_cutoff(expression: &OriginExpression) -> Option<OriginUnknownReason> {
    match &expression.kind {
        OriginExpressionKind::Unknown { reason }
            if matches!(
                reason,
                OriginUnknownReason::ExpressionDepthLimit
                    | OriginUnknownReason::ExpressionNodeLimit
                    | OriginUnknownReason::RegisterWindowLimit
                    | OriginUnknownReason::AnalysisLimit
            ) =>
        {
            Some(*reason)
        }
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => first_cutoff(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            first_cutoff(left).or_else(|| first_cutoff(right))
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter().find_map(first_cutoff)
        }
        OriginExpressionKind::TableLiteral { fields, .. } => {
            fields.iter().find_map(|field| first_cutoff(&field.value))
        }
        OriginExpressionKind::Alternatives { options } => options.iter().find_map(first_cutoff),
        _ => None,
    }
}

/// Whether any subexpression is an explicit `Unknown`.
///
/// A join may now report `Alternatives` in which one option is `Unknown`, which is strictly
/// more information than a collapsed unknown but is not the conservative reading. A consumer
/// that wants the conservative reading derives it with this.
pub fn has_unknown(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Unknown { .. } => true,
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => has_unknown(base),
        OriginExpressionKind::Binary { left, right, .. } => has_unknown(left) || has_unknown(right),
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => parts.iter().any(has_unknown),
        OriginExpressionKind::TableLiteral { fields, .. } => {
            fields.iter().any(|field| has_unknown(&field.value))
        }
        OriginExpressionKind::Alternatives { options } => options.iter().any(has_unknown),
        _ => false,
    }
}

/// Whether any subexpression is the `ControlFlowConflict` top of the lattice.
///
/// Recursive rather than top-level: a transfer function can embed a widened slot inside a
/// larger expression, and such an expression must absorb a join for the same termination
/// reason the bare marker does.
fn has_control_flow_conflict(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Unknown { reason } => {
            matches!(reason, OriginUnknownReason::ControlFlowConflict)
        }
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => has_control_flow_conflict(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            has_control_flow_conflict(left) || has_control_flow_conflict(right)
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter().any(has_control_flow_conflict)
        }
        OriginExpressionKind::TableLiteral { fields, .. } => fields
            .iter()
            .any(|field| has_control_flow_conflict(&field.value)),
        OriginExpressionKind::Alternatives { options } => {
            options.iter().any(has_control_flow_conflict)
        }
        _ => false,
    }
}

fn contains_alternatives(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Alternatives { .. } => true,
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => contains_alternatives(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            contains_alternatives(left) || contains_alternatives(right)
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter().any(contains_alternatives)
        }
        OriginExpressionKind::TableLiteral { fields, .. } => fields
            .iter()
            .any(|field| contains_alternatives(&field.value)),
        _ => false,
    }
}

fn expression_size(expression: &OriginExpression) -> (usize, usize) {
    match &expression.kind {
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => {
            let (depth, nodes) = expression_size(base);
            (depth.saturating_add(1), nodes.saturating_add(1))
        }
        OriginExpressionKind::Binary { left, right, .. } => {
            let (left_depth, left_nodes) = expression_size(left);
            let (right_depth, right_nodes) = expression_size(right);
            (
                left_depth.max(right_depth).saturating_add(1),
                left_nodes.saturating_add(right_nodes).saturating_add(1),
            )
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            let mut depth = 0usize;
            let mut nodes = 1usize;
            for part in parts {
                let (part_depth, part_nodes) = expression_size(part);
                depth = depth.max(part_depth);
                nodes = nodes.saturating_add(part_nodes);
            }
            (depth.saturating_add(1), nodes)
        }
        OriginExpressionKind::TableLiteral { fields, .. } => {
            let mut depth = 0usize;
            let mut nodes = 1usize;
            for field in fields {
                let (part_depth, part_nodes) = expression_size(&field.value);
                depth = depth.max(part_depth);
                nodes = nodes.saturating_add(part_nodes).saturating_add(1);
            }
            (depth.saturating_add(1), nodes)
        }
        OriginExpressionKind::Alternatives { options } => {
            let mut depth = 0usize;
            let mut nodes = 1usize;
            for opt in options {
                let (opt_depth, opt_nodes) = expression_size(opt);
                depth = depth.max(opt_depth);
                nodes = nodes.saturating_add(opt_nodes);
            }
            (depth.saturating_add(1), nodes)
        }
        _ => (1, 1),
    }
}

/// Nodes and evidence IDs in an expression, as a measure of the memory it holds.
fn retained_nodes(expression: &OriginExpression) -> usize {
    let children = match &expression.kind {
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => retained_nodes(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            retained_nodes(left) + retained_nodes(right)
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. }
        | OriginExpressionKind::Alternatives { options: parts } => {
            parts.iter().map(retained_nodes).sum()
        }
        OriginExpressionKind::TableLiteral { fields, .. } => fields
            .iter()
            .map(|field| 1 + field.evidence.len() + retained_nodes(&field.value))
            .sum(),
        _ => 0,
    };
    1 + expression.evidence.len() + children
}

fn merge_equal(left: &OriginExpression, right: &OriginExpression) -> Option<OriginExpression> {
    if !same_shape(left, right) {
        return None;
    }
    let mut merged = left.clone();
    union_expression_evidence(&mut merged, right);
    Some(merged)
}

/// Whether two expressions are equal apart from the evidence of every node in them.
fn same_shape(left: &OriginExpression, right: &OriginExpression) -> bool {
    let all = |left: &[OriginExpression], right: &[OriginExpression]| {
        left.len() == right.len() && left.iter().zip(right).all(|(l, r)| same_shape(l, r))
    };
    match (&left.kind, &right.kind) {
        (
            OriginExpressionKind::Field {
                base: left_base,
                key: left_key,
                key_id: left_id,
            },
            OriginExpressionKind::Field {
                base: right_base,
                key: right_key,
                key_id: right_id,
            },
        ) => left_key == right_key && left_id == right_id && same_shape(left_base, right_base),
        (OriginExpressionKind::Concat { parts: l }, OriginExpressionKind::Concat { parts: r })
        | (
            OriginExpressionKind::Table { entries: l },
            OriginExpressionKind::Table { entries: r },
        )
        | (
            OriginExpressionKind::Alternatives { options: l },
            OriginExpressionKind::Alternatives { options: r },
        ) => all(l, r),
        (
            OriginExpressionKind::LoopVariable {
                loop_id: left_id,
                loop_kind: left_kind,
                variable_index: left_index,
                over: left_over,
            },
            OriginExpressionKind::LoopVariable {
                loop_id: right_id,
                loop_kind: right_kind,
                variable_index: right_index,
                over: right_over,
            },
        ) => {
            (left_id, left_kind, left_index) == (right_id, right_kind, right_index)
                && all(left_over, right_over)
        }
        (
            OriginExpressionKind::TableLiteral {
                fields: left_fields,
                incomplete: left_incomplete,
            },
            OriginExpressionKind::TableLiteral {
                fields: right_fields,
                incomplete: right_incomplete,
            },
        ) => {
            left_incomplete == right_incomplete
                && left_fields.len() == right_fields.len()
                && left_fields.iter().zip(right_fields).all(|(l, r)| {
                    l.key == r.key && l.key_id == r.key_id && same_shape(&l.value, &r.value)
                })
        }
        (
            OriginExpressionKind::Unary {
                operator: left_operator,
                operand: left_operand,
            },
            OriginExpressionKind::Unary {
                operator: right_operator,
                operand: right_operand,
            },
        ) => left_operator == right_operator && same_shape(left_operand, right_operand),
        (
            OriginExpressionKind::Binary {
                operator: left_operator,
                left: left_left,
                right: left_right,
            },
            OriginExpressionKind::Binary {
                operator: right_operator,
                left: right_left,
                right: right_right,
            },
        ) => {
            left_operator == right_operator
                && same_shape(left_left, right_left)
                && same_shape(left_right, right_right)
        }
        // Every remaining kind is a leaf, whose evidence is outside its `kind`.
        (left, right) => left == right,
    }
}

fn contains_table(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Table { .. } | OriginExpressionKind::TableLiteral { .. } => true,
        OriginExpressionKind::Field { base, .. }
        | OriginExpressionKind::Unary { operand: base, .. } => contains_table(base),
        OriginExpressionKind::Binary { left, right, .. } => {
            contains_table(left) || contains_table(right)
        }
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. } => {
            parts.iter().any(contains_table)
        }
        OriginExpressionKind::Alternatives { options } => options.iter().any(contains_table),
        _ => false,
    }
}

fn union_expression_evidence(left: &mut OriginExpression, right: &OriginExpression) {
    left.evidence = left
        .evidence
        .iter()
        .chain(&right.evidence)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    match (&mut left.kind, &right.kind) {
        (
            OriginExpressionKind::Field { base: left, .. },
            OriginExpressionKind::Field { base: right, .. },
        )
        | (
            OriginExpressionKind::Unary { operand: left, .. },
            OriginExpressionKind::Unary { operand: right, .. },
        ) => union_expression_evidence(left, right),
        (
            OriginExpressionKind::Binary {
                left: left_left,
                right: left_right,
                ..
            },
            OriginExpressionKind::Binary {
                left: right_left,
                right: right_right,
                ..
            },
        ) => {
            union_expression_evidence(left_left, right_left);
            union_expression_evidence(left_right, right_right);
        }
        (
            OriginExpressionKind::Concat { parts: left },
            OriginExpressionKind::Concat { parts: right },
        )
        | (
            OriginExpressionKind::Table { entries: left },
            OriginExpressionKind::Table { entries: right },
        )
        | (
            OriginExpressionKind::LoopVariable { over: left, .. },
            OriginExpressionKind::LoopVariable { over: right, .. },
        ) => {
            for (left, right) in left.iter_mut().zip(right) {
                union_expression_evidence(left, right);
            }
        }
        (
            OriginExpressionKind::TableLiteral { fields: left, .. },
            OriginExpressionKind::TableLiteral { fields: right, .. },
        ) if left.len() == right.len() => {
            for (left, right) in left.iter_mut().zip(right) {
                if left.key == right.key {
                    left.evidence = left
                        .evidence
                        .iter()
                        .chain(&right.evidence)
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    union_expression_evidence(&mut left.value, &right.value);
                }
            }
        }
        (
            OriginExpressionKind::Alternatives { options: left },
            OriginExpressionKind::Alternatives { options: right },
        ) if left.len() == right.len() => {
            for (left, right) in left.iter_mut().zip(right) {
                union_expression_evidence(left, right);
            }
        }
        _ => {}
    }
}

fn collect_candidate_options(expr: &OriginExpression, out: &mut Vec<OriginExpression>) {
    match &expr.kind {
        OriginExpressionKind::Alternatives { options } => {
            for opt in options {
                collect_candidate_options(opt, out);
            }
        }
        _ => {
            out.push(expr.clone());
        }
    }
}

fn add_expression_evidence(
    mut expression: OriginExpression,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    expression.evidence = expression
        .evidence
        .into_iter()
        .chain(evidence)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    expression
}

fn add_evidence(value: FlowValue, evidence: &StableId) -> FlowValue {
    match value {
        FlowValue::Origin(expression) => match expression.evidence.binary_search(evidence) {
            Ok(_) => FlowValue::Origin(expression),
            Err(_) => FlowValue::origin(add_expression_evidence(
                Arc::unwrap_or_clone(expression),
                [evidence.clone()],
            )),
        },
        FlowValue::Bottom => FlowValue::Bottom,
    }
}

fn origin_from_flow(value: FlowValue) -> OriginExpression {
    match value {
        FlowValue::Origin(expression) => Arc::unwrap_or_clone(expression),
        FlowValue::Bottom => unknown(OriginUnknownReason::MissingDefinition, []),
    }
}

fn get_register(state: &[FlowValue], index: u8) -> FlowValue {
    state
        .get(usize::from(index))
        .cloned()
        .unwrap_or_else(|| FlowValue::origin(unknown(OriginUnknownReason::RegisterWindowLimit, [])))
}

fn set_register(state: &mut RegisterState, index: u8, value: FlowValue) {
    if let Some(slot) = state.get_mut(usize::from(index)) {
        *slot = value;
    }
}

fn invalidate_from(
    state: &mut RegisterState,
    start: u8,
    frame_size: usize,
    reason: OriginUnknownReason,
    evidence: impl IntoIterator<Item = StableId>,
) {
    let value = FlowValue::origin(unknown(reason, evidence));
    for slot in state.iter_mut().take(frame_size).skip(usize::from(start)) {
        *slot = value.clone();
    }
}

fn invalidate_all(
    state: &mut RegisterState,
    reason: OriginUnknownReason,
    evidence: impl IntoIterator<Item = StableId>,
) {
    let value = FlowValue::origin(unknown(reason, evidence));
    for slot in state {
        *slot = value.clone();
    }
}

fn written_registers(instruction: &SemanticInstruction, frame_size: usize) -> Vec<u8> {
    let mut registers = BTreeSet::new();
    for write in &instruction.writes {
        match write {
            EffectTarget::Register { index } => {
                registers.insert(*index);
            }
            EffectTarget::RegisterRange { start, end } => {
                registers.extend(*start..=*end);
            }
            EffectTarget::RegisterRangeToTop { start } => {
                registers.extend(
                    (usize::from(*start)..frame_size.min(usize::from(u8::MAX) + 1))
                        .map(|register| register as u8),
                );
            }
            _ => {}
        }
    }
    registers.into_iter().collect()
}

fn count_operands(instruction: &SemanticInstruction) -> Vec<(usize, bool)> {
    instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Count { value, is_variable } => Some((*value, *is_variable)),
            _ => None,
        })
        .collect()
}

fn register_operand(instruction: &SemanticInstruction, ordinal: usize) -> Option<u8> {
    instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        })
        .nth(ordinal)
}

fn constant_operand(
    instruction: &SemanticInstruction,
    ordinal: usize,
) -> Option<(usize, ConstantValue)> {
    instruction
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Constant { index, value } => Some((*index, value.clone())),
            _ => None,
        })
        .nth(ordinal)
}

fn upvalue_operand(instruction: &SemanticInstruction) -> Option<(u8, Option<Arc<str>>)> {
    instruction
        .operands
        .iter()
        .find_map(|operand| match operand {
            TypedOperand::Upvalue { index, name } => Some((*index, name.clone())),
            _ => None,
        })
}

fn proto_from_instruction(id: &StableId) -> ProtoPath {
    match id {
        StableId::Instruction { proto, .. } => proto.clone(),
        _ => ProtoPath::root(),
    }
}

fn is_call(instruction: &SemanticInstruction) -> bool {
    matches!(instruction.mnemonic.as_str(), "CALL" | "TAILCALL")
}

fn is_closure_binding(instruction: &SemanticInstruction) -> bool {
    instruction.implicit_effects.iter().any(|effect| {
        matches!(
            effect,
            ImplicitEffect::CompanionPair { companion_role, .. }
                if companion_role == "closure_binding"
        )
    })
}

fn is_known_lua51_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "MOVE"
            | "LOADK"
            | "LOADBOOL"
            | "LOADNIL"
            | "GETUPVAL"
            | "GETGLOBAL"
            | "GETTABLE"
            | "SETGLOBAL"
            | "SETUPVAL"
            | "SETTABLE"
            | "NEWTABLE"
            | "SELF"
            | "ADD"
            | "SUB"
            | "MUL"
            | "DIV"
            | "MOD"
            | "POW"
            | "UNM"
            | "NOT"
            | "LEN"
            | "CONCAT"
            | "JMP"
            | "EQ"
            | "LT"
            | "LE"
            | "TEST"
            | "TESTSET"
            | "CALL"
            | "TAILCALL"
            | "RETURN"
            | "FORLOOP"
            | "FORPREP"
            | "TFORLOOP"
            | "SETLIST"
            | "CLOSE"
            | "CLOSURE"
            | "VARARG"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_join_unions_nested_evidence() {
        let left = bounded_expression(
            OriginExpressionKind::Unary {
                operator: "LEN".into(),
                operand: Box::new(expression(
                    OriginExpressionKind::Parameter {
                        owner: ProtoPath::root(),
                        index: 0,
                    },
                    [StableId::instruction(ProtoPath::root(), 1)],
                )),
            },
            [StableId::instruction(ProtoPath::root(), 2)],
        );
        let right = bounded_expression(
            OriginExpressionKind::Unary {
                operator: "LEN".into(),
                operand: Box::new(expression(
                    OriginExpressionKind::Parameter {
                        owner: ProtoPath::root(),
                        index: 0,
                    },
                    [StableId::instruction(ProtoPath::root(), 3)],
                )),
            },
            [StableId::instruction(ProtoPath::root(), 4)],
        );
        let merged = merge_equal(&left, &right).expect("same expression must merge");
        assert_eq!(merged.evidence.len(), 2);
        let OriginExpressionKind::Unary { operand, .. } = merged.kind else {
            panic!("expected unary expression")
        };
        assert_eq!(operand.evidence.len(), 2);
    }

    #[test]
    fn bounded_join_emits_alternatives() {
        let parameter = FlowValue::origin(expression(
            OriginExpressionKind::Parameter {
                owner: ProtoPath::root(),
                index: 0,
            },
            [],
        ));
        let literal = FlowValue::origin(expression(
            OriginExpressionKind::Literal {
                constant_id: None,
                value: OriginLiteral::Nil,
            },
            [],
        ));
        let joined = meet_value(&parameter, &literal);
        let OriginExpressionKind::Alternatives { options } = origin_from_flow(joined.clone()).kind
        else {
            panic!("expected alternatives, got {joined:?}");
        };
        assert_eq!(options.len(), 2);
    }

    fn root_parameter() -> FlowValue {
        FlowValue::origin(expression(
            OriginExpressionKind::Parameter {
                owner: ProtoPath::root(),
                index: 0,
            },
            [],
        ))
    }

    fn open_result_tail() -> FlowValue {
        FlowValue::origin(unknown(OriginUnknownReason::OpenResultWindow, []))
    }

    #[test]
    fn the_determinable_prefix_stops_at_the_open_result_tail() {
        // Callee in R(1), two determinable arguments in R(2) and R(3), and the
        // top-producing instruction's results from R(4) upward.
        let mut state = vec![root_parameter(); 8];
        for slot in state.iter_mut().skip(4) {
            *slot = open_result_tail();
        }
        assert_eq!(determinable_prefix_length(&state, 1, 8), 0..2);
    }

    #[test]
    fn a_frame_with_no_open_result_tail_yields_no_prefix() {
        // Nothing in the frame says where the argument list ends. Counting registers up to
        // the frame size would report six arguments for a call that may have one, so the
        // scan has to find the marker rather than fall back to the frame. Not reachable
        // from compiler output, which is why it is pinned here and not in a fixture.
        let state = vec![root_parameter(); 8];
        assert_eq!(determinable_prefix_length(&state, 1, 8), 0..0);
    }

    #[test]
    fn an_immediately_open_window_yields_no_prefix() {
        let mut state = vec![root_parameter(); 8];
        for slot in state.iter_mut().skip(2) {
            *slot = open_result_tail();
        }
        assert_eq!(determinable_prefix_length(&state, 1, 8), 0..0);
    }

    #[test]
    fn unresolved_join_keeps_the_resolved_side_and_the_unresolved_reason() {
        let unresolved = FlowValue::origin(unknown(OriginUnknownReason::DynamicKey, []));
        let joined = meet_value(&root_parameter(), &unresolved);
        let FlowValue::Origin(ref origin) = joined else {
            panic!("expected an origin, got {joined:?}");
        };
        let OriginExpressionKind::Alternatives { ref options } = origin.kind else {
            panic!("expected alternatives, got {joined:?}");
        };
        assert_eq!(options.len(), 2, "both definitions must survive the join");
        assert!(
            options
                .iter()
                .any(|option| matches!(option.kind, OriginExpressionKind::Parameter { .. })),
            "the resolved side must survive, got {options:?}"
        );
        assert!(
            options.iter().any(|option| matches!(
                option.kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::DynamicKey
                }
            )),
            "the unresolved side must keep its own reason, got {options:?}"
        );
        assert!(
            has_unknown(origin),
            "the conservative reading must stay derivable from the set"
        );
    }

    #[test]
    fn control_flow_conflict_absorbs_a_join() {
        // Termination depends on this. The loop widening at `MAX_BLOCK_REVISITS` writes a
        // conflict, and if that became one option of a set instead of absorbing, every pass
        // would build a strictly larger set, the worklist would never reach a fixpoint, and it
        // would stop only by exhausting its step budget.
        let widened = FlowValue::origin(unknown(OriginUnknownReason::ControlFlowConflict, []));
        for other in [root_parameter(), widened.clone()] {
            for joined in [meet_value(&widened, &other), meet_value(&other, &widened)] {
                assert!(
                    matches!(
                        origin_from_flow(joined.clone()).kind,
                        OriginExpressionKind::Unknown {
                            reason: OriginUnknownReason::ControlFlowConflict
                        }
                    ),
                    "a widened slot must absorb the join, got {joined:?}"
                );
            }
        }
    }

    #[test]
    fn an_embedded_conflict_also_absorbs_a_join() {
        // A transfer function can bury a widened slot inside a larger expression, which must
        // absorb for the same reason the bare marker does.
        let embedded = FlowValue::origin(expression(
            OriginExpressionKind::Concat {
                parts: vec![
                    unknown(OriginUnknownReason::ControlFlowConflict, []),
                    expression(
                        OriginExpressionKind::Literal {
                            constant_id: None,
                            value: OriginLiteral::Nil,
                        },
                        [],
                    ),
                ],
            },
            [],
        ));
        let joined = meet_value(&embedded, &root_parameter());
        assert!(
            matches!(
                origin_from_flow(joined.clone()).kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::ControlFlowConflict
                }
            ),
            "an embedded conflict must absorb the join, got {joined:?}"
        );
    }

    #[test]
    fn cutoff_propagates_instead_of_growing_a_cycle() {
        let cutoff = unknown(OriginUnknownReason::ExpressionDepthLimit, []);
        let wrapped = bounded_expression(
            OriginExpressionKind::Unary {
                operator: "LEN".into(),
                operand: Box::new(cutoff),
            },
            [],
        );
        assert!(matches!(
            wrapped.kind,
            OriginExpressionKind::Unknown {
                reason: OriginUnknownReason::ExpressionDepthLimit
            }
        ));
    }

    #[test]
    fn closure_origin_equal_join_unions_evidence() {
        let left = bounded_expression(
            OriginExpressionKind::Prototype {
                prototype: ProtoPath::root().child(1),
            },
            [StableId::instruction(ProtoPath::root(), 5)],
        );
        let right = bounded_expression(
            OriginExpressionKind::Prototype {
                prototype: ProtoPath::root().child(1),
            },
            [StableId::instruction(ProtoPath::root(), 10)],
        );
        let merged = merge_equal(&left, &right).expect("same prototype must merge");
        assert_eq!(merged.evidence.len(), 2);
        assert_eq!(
            merged.kind,
            OriginExpressionKind::Prototype {
                prototype: ProtoPath::root().child(1),
            }
        );
    }
}
