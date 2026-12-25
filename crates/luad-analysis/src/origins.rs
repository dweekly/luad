//! Bounded, evidence-linked Lua 5.1 call-argument origin analysis.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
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
use crate::closure_writes::{Captures, ClosureWrites};
use crate::later_writes::{IndexSet, LaterWrites};
use crate::merge_tree::{MergeTree, MANY_PREDECESSORS};
use crate::ControlFlowGraph;

const MAX_EXPRESSION_DEPTH: usize = 24;
const MAX_EXPRESSION_NODES: usize = 512;
const MAX_REGISTER_WINDOW: usize = 256;
const MAX_TRANSFER_STEPS: usize = 1_000_000;
/// Looking at a node costs much less than building one.
const NODES_LOOKED_AT_PER_WORK: usize = 16;
/// Most nodes and evidence IDs that the variables of one generic loop copy in all.
const MAX_COPIED_FOR_LOOP_VARIABLES: usize = 20_000;
const MAX_TABLE_SCAN_STEPS: usize = 64;
const MAX_TABLE_FIELDS: usize = 64;
const MAX_ALTERNATIVES: usize = 8;
/// How many entries of a list each `SETLIST` but the last stores, `LFIELDS_PER_FLUSH` in Lua.
const LIST_BATCH: usize = 50;
/// Instructions one file may have looked back over to describe tables passed to calls.
const MAX_TABLE_LOOKBACK_STEPS: usize = 20_000_000;
/// Expression nodes and evidence IDs one file may keep for the arguments of its calls.
const MAX_ARGUMENT_NODES: usize = 2_000_000;

/// Most arguments of one chunk listed as `analysis-limit` after [`MAX_ARGUMENT_NODES`], so that
/// a call still lists its arguments. Calls past this report only how many there are.
const MAX_ARGUMENT_PLACEHOLDERS: usize = 500_000;

/// How many times one register's value at the end of a block may change before it is widened
/// to `Unknown`.
///
/// The origin lattice has unbounded height: a loop-carried `i = i + 1` merges to
/// `Alternatives[0, ADD(0, 1)]`, whose transfer yields `ADD(Alternatives[..], 1)`, which
/// the next merge adds as a further option. Each pass is strictly larger than the last, so
/// without widening the worklist never reaches a fixpoint and every call in the prototype
/// ends as `analysis-limit`. Registers are counted one by one, so a value that settles late
/// is not given up because its neighbors keep changing.
const MAX_SLOT_CHANGES: u8 = 4;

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

impl OriginUnknownReason {
    /// True for a value that is unknown only because a limit stopped the analysis.
    #[must_use]
    pub const fn is_limit(self) -> bool {
        matches!(
            self,
            Self::ExpressionDepthLimit
                | Self::ExpressionNodeLimit
                | Self::RegisterWindowLimit
                | Self::AnalysisLimit
        )
    }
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
    /// True when a limit on the work for a function or the file was reached, so that any
    /// unknown argument could have an origin. False when a value is only too large to
    /// describe, which is a property of that value.
    #[serde(skip)]
    pub(crate) stopped: bool,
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

    /// Says that the analysis stopped before it had the origin of some arguments, for output that selects
    /// calls by the kind of origin and so has nowhere to give the reason.
    pub(crate) fn argument_limit_diagnostic(&self) -> Option<Diagnostic> {
        if !self.stopped {
            return None;
        }
        let mut limited = self
            .prototypes
            .iter()
            .flat_map(|prototype| &prototype.calls)
            .filter(|call| {
                let unsettled =
                    |argument: &FixedArgumentOrigin| kind_is_unsettled(&argument.origin);
                match &call.argument_window {
                    CallArgumentWindow::Fixed { arguments } => arguments.iter().any(unsettled),
                    CallArgumentWindow::Open {
                        arguments,
                        argument_count,
                        ..
                    } => {
                        argument_count.is_some_and(|count| count > 0)
                            || arguments.iter().any(unsettled)
                    }
                }
            });
        let first = limited.next()?;
        let count = 1 + limited.count();
        Some(Diagnostic::error(
            "ANA-LIMIT-005",
            DiagnosticCategory::Analysis,
            first.call_id.clone(),
            format!("Argument origins may be missing: an analysis limit may have affected {count} call(s)"),
        ))
    }
}

/// Whether the kind of this origin could be another one if more were known. A set of
/// alternatives has that kind only for as long as its options stay different.
fn kind_is_unsettled(origin: &OriginExpression) -> bool {
    match origin.kind {
        OriginExpressionKind::Unknown { .. } => true,
        OriginExpressionKind::Alternatives { .. } => has_unknown(origin),
        _ => false,
    }
}

type CaptureEnvironment = BTreeMap<u8, OriginExpression>;
type RegisterState = Vec<FlowValue>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlowValue {
    Bottom,
    /// Shared, because most values cross most instructions and blocks unchanged.
    Origin(Arc<HeldOrigin>),
}

/// The expression in a register, with what table writes ask of every register.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldOrigin {
    /// Shared on its own, so that a note about it can change without a copy.
    expression: Arc<OriginExpression>,
    /// What copying the expression costs, in nodes and evidence IDs.
    cost: usize,
    /// Whether a table is anywhere in it.
    has_table: bool,
    /// Whether the entries of this list hold a table. False for any other value.
    has_nested_table: bool,
    /// Whether it is a table that no instruction has read from this register since it was made,
    /// except to fill it. Then no other register holds the table or anything made from it.
    is_only_copy: bool,
    /// What a numeric loop's variable goes over, held with the loop's hidden counter. The
    /// counter itself is one step behind, so its register is described as unknown.
    counts: Option<Arc<OriginExpression>>,
}

impl std::ops::Deref for HeldOrigin {
    type Target = OriginExpression;

    fn deref(&self) -> &OriginExpression {
        &self.expression
    }
}

impl FlowValue {
    fn origin(expression: OriginExpression) -> Self {
        Self::table(expression, false)
    }

    fn table(expression: OriginExpression, is_only_copy: bool) -> Self {
        let has_table = contains_table(&expression);
        let has_nested_table = match &expression.kind {
            OriginExpressionKind::Table { entries } => entries.iter().any(contains_table),
            _ => false,
        };
        let cost = retained_nodes(&expression);
        Self::Origin(Arc::new(HeldOrigin {
            expression: Arc::new(expression),
            cost,
            has_table,
            has_nested_table,
            is_only_copy,
            counts: None,
        }))
    }

    /// The hidden counter of a numeric loop whose variable goes over `counts`.
    fn counter(expression: OriginExpression, counts: Arc<OriginExpression>) -> Self {
        Self::Origin(Arc::new(HeldOrigin {
            cost: retained_nodes(&expression) + retained_nodes(&counts),
            expression: Arc::new(expression),
            has_table: false,
            has_nested_table: false,
            is_only_copy: false,
            counts: Some(counts),
        }))
    }

    /// The same value, once another register may hold the table as well.
    fn with_other_copies(&self) -> Self {
        match self {
            Self::Origin(held) if held.is_only_copy => Self::Origin(Arc::new(HeldOrigin {
                expression: Arc::clone(&held.expression),
                cost: held.cost,
                has_table: held.has_table,
                has_nested_table: held.has_nested_table,
                is_only_copy: false,
                counts: None,
            })),
            _ => self.clone(),
        }
    }

    fn is_only_copy(&self) -> bool {
        matches!(self, Self::Origin(held) if held.is_only_copy)
    }
}

/// Work and memory still available for the call arguments of one file.
struct ArgumentBudget {
    lookback_steps: Cell<usize>,
    nodes: Cell<usize>,
    /// Arguments that can still be listed without their origin once `nodes` runs out.
    placeholders: Cell<usize>,
    /// Whether a limit on the work for a function or the file was reached.
    stopped: Cell<bool>,
}

impl ArgumentBudget {
    fn new() -> Self {
        Self {
            lookback_steps: Cell::new(MAX_TABLE_LOOKBACK_STEPS),
            nodes: Cell::new(MAX_ARGUMENT_NODES),
            placeholders: Cell::new(MAX_ARGUMENT_PLACEHOLDERS),
            stopped: Cell::new(false),
        }
    }

    fn look_back_one(&self) -> bool {
        self.charge(&self.lookback_steps, 1)
    }

    fn keep(&self, expression: &OriginExpression) -> bool {
        self.charge(&self.nodes, retained_nodes(expression))
    }

    fn keep_placeholder(&self) -> bool {
        self.charge(&self.placeholders, 1)
    }

    /// Once anything does not fit, nothing later does, so results do not depend on the sizes
    /// of what follows.
    fn charge(&self, remaining: &Cell<usize>, amount: usize) -> bool {
        let left = remaining.get().checked_sub(amount);
        remaining.set(left.unwrap_or(0));
        self.stopped.set(self.stopped.get() || left.is_none());
        left.is_some()
    }
}

/// What building this value cost, or nothing if it is an existing value passed along.
fn value_cost(value: &FlowValue) -> usize {
    match value {
        FlowValue::Origin(held)
            if Arc::strong_count(held) == 1 && Arc::strong_count(&held.expression) == 1 =>
        {
            held.cost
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
    let budget = ArgumentBudget::new();
    budget.stopped.set(summary.exhausted);
    analyze_proto_tree(
        &chunk.dialect,
        &chunk.main_proto,
        &root_captures,
        &summary,
        &budget,
        &mut prototypes,
    );
    ChunkOriginAnalysis {
        prototypes,
        stopped: budget.stopped.get(),
    }
}

fn analyze_proto_tree(
    dialect: &str,
    proto: &Prototype,
    captures: &CaptureEnvironment,
    summary: &crate::capture_mutation::CaptureMutationSummary,
    budget: &ArgumentBudget,
    results: &mut Vec<OriginAnalysis>,
) {
    let instructions = crate::lift_proto_for_dialect(dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    let closure_writes =
        ClosureWrites::new(&instructions, &cfg, is_closure_binding, |child, slot| {
            summary.assigns_slot(child, slot)
        });
    let captured = captured_registers(&instructions);
    let captures = Captures {
        upvalues: captures,
        closure_writes: &closure_writes,
        captured,
        limited: summary.exhausted,
    };
    let dataflow = run_dataflow(proto, &instructions, &cfg, captures);
    if dataflow.exhausted {
        budget.stopped.set(true);
    }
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
    let (parameter_fields, parameter_fields_incomplete) = if dataflow.exhausted {
        (
            Vec::new(),
            may_access_parameter_fields(proto, &instructions),
        )
    } else {
        collect_parameter_fields(proto, &instructions, &cfg, &dataflow.in_states, captures)
    };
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
    // Without the registers of this function, nothing is known of what its children capture.
    let missing_capture = if dataflow.exhausted {
        OriginUnknownReason::AnalysisLimit
    } else {
        OriginUnknownReason::AmbiguousCapture
    };
    // Freed before going deeper, so nesting does not hold one function's registers per level.
    drop((instructions, cfg, dataflow));
    for (index, child) in proto.protos.iter().enumerate() {
        let environment = children
            .get(&index)
            .cloned()
            .unwrap_or_else(|| unknown_capture_environment(child, missing_capture));
        analyze_proto_tree(dialect, child, &environment, summary, budget, results);
    }
}

fn run_dataflow(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    captures: Captures<OriginExpression>,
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
    let mut entry = vec![nil_from(proto.id.clone()); frame_size];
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

    // The lowest block goes first. Compiled code puts a loop body before what follows the
    // loop, so each loop settles before its results travel on. In any other order a chain of
    // loops is walked again for every loop in it.
    let mut worklist: BTreeSet<usize> = cfg
        .blocks
        .iter()
        .position(|block| block.is_entry)
        .into_iter()
        .collect();
    let mut steps = 0usize;
    let mut exhausted = false;
    let mut work = ValueWork::default();
    let mut changes_by_block: Vec<Option<Vec<SlotChanges>>> = vec![None; cfg.blocks.len()];
    while let Some(block_index) = worklist.pop_first() {
        let block = &cfg.blocks[block_index];
        if !block.is_reachable {
            continue;
        }
        let mut incoming =
            meet_predecessors(block, &cfg.blocks, &out_states, &skip_states, frame_size);
        // A loop may lead back to the first instruction, so the call is one of several ways in.
        if block.is_entry {
            for (slot, initial) in incoming.iter_mut().zip(&entry) {
                *slot = meet_value(slot, initial);
            }
        }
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
                work.charge(transfer(instruction, &mut state, captures, frame_size));
                if let Some((register, value)) = variable {
                    let mut ended = state.clone();
                    set_register(&mut ended, register, value);
                    skip_state = Some((crate::CfgEdgeKind::Fallthrough, ended));
                }
                // A generic loop ends when its first variable is nil. The others can hold
                // anything then.
                if instruction.mnemonic == "TFORLOOP" {
                    let first = register_operand(instruction, 0).and_then(|r| r.checked_add(3));
                    if let Some(first) = first {
                        let mut ended = state.clone();
                        let reason = OriginUnknownReason::Overwritten;
                        let rest = FlowValue::origin(unknown(reason, [instruction.id.clone()]));
                        let count = count_operands(instruction).first().map_or(0, |(n, _)| *n);
                        for register in (first..=u8::MAX).take(count).skip(1) {
                            set_register(&mut ended, register, rest.clone());
                        }
                        set_register(&mut ended, first, nil_from(instruction.id.clone()));
                        skip_state = Some((crate::CfgEdgeKind::ConditionalSkip, ended));
                    }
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
            let changes = changes_by_block[block_index]
                .get_or_insert_with(|| vec![SlotChanges::default(); state.len()]);
            let mut circulating = Vec::new();
            for (index, ((slot, previous), changes)) in state
                .iter_mut()
                .zip(&out_states[block_index])
                .zip(changes)
                .enumerate()
            {
                if slot == previous {
                    continue;
                }
                // More evidence for the same value is not a change of the value.
                if let (FlowValue::Origin(next), FlowValue::Origin(prior)) = (&*slot, previous) {
                    if same_shape(next, prior) {
                        changes.evidence = changes.evidence.saturating_add(1);
                        if changes.evidence > MAX_SLOT_CHANGES {
                            circulating.push(index);
                        }
                        continue;
                    }
                }
                changes.value += 1;
                if changes.value <= MAX_SLOT_CHANGES {
                    continue;
                }
                // Widen: a value that is still changing is carried by a loop and is not going
                // to settle, so raise it to the top of the lattice. The others keep their
                // exact expression.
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
                changes.value -= 1;
                *slot = FlowValue::table(
                    unknown(OriginUnknownReason::ControlFlowConflict, evidence),
                    slot.is_only_copy(),
                );
            }
            if !circulating.is_empty() {
                pool_evidence(
                    &mut state,
                    &out_states[block_index],
                    &circulating,
                    &mut work,
                );
            }
            // Widening can restore the state already stored, and then nothing has changed.
            if state == out_states[block_index] && skip_state == skip_states[block_index] {
                continue;
            }
            out_states[block_index] = state;
            skip_states[block_index] = skip_state;
            for edge in &block.successors {
                if cfg.blocks[edge.to_block].is_reachable {
                    worklist.insert(edge.to_block);
                }
            }
        }
    }
    DataflowResult {
        in_states,
        exhausted,
    }
}

fn is_overwritten(value: &OriginExpression) -> bool {
    matches!(
        value.kind,
        OriginExpressionKind::Unknown {
            reason: OriginUnknownReason::Overwritten,
        }
    )
}

fn nil_from(evidence: StableId) -> FlowValue {
    let nil = OriginExpressionKind::Literal {
        constant_id: None,
        value: OriginLiteral::Nil,
    };
    FlowValue::origin(expression(nil, [evidence]))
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

/// How often one register's value at the end of a block has changed.
#[derive(Clone, Copy, Default)]
struct SlotChanges {
    value: u8,
    /// Changes that only added evidence for the same value.
    evidence: u8,
}

/// Give registers that pass one value around between them all of the evidence for it.
///
/// A loop brings each of them the evidence of all the others, one step per pass. This goes
/// there at once.
fn pool_evidence(
    state: &mut RegisterState,
    previous: &RegisterState,
    registers: &[usize],
    work: &mut ValueWork,
) {
    let held: Vec<(usize, Arc<HeldOrigin>, &HeldOrigin)> = registers
        .iter()
        .filter_map(|&index| match (&state[index], &previous[index]) {
            (FlowValue::Origin(next), FlowValue::Origin(prior)) => {
                Some((index, Arc::clone(next), &**prior))
            }
            _ => None,
        })
        .collect();
    for members in circles(&held, work) {
        let mut value = OriginExpression::clone(&held[members[0]].1);
        for &member in &members {
            union_expression_evidence(&mut value, &held[member].1);
            union_expression_evidence(&mut value, held[member].2);
            work.charge(retained_nodes(&value));
        }
        let value = FlowValue::origin(value);
        for member in members {
            state[held[member].0] = value.clone();
        }
    }
}

/// The groups of two or more registers whose values reach each other.
///
/// Every instruction that copies a value adds itself to the evidence, so one register's value
/// reached another when all of its evidence did. Two registers with equal values are not
/// enough: each may have its own source.
fn circles(
    held: &[(usize, Arc<HeldOrigin>, &HeldOrigin)],
    work: &mut ValueWork,
) -> Vec<Vec<usize>> {
    let mut reached_by: Vec<Vec<usize>> = Vec::with_capacity(held.len());
    let mut reaches: Vec<Vec<usize>> = vec![Vec::new(); held.len()];
    for (to, (_, next, _)) in held.iter().enumerate() {
        let sources: Vec<usize> = held
            .iter()
            .enumerate()
            .filter(|(from, (_, _, prior))| {
                *from != to
                    && next.evidence.len() >= prior.evidence.len()
                    && includes(&next.evidence, &prior.evidence)
                    && same_shape(next, prior)
            })
            .map(|(from, _)| from)
            .collect();
        work.charge(held.len() + next.evidence.len());
        for &from in &sources {
            reaches[from].push(to);
        }
        reached_by.push(sources);
    }
    let walk = |start: usize, edges: &[Vec<usize>]| {
        let mut seen = vec![false; edges.len()];
        let mut pending = vec![start];
        while let Some(at) = pending.pop() {
            if !std::mem::replace(&mut seen[at], true) {
                pending.extend(&edges[at]);
            }
        }
        seen
    };
    let mut grouped = vec![false; held.len()];
    let mut groups = Vec::new();
    for start in 0..held.len() {
        if grouped[start] || reaches[start].is_empty() || reached_by[start].is_empty() {
            continue;
        }
        let (after, before) = (walk(start, &reaches), walk(start, &reached_by));
        let members: Vec<usize> = (start..held.len())
            .filter(|&member| after[member] && before[member])
            .collect();
        for &member in &members {
            grouped[member] = true;
        }
        if members.len() > 1 {
            groups.push(members);
        }
    }
    groups
}

/// Whether sorted `all` has every ID of sorted `part`.
fn includes(all: &[StableId], part: &[StableId]) -> bool {
    let mut rest = all.iter();
    part.iter().all(|wanted| {
        rest.by_ref()
            .find(|id| *id >= wanted)
            .is_some_and(|id| id == wanted)
    })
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
    let states = block.predecessors.iter().filter_map(|predecessor| {
        let differs = skip_states
            .get(*predecessor)
            .and_then(Option::as_ref)
            .filter(|(kind, _)| {
                blocks.get(*predecessor).is_some_and(|previous| {
                    let mut edges = previous.successors.iter();
                    edges.any(|edge| edge.to_block == block.index && edge.kind == *kind)
                })
            });
        match differs {
            Some((_, state)) => Some(state),
            None => out_states.get(*predecessor),
        }
    });
    let mut result = vec![FlowValue::Bottom; frame_size];
    if block.predecessors.len() >= MANY_PREDECESSORS {
        let states: Vec<_> = states.collect();
        for (index, slot) in result.iter_mut().enumerate() {
            *slot = meet_many(states.iter().filter_map(|state| state.get(index)));
        }
        return result;
    }
    for state in states {
        for (slot, incoming) in result.iter_mut().zip(state) {
            *slot = meet_value(slot, incoming);
        }
    }
    result
}

/// Join many values as `meet_value` does one after another, but join equal ones first, so that
/// their evidence is not copied once for each of them.
///
/// The reason of a value that a limit left unknown, or else a conflict from a loop, decides the
/// result wherever it comes. `meet_value` alone would keep the reason of a set that outgrew its
/// alternatives before that value came.
fn meet_many<'a>(values: impl Iterator<Item = &'a FlowValue>) -> FlowValue {
    /// Different values kept apart. A set of alternatives holds fewer, so with more than this
    /// the result is one unknown value.
    const MAX_KINDS: usize = 2 * MAX_ALTERNATIVES;

    let same = |left: &FlowValue, right: &FlowValue| match (left, right) {
        (FlowValue::Origin(left), FlowValue::Origin(right)) => {
            Arc::ptr_eq(&left.expression, &right.expression) || same_shape(left, right)
        }
        _ => false,
    };
    let mut kinds: Vec<(&FlowValue, MergeTree<FlowValue>)> = Vec::new();
    let mut others = MergeTree::default();
    let mut cutoff = None;
    let mut has_conflict = false;
    for value in values {
        let FlowValue::Origin(origin) = value else {
            continue;
        };
        cutoff = cutoff.or_else(|| first_cutoff(origin));
        has_conflict = has_conflict || has_control_flow_conflict(origin);
        let known = kinds.iter().position(|(first, _)| same(first, value));
        let tree = match known {
            Some(index) => &mut kinds[index].1,
            None if kinds.len() < MAX_KINDS => {
                kinds.push((value, MergeTree::default()));
                &mut kinds.last_mut().expect("just added").1
            }
            None => &mut others,
        };
        tree.push(value.clone(), meet_value);
    }
    let joined = kinds
        .into_iter()
        .map(|(_, tree)| tree)
        .chain([others])
        .filter_map(|tree| tree.finish(meet_value))
        .reduce(|left, right| meet_value(&left, &right))
        .unwrap_or(FlowValue::Bottom);
    let reason = cutoff.or(has_conflict.then_some(OriginUnknownReason::ControlFlowConflict));
    match (joined, reason) {
        (FlowValue::Origin(joined), Some(reason)) if first_cutoff(&joined).is_some() => {
            FlowValue::origin(unknown(reason, joined.evidence.iter().cloned()))
        }
        (joined, _) => joined,
    }
}

fn meet_value(left: &FlowValue, right: &FlowValue) -> FlowValue {
    match (left, right) {
        (FlowValue::Bottom, value) | (value, FlowValue::Bottom) => value.clone(),
        (FlowValue::Origin(same), FlowValue::Origin(right)) if Arc::ptr_eq(same, right) => {
            left.clone()
        }
        (FlowValue::Origin(left), FlowValue::Origin(right)) => {
            // The one that may have a copy, if either does.
            let known = if left.is_only_copy { right } else { left };
            let is_counter = left.counts.is_some() || right.counts.is_some();
            if !is_counter && Arc::ptr_eq(&left.expression, &right.expression) {
                return FlowValue::Origin(Arc::clone(known));
            }
            if let Some(merged) = merge_equal(left, right) {
                if let (Some(counts), Some(other)) = (&left.counts, &right.counts) {
                    if let Some(counts) = meet_counts(counts, other) {
                        return FlowValue::counter(merged, Arc::new(counts));
                    }
                }
                if merged == *known.expression && known.counts.is_none() {
                    return FlowValue::Origin(Arc::clone(known));
                }
                return FlowValue::origin(merged);
            }
            // The variable of one loop, seen from its first round and from the others.
            if let Some(variable) = meet_counts(left, right) {
                return FlowValue::origin(variable);
            }
            // Where ways out of a loop meet, its variables may hold anything. Nothing that a
            // compiler writes reads them there, so only say that.
            let is_loop_variable = |value: &OriginExpression| {
                matches!(value.kind, OriginExpressionKind::LoopVariable { .. })
            };
            if (is_loop_variable(left) && is_overwritten(right))
                || (is_overwritten(left) && is_loop_variable(right))
            {
                let known = if is_overwritten(left) { left } else { right };
                if known.counts.is_none() {
                    return FlowValue::Origin(Arc::clone(known));
                }
                return FlowValue::origin(OriginExpression::clone(known));
            }
            if let Some(cutoff) = first_cutoff(left).or_else(|| first_cutoff(right)) {
                return FlowValue::origin(unknown(
                    cutoff,
                    left.evidence.iter().chain(&right.evidence).cloned(),
                ));
            }
            // `ControlFlowConflict` is the top of the lattice and absorbs the join. It is the
            // marker the loop widening at `MAX_SLOT_CHANGES` writes, and termination depends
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

            let deduplicated = distinct_options(candidates.into_iter().cloned().collect());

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

/// Update the registers for one instruction, and return what that cost besides the value of its
/// first operand.
fn transfer(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    captures: Captures<OriginExpression>,
    frame_size: usize,
) -> usize {
    if is_closure_binding(instruction) {
        return 0;
    }
    if !is_known_lua51_mnemonic(&instruction.mnemonic) {
        invalidate_all(
            state,
            OriginUnknownReason::UnsupportedInstruction,
            [instruction.id.clone()],
        );
        return 0;
    }

    note_copies(instruction, state);
    let mut cost = 0;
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
        let reason = if captures.limited {
            OriginUnknownReason::AnalysisLimit
        } else {
            OriginUnknownReason::MutableCapture
        };
        let mut changed = captures
            .closure_writes
            .registers_changed_by(instruction.pc)
            .below(start)
            .iter()
            .peekable();
        if changed.peek().is_some() {
            let forgotten = FlowValue::origin(unknown(reason, [instruction.id.clone()]));
            for register in changed {
                set_register(state, register, forgotten.clone());
            }
        }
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
            let nil = FlowValue::origin(expression(
                OriginExpressionKind::Literal {
                    constant_id: None,
                    value: OriginLiteral::Nil,
                },
                [instruction.id.clone()],
            ));
            for target in written_registers(instruction, frame_size) {
                set_register(state, target, nil.clone());
            }
        }
        "GETUPVAL" => {
            if let (Some(destination), Some((index, name))) = (
                register_operand(instruction, 0),
                upvalue_operand(instruction),
            ) {
                let value = captures.upvalues.get(&index).cloned().unwrap_or_else(|| {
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
                    FlowValue::table(
                        expression(
                            OriginExpressionKind::Table { entries: vec![] },
                            [instruction.id.clone()],
                        ),
                        true,
                    ),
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
        "SETLIST" => cost = transfer_setlist(instruction, &before, state, captures),
        "SETTABLE" => {
            let base = register_operand(instruction, 0);
            cost = invalidate_table_aliases(state, &before, base, instruction, captures);
        }
        "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "POW" => {
            transfer_binary(instruction, &before, state)
        }
        "UNM" | "NOT" | "LEN" => transfer_unary(instruction, &before, state),
        "CONCAT" => transfer_concat(instruction, &before, state),
        // A tail call to a C function goes on with the next instruction.
        "CALL" | "TAILCALL" => {
            cost = invalidate_table_values(state, instruction, captures);
            transfer_call_results(instruction, state, frame_size);
        }
        "VARARG" => transfer_vararg(instruction, state, frame_size),
        "FORPREP" => transfer_forprep(instruction, &before, state),
        "FORLOOP" => cost = transfer_forloop(instruction, &before, state),
        "TFORLOOP" => {
            // The iterator is a call like any other, and can change tables.
            cost = invalidate_table_values(state, instruction, captures);
            cost += transfer_tforloop(instruction, &before, state);
        }
        _ => {}
    }
    cost + lost_operands_cost(instruction, &before, state)
}

/// What was copied from the registers an instruction reads for a result that does not hold it,
/// because it reached a limit or could not be described.
fn lost_operands_cost(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &RegisterState,
) -> usize {
    let copies_operands = matches!(
        instruction.mnemonic.as_str(),
        "GETTABLE"
            | "SELF"
            | "SETLIST"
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
            | "FORPREP"
    );
    if !copies_operands {
        return 0;
    }
    let held_cost = |value: &FlowValue| match value {
        FlowValue::Origin(held) => held.cost,
        FlowValue::Bottom => 0,
    };
    let registers = |target: &EffectTarget| match target {
        EffectTarget::Register { index } => usize::from(*index)..usize::from(*index) + 1,
        EffectTarget::RegisterRange { start, end } => usize::from(*start)..usize::from(*end) + 1,
        _ => 0..0,
    };
    let read: usize = instruction
        .reads
        .iter()
        .filter_map(|target| before.get(registers(target)))
        .flatten()
        .map(held_cost)
        .sum();
    let kept = register_operand(instruction, 0)
        .and_then(|register| state.get(usize::from(register)))
        .map_or(0, held_cost);
    read.saturating_sub(kept)
}

/// Note that a table is no longer only in its register once this instruction reads it, unless
/// it only fills the table.
fn note_copies(instruction: &SemanticInstruction, state: &mut RegisterState) {
    let filled = match instruction.mnemonic.as_str() {
        "SETTABLE" => register_operand(instruction, 0).filter(|table| {
            // `t[t]` and `t.x = t` read it as well.
            !instruction.operands.iter().skip(1).any(
                |operand| matches!(operand, TypedOperand::Register { index } if index == table),
            )
        }),
        "SETLIST" => register_operand(instruction, 0),
        _ => None,
    };
    for target in &instruction.reads {
        let (start, end) = match target {
            EffectTarget::Register { index } => (*index, *index),
            EffectTarget::RegisterRange { start, end } => (*start, *end),
            EffectTarget::RegisterRangeToTop { start } => (*start, u8::MAX),
            _ => continue,
        };
        let slots = state.iter_mut().zip(0..=u8::MAX).skip(usize::from(start));
        for (slot, register) in slots.take_while(|(_, register)| *register <= end) {
            if slot.is_only_copy() && Some(register) != filled {
                *slot = slot.with_other_copies();
            }
        }
    }
}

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
    let counts = bounded_expression(
        OriginExpressionKind::LoopVariable {
            loop_id: instruction.id.clone(),
            loop_kind: LoopKind::Numeric,
            variable_index: 0,
            over,
        },
        [instruction.id.clone()],
    );
    let hidden = unknown(OriginUnknownReason::Overwritten, [instruction.id.clone()]);
    // Lua turns a limit or step that is a string into a number here. `FORLOOP` also tells by
    // these marks that nothing has written the registers since.
    for register in [1, 2].into_iter().filter_map(|n| base.checked_add(n)) {
        set_register(state, register, FlowValue::origin(hidden.clone()));
    }
    set_register(state, base, FlowValue::counter(hidden, Arc::new(counts)));
}

/// Describe the loop's variable, and return what that copied.
fn transfer_forloop(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) -> usize {
    let (Some(base), Some(variable)) = (
        register_operand(instruction, 0),
        loop_variable_register(instruction),
    ) else {
        return 0;
    };
    let counter = get_register(before, base);
    let FlowValue::Origin(held) = &counter else {
        return 0;
    };
    let Some(counts) = held.counts.as_deref() else {
        return 0;
    };
    // A new limit or step makes the numbers something else than what `FORPREP` was given.
    let is_unchanged = |offset: u8| {
        let value = base.checked_add(offset).map(|n| get_register(before, n));
        matches!(value, Some(FlowValue::Origin(value)) if value.expression == held.expression)
    };
    if !is_unchanged(1) || !is_unchanged(2) {
        return 0;
    }
    let mut counts = counts.clone();
    let copied = held.cost;
    counts.evidence.push(instruction.id.clone());
    let described = bounded_expression(counts.kind, counts.evidence);
    set_register(state, base, counter);
    set_register(state, variable, FlowValue::origin(described));
    copied
}

/// Describe the loop's variables, and return what that copied.
fn transfer_tforloop(
    instruction: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
) -> usize {
    let (Some(base), Some(TypedOperand::Count { value: count, .. })) = (
        register_operand(instruction, 0),
        instruction.operands.get(1),
    ) else {
        return 0;
    };
    let held = |offset: u8| match before.get(usize::from(base.checked_add(offset)?)) {
        Some(FlowValue::Origin(held)) => Some(held),
        _ => None,
    };
    let (Some(iterator), Some(iterator_state)) = (held(0), held(1)) else {
        return 0;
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
    let variables: Vec<_> = (0..*count)
        .map_while(|index| {
            let register = base
                .checked_add(3)?
                .checked_add(u8::try_from(index).ok()?)?;
            Some((index, register))
        })
        .collect();
    // Every variable holds its own copy, so the limit has to come before the copies.
    let copied = over.iter().map(|value| value.cost).sum::<usize>() * variables.len();
    let is_too_much = copied > MAX_COPIED_FOR_LOOP_VARIABLES;
    for (variable_index, register) in variables {
        let variable = if is_too_much {
            unknown(OriginUnknownReason::AnalysisLimit, [instruction.id.clone()])
        } else {
            let over = over.iter().map(|held| OriginExpression::clone(held));
            bounded_expression(
                OriginExpressionKind::LoopVariable {
                    loop_id: instruction.id.clone(),
                    loop_kind: LoopKind::Generic,
                    variable_index,
                    over: over.collect(),
                },
                [instruction.id.clone()],
            )
        };
        set_register(state, register, FlowValue::origin(variable));
    }
    if is_too_much {
        return 0;
    }
    copied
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
            add_evidence(get_register(before, source), &instruction.id),
        );
    }
    let Some((constant_index, constant)) = constant_operand(instruction, 0) else {
        // The key is a register rather than a constant operand, but the register may still
        // hold a bounded set of reaching definitions, as it does for `local k = "dir"` or a
        // key chosen by a branch. `dynamic-key` is reserved for a key that is genuinely not
        // determinable, so the field is reconstructed where the key is.
        let key_origin = register_operand(instruction, 2)
            .map(|key_register| origin_from_flow(get_register(before, key_register)));
        let base = get_register(before, source);
        let resolved = match (&base, key_origin.as_ref()) {
            (FlowValue::Origin(base), Some(key)) => field_over_literal_keys(base, key, instruction),
            _ => None,
        };
        set_register(
            state,
            destination,
            FlowValue::origin(resolved.unwrap_or_else(|| {
                unknown(
                    key_origin
                        .as_ref()
                        .and_then(first_cutoff)
                        .unwrap_or(OriginUnknownReason::DynamicKey),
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
    // Lua joins the values in place, so the operands' registers no longer hold them.
    let overwritten = unknown(OriginUnknownReason::Overwritten, [instruction.id.clone()]);
    let overwritten = FlowValue::origin(overwritten);
    for register in *start..=*end {
        set_register(state, register, overwritten.clone());
    }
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
    captures: Captures<OriginExpression>,
) -> usize {
    let Some(base) = register_operand(instruction, 0) else {
        return 0;
    };
    let counts = count_operands(instruction);
    let Some((count, variable)) = counts.first().copied() else {
        return 0;
    };
    let count = if variable {
        determinable_prefix_length(before, base, before.len()).len()
    } else {
        count
    };
    // Compiled code fills a list before anything else can hold it. Otherwise a copy could be
    // anywhere, and would lack the new entries.
    let is_only_copy = before
        .get(usize::from(base))
        .is_some_and(FlowValue::is_only_copy);
    let cost = if is_only_copy {
        0
    } else {
        invalidate_table_values(state, instruction, captures)
    };
    if variable {
        close_open_window(state, base, instruction);
    }
    let table = origin_from_flow(get_register(before, base));
    let mut table_evidence = table.evidence.clone();
    let batch = counts.get(1).map_or(0, |(batch, _)| *batch);
    let mut entries = match &table.kind {
        // Each write says which positions it fills. Any but the next ones would replace
        // entries, leave a gap or, after an open list, start at an unknown place.
        OriginExpressionKind::Table { entries }
            if batch.checked_sub(1).map(|filled| filled * LIST_BATCH) == Some(entries.len())
                && !entries.last().is_some_and(is_open_tail) =>
        {
            entries.clone()
        }
        _ => {
            let reason = first_cutoff(&table).unwrap_or(OriginUnknownReason::UnsupportedValue);
            set_register(
                state,
                base,
                FlowValue::table(unknown(reason, [instruction.id.clone()]), is_only_copy),
            );
            return cost;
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
            return cost;
        };
        entries.push(origin_from_flow(get_register(state, register)));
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
        FlowValue::table(
            bounded_expression(OriginExpressionKind::Table { entries }, table_evidence),
            is_only_copy,
        ),
    );
    cost
}

/// Mark the registers a `SETLIST` took an open result list from.
///
/// What is left there are single results, no longer the whole list. All share one value, so a
/// file that repeats this does not collect evidence in every register.
fn close_open_window(state: &mut RegisterState, base: u8, instruction: &SemanticInstruction) {
    let single = FlowValue::origin(unknown(
        OriginUnknownReason::Overwritten,
        [instruction.id.clone()],
    ));
    for value in state.iter_mut().skip(usize::from(base) + 1) {
        let is_open = matches!(
            value,
            FlowValue::Origin(origin) if matches!(
                origin.kind,
                OriginExpressionKind::Unknown {
                    reason: OriginUnknownReason::OpenResultWindow,
                }
            )
        );
        if is_open {
            *value = single.clone();
        }
    }
}

/// Forget every table that writing to the one in `base` may change, and return what that
/// cost.
fn invalidate_table_aliases(
    state: &mut RegisterState,
    before: &RegisterState,
    base: Option<u8>,
    instruction: &SemanticInstruction,
    captures: Captures<OriginExpression>,
) -> usize {
    let Some(register) = base else {
        return 0;
    };
    let Some(FlowValue::Origin(base)) = before.get(usize::from(register)) else {
        return 0;
    };
    if base.is_only_copy {
        if base.has_table {
            let changed = unknown(
                OriginUnknownReason::UnsupportedValue,
                [instruction.id.clone()],
            );
            set_register(state, register, FlowValue::table(changed, true));
        }
        return 0;
    }
    // The mutated register may itself hold a set of reaching definitions, in which case the
    // write goes through whichever one the branch selected. Every table option is therefore a
    // possible alias and each has to be matched; comparing against the set as a whole matches
    // only a candidate that happens to share its exact shape.
    let mut aliases = Vec::new();
    collect_candidate_options(base, &mut aliases);
    // A loop or a limit leaves nothing of what the register may hold, so it may be a copy of
    // any table here. A value loaded from elsewhere may be one that was stored there.
    let may_be_any_copy = |alias: &&OriginExpression| match alias.kind {
        OriginExpressionKind::Unknown { reason } => {
            matches!(
                reason,
                OriginUnknownReason::ControlFlowConflict
                    | OriginUnknownReason::DynamicKey
                    | OriginUnknownReason::MutableCapture
                    | OriginUnknownReason::AmbiguousCapture
                    // A table given up here may still be described inside another one.
                    | OriginUnknownReason::UnsupportedValue
                    // The register may still hold what it held before.
                    | OriginUnknownReason::Overwritten
                    | OriginUnknownReason::OpenResultWindow
            ) || reason.is_limit()
        }
        OriginExpressionKind::Field { .. }
        | OriginExpressionKind::Global { .. }
        | OriginExpressionKind::Upvalue { .. } => true,
        _ => false,
    };
    if aliases.iter().any(may_be_any_copy) {
        return invalidate_table_values(state, instruction, captures);
    }
    aliases.retain(|alias| contains_table(alias));
    if aliases.is_empty() {
        return 0;
    }
    let compared = Cell::new(base.cost);
    let is_alias = |part: &OriginExpression| {
        let mut aliases = aliases.iter();
        aliases.any(|alias| shapes_match(part, alias, &compared))
    };
    let cost = forget_tables_in_registers(state, &is_alias, instruction, captures);
    cost + compared.get().div_ceil(NODES_LOOKED_AT_PER_WORK)
}

/// Forget the tables of every register that `may_change` selects, but keep the entries of a
/// list that only its own register refers to. Tables inside such a list can still change.
/// Returns what that cost.
fn forget_tables_in_registers(
    state: &mut RegisterState,
    may_change: &dyn Fn(&OriginExpression) -> bool,
    instruction: &SemanticInstruction,
    captures: Captures<OriginExpression>,
) -> usize {
    let mut copied = 0;
    let looked_at = Cell::new(0usize);
    let may_change = |part: &OriginExpression| {
        looked_at.set(looked_at.get() + 1);
        may_change(part)
    };
    for (register, value) in (0..=u8::MAX).zip(state.iter_mut()) {
        let FlowValue::Origin(origin) = value else {
            continue;
        };
        // A closure keeps the register, not the value, so it may hold any table put there.
        let is_private = origin.is_only_copy && !captures.captured.contains(register);
        let private_entries = match &origin.kind {
            OriginExpressionKind::Table { entries } if is_private => Some(entries),
            _ => None,
        };
        // Checked before copying: a file can hold many long lists across many writes.
        let changes = match (&origin.kind, private_entries) {
            _ if !origin.has_table => false,
            (_, Some(entries)) => {
                origin.has_nested_table && entries.iter().any(|entry| any_part(entry, &may_change))
            }
            (OriginExpressionKind::Table { .. }, None) if !origin.has_nested_table => {
                may_change(origin)
            }
            _ => any_part(origin, &may_change),
        };
        if !changes {
            continue;
        }
        if !is_private && may_change(origin) {
            *value = FlowValue::origin(unknown(
                OriginUnknownReason::UnsupportedValue,
                [instruction.id.clone()],
            ));
            continue;
        }
        copied += origin.cost;
        let mut rewritten = OriginExpression::clone(origin);
        match &mut rewritten.kind {
            OriginExpressionKind::Table { entries } if is_private => {
                for entry in entries {
                    forget_tables(entry, &may_change, instruction);
                }
            }
            _ => {
                forget_tables(&mut rewritten, &may_change, instruction);
            }
        }
        *value = FlowValue::table(rewritten, is_private);
    }
    copied + looked_at.get().div_ceil(NODES_LOOKED_AT_PER_WORK)
}

/// Replace every part of an expression that is a table this instruction may change, and say
/// whether there was one.
///
/// What was computed from the table before, such as its length, still describes the value, and
/// so do the other options of a set.
fn forget_tables(
    expression: &mut OriginExpression,
    may_change: &dyn Fn(&OriginExpression) -> bool,
    instruction: &SemanticInstruction,
) -> bool {
    if may_change(expression) {
        *expression = unknown(
            OriginUnknownReason::UnsupportedValue,
            [instruction.id.clone()],
        );
        return true;
    }
    let mut forgotten = false;
    let mut recurse = |child: &mut OriginExpression| {
        forgotten |= forget_tables(child, may_change, instruction);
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
            if forgotten {
                let options = distinct_options(std::mem::take(options));
                if let [only] = options.as_slice() {
                    let evidence = std::mem::take(&mut expression.evidence);
                    *expression = add_expression_evidence(only.clone(), evidence);
                } else {
                    expression.kind = OriginExpressionKind::Alternatives { options };
                }
            }
        }
        _ => {}
    }
    forgotten
}

/// Whether an expression or any part of it is what `matches` looks for.
fn any_part(expression: &OriginExpression, matches: &dyn Fn(&OriginExpression) -> bool) -> bool {
    let within = |part: &OriginExpression| any_part(part, matches);
    matches(expression)
        || match &expression.kind {
            OriginExpressionKind::Field { base: inner, .. }
            | OriginExpressionKind::Unary { operand: inner, .. } => within(inner),
            OriginExpressionKind::Binary { left, right, .. } => within(left) || within(right),
            OriginExpressionKind::Concat { parts }
            | OriginExpressionKind::Table { entries: parts }
            | OriginExpressionKind::LoopVariable { over: parts, .. }
            | OriginExpressionKind::Alternatives { options: parts } => parts.iter().any(within),
            OriginExpressionKind::TableLiteral { fields, .. } => {
                fields.iter().any(|field| within(&field.value))
            }
            _ => false,
        }
}

/// The options of a set in order, with the evidence of equal ones joined.
fn distinct_options(candidates: Vec<OriginExpression>) -> Vec<OriginExpression> {
    let mut distinct: Vec<OriginExpression> = Vec::new();
    for candidate in candidates {
        match distinct
            .iter_mut()
            .find(|existing| same_shape(existing, &candidate))
        {
            Some(existing) => union_expression_evidence(existing, &candidate),
            None => distinct.push(candidate),
        }
    }
    distinct.sort();
    distinct
}

fn is_table(expression: &OriginExpression) -> bool {
    matches!(
        expression.kind,
        OriginExpressionKind::Table { .. } | OriginExpressionKind::TableLiteral { .. }
    )
}

/// The registers that any closure of the function keeps.
fn captured_registers(instructions: &[SemanticInstruction]) -> IndexSet {
    let captures = instructions.iter().filter(|i| is_closure_binding(i));
    captures
        .flat_map(|capture| &capture.reads)
        .fold(IndexSet::default(), |all, read| match read {
            EffectTarget::Register { index } => all.union(IndexSet::range(*index, *index)),
            _ => all,
        })
}

fn invalidate_table_values(
    state: &mut RegisterState,
    instruction: &SemanticInstruction,
    captures: Captures<OriginExpression>,
) -> usize {
    forget_tables_in_registers(state, &is_table, instruction, captures)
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
                let overwritten = FlowValue::origin(unknown(
                    OriginUnknownReason::Overwritten,
                    [instruction.id.clone()],
                ));
                for register in *start..=*end {
                    set_register(state, register, overwritten.clone());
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

/// Give up the contents of the table that a field holds, which `instruction` may have changed.
fn forget_nested_table(
    fields: &mut BTreeMap<OriginLiteral, TableLiteralField>,
    key: &OriginLiteral,
    instruction: &SemanticInstruction,
) {
    if let Some(field) = fields.get_mut(key) {
        forget_tables(&mut field.value, &is_table, instruction);
    }
}

/// Describe the table in `arg_register` at `call_pc` by the fields its block stored in it.
fn reconstruct_table_literal(
    walk: BlockWalk,
    instructions: &[SemanticInstruction],
    call_pc: usize,
    arg_register: u8,
    budget: &ArgumentBudget,
) -> Option<OriginExpression> {
    let BlockWalk {
        block,
        stored_values,
        closure_writes,
    } = walk;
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
        if closure_writes
            .registers_changed_by(pc)
            .contains(current_reg)
        {
            return None;
        }
        // `CONCAT` calls `__concat` for a table, and leaves what that returns in the register.
        let changed_in_place = crate::call_frame::changed_in_place(inst)
            .is_some_and(|(start, end)| (start..=end).contains(&current_reg));
        let writes_current_reg = changed_in_place
            || crate::call_frame::may_clobber(inst, &EffectTarget::Register { index: current_reg })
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
    // The last point at which something outside this prototype gained a reference to the
    // table: an argument to a callee, or a store to a global or an upvalue. A field written
    // before that point is not a fact at the call site, because the holder may have written
    // to the same key, so only fields written after it survive. This is tracked apart from
    // `incomplete`, which means a field could not be reconstructed: a consumer reading
    // fields alongside `incomplete` reasonably takes the fields it was given as known and
    // only the absent ones as missing, so a possibly-overwritten value must not be one of
    // the fields it was given.
    let mut last_escape_pc: Option<usize> = None;
    // Whether something other than a register refers to the table: another table, a closure,
    // a global, an upvalue or a callee. From then on, any call may change it.
    let mut reachable_elsewhere = false;
    // Registers that got their value from outside after that, so they may refer to the table.
    let mut possible_aliases: BTreeSet<u8> = BTreeSet::new();
    // Where the table in a register was created, for tables newer than this one.
    let mut newer_tables: BTreeMap<u8, usize> = BTreeMap::new();
    if span_pcs.len() > MAX_TABLE_SCAN_STEPS {
        incomplete = true;
    }

    let initial_reg = register_operand(newtable_inst, 0).unwrap_or(current_reg);
    let mut aliases = BTreeSet::new();
    aliases.insert(initial_reg);

    let mut fields: BTreeMap<OriginLiteral, TableLiteralField> = BTreeMap::new();
    let mut field_pcs: BTreeMap<OriginLiteral, usize> = BTreeMap::new();
    // Fields that hold a table, in the order of the writes.
    let mut nested: Vec<(OriginLiteral, usize)> = Vec::new();
    // By value, the number that each numeric key was last written as.
    let mut number_keys: BTreeMap<u64, OriginLiteral> = BTreeMap::new();
    let mut seen_settable = false;

    for &pc in span_pcs {
        if !budget.look_back_one() {
            return limit();
        }
        let Some(inst) = instructions.get(pc) else {
            continue;
        };

        if inst.mnemonic == "CLOSURE" && !reachable_elsewhere {
            // Blocks leave out the captures, which follow the instruction.
            reachable_elsewhere = instructions[pc + 1..]
                .iter()
                .take_while(|capture| is_closure_binding(capture))
                .any(|capture| match capture.reads.first() {
                    Some(EffectTarget::Register { index }) => aliases.contains(index),
                    _ => false,
                });
        }

        if inst.mnemonic == "SETLIST" {
            if let Some(dest) = register_operand(inst, 0) {
                if aliases.contains(&dest) {
                    return None;
                }
                let (count, variable) = count_operands(inst).first().copied().unwrap_or((0, true));
                let stored = usize::from(dest) + 1..usize::from(dest) + 1 + count;
                if aliases
                    .iter()
                    .any(|&r| r > dest && (variable || stored.contains(&usize::from(r))))
                {
                    reachable_elsewhere = true;
                    incomplete = true;
                }
            }
        }

        // A write to another table changes this one if they are the same after all, and may
        // change a table that a field holds.
        if matches!(inst.mnemonic.as_str(), "SETTABLE" | "SETLIST") {
            if let Some(dest) = register_operand(inst, 0).filter(|r| !aliases.contains(r)) {
                if possible_aliases.contains(&dest) {
                    last_escape_pc = Some(pc);
                }
                let created = newer_tables.get(&dest).copied();
                nested.retain(|(key, stored_pc)| {
                    if created.is_some_and(|created| created > *stored_pc) {
                        return true;
                    }
                    forget_nested_table(&mut fields, key, inst);
                    false
                });
            }
        }

        if inst.mnemonic == "SETTABLE" {
            if let Some(dest) = register_operand(inst, 0) {
                if aliases.contains(&dest) {
                    seen_settable = true;
                    match inst.operands.get(1) {
                        Some(TypedOperand::Constant { index, value }) => {
                            let key_id =
                                Some(StableId::constant(proto_from_instruction(&inst.id), *index));
                            if let Some(key) = origin_literal(value) {
                                if let Some(number) = number_key(&key) {
                                    let held = number_keys.insert(number, key.clone());
                                    if let Some(held) = held.filter(|held| *held != key) {
                                        fields.remove(&held);
                                        nested.retain(|(key, _)| *key != held);
                                        incomplete = true;
                                    }
                                }
                                let stored = match stored_values.get(&pc) {
                                    Some(value) => Some(origin_from_flow(value.clone())),
                                    None => expression_operand(inst, 2, &[]),
                                };
                                let stored = stored.map(|value| match inst.operands.get(2) {
                                    // The table itself, whose contents are still changing.
                                    Some(TypedOperand::Register { index })
                                        if aliases.contains(index) =>
                                    {
                                        unknown(
                                            OriginUnknownReason::UnsupportedValue,
                                            [inst.id.clone()],
                                        )
                                    }
                                    _ => value,
                                });
                                if let Some(mut val_expr) = stored {
                                    // The value may hold this table, which this write changes.
                                    let is_this = |value: &OriginExpression| {
                                        is_table(value)
                                            && value.evidence.contains(&newtable_inst.id)
                                    };
                                    forget_tables(&mut val_expr, &is_this, inst);
                                    let replaces = fields.contains_key(&key);
                                    incomplete |= replaces;
                                    if fields.len() >= MAX_TABLE_FIELDS && !replaces {
                                        incomplete = true;
                                    } else {
                                        nested.retain(|(held, _)| *held != key);
                                        if contains_table(&val_expr) {
                                            nested.push((key.clone(), pc));
                                        }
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
                                    fields.remove(&key);
                                    incomplete = true;
                                }
                            } else {
                                incomplete = true;
                            }
                        }
                        // The key may be that of any field written before.
                        _ => last_escape_pc = Some(pc),
                    }
                }
                // Another table now holds this one, as a key or as a value.
                for (position, operand) in inst.operands.iter().enumerate().skip(1) {
                    if matches!(operand, TypedOperand::Register { index } if aliases.contains(index))
                    {
                        reachable_elsewhere = true;
                        incomplete |= position == 2;
                    }
                }
            }
        }

        if matches!(inst.mnemonic.as_str(), "CALL" | "TAILCALL") {
            let base = register_operand(inst, 0).unwrap_or(0);
            if aliases.contains(&base) {
                reachable_elsewhere = true;
            }
            if let Some((count, variable)) = count_operands(inst).first().copied() {
                if variable {
                    if aliases.iter().any(|&r| r > base) {
                        reachable_elsewhere = true;
                    }
                } else {
                    for arg_idx in 0..count.saturating_sub(1) {
                        if let Some(r) = base
                            .checked_add(1)
                            .and_then(|f| f.checked_add(arg_idx as u8))
                        {
                            if aliases.contains(&r) {
                                reachable_elsewhere = true;
                            }
                        }
                    }
                }
            }
        }

        if matches!(inst.mnemonic.as_str(), "SETGLOBAL" | "SETUPVAL") {
            if let Some(src) = register_operand(inst, 0) {
                if aliases.contains(&src) {
                    reachable_elsewhere = true;
                    last_escape_pc = Some(pc);
                }
            }
        }

        // An iterator is called with the two registers after it.
        if let Some(start) = crate::call_frame::invalidation_start(inst) {
            if inst.mnemonic == "TFORLOOP" {
                let first = start.saturating_sub(2);
                reachable_elsewhere |= aliases.range(first..=start).next().is_some();
            }
            // The table may have been put in a captured variable after the closure was made.
            let captured = closure_writes.registers_captured_at(pc);
            reachable_elsewhere |= aliases.iter().any(|&register| captured.contains(register));
            // A copy in the registers the callee gets may still be there afterwards.
            reachable_elsewhere |= aliases.range(start..).next().is_some();
            if reachable_elsewhere {
                last_escape_pc = Some(pc);
            }
            for (key, _) in nested.drain(..) {
                forget_nested_table(&mut fields, &key, inst);
            }
        }

        // A closure keeps what is in the variable when its scope ends.
        if inst.mnemonic == "CLOSE" {
            let kept = closure_writes.registers_captured_at(pc);
            let first = register_operand(inst, 0).unwrap_or(0);
            reachable_elsewhere |= aliases.range(first..).any(|&r| kept.contains(r));
        }

        // `SELF` also copies the table, to the register after the method it loads.
        let copied = match (register_operand(inst, 0), register_operand(inst, 1)) {
            (Some(dest), Some(src)) if inst.mnemonic == "SELF" => dest.checked_add(1).map(|dest| {
                let newer = newer_tables.get(&src).copied();
                let possible = possible_aliases.contains(&src);
                (dest, aliases.contains(&src), possible, newer)
            }),
            _ => None,
        };
        if inst.mnemonic == "MOVE" {
            if let (Some(dest), Some(src)) = (register_operand(inst, 0), register_operand(inst, 1))
            {
                if aliases.contains(&src) {
                    aliases.insert(dest);
                } else {
                    aliases.remove(&dest);
                }
                if possible_aliases.contains(&src) {
                    possible_aliases.insert(dest);
                } else {
                    possible_aliases.remove(&dest);
                }
                match newer_tables.get(&src).copied() {
                    Some(created) => newer_tables.insert(dest, created),
                    None => newer_tables.remove(&dest),
                };
            }
        } else {
            if let Some((start, end)) = crate::call_frame::changed_in_place(inst) {
                for register in start..=end {
                    aliases.remove(&register);
                    newer_tables.remove(&register);
                    if reachable_elsewhere {
                        possible_aliases.insert(register);
                    }
                }
            }
            for target in &inst.writes {
                match target {
                    EffectTarget::Register { index } => {
                        aliases.remove(index);
                        possible_aliases.remove(index);
                        newer_tables.remove(index);
                    }
                    EffectTarget::RegisterRange { start, end } => {
                        for r in *start..=*end {
                            aliases.remove(&r);
                            possible_aliases.remove(&r);
                            newer_tables.remove(&r);
                        }
                    }
                    EffectTarget::RegisterRangeToTop { start } => {
                        // Fewer values may come than would replace every copy up there.
                        if aliases.range(*start..).next().is_some() {
                            reachable_elsewhere = true;
                            incomplete = true;
                        }
                        aliases.retain(|r| *r < *start);
                        if reachable_elsewhere {
                            possible_aliases.extend(*start..=u8::MAX);
                        }
                        newer_tables.retain(|r, _| *r < *start);
                    }
                    _ => {}
                }
            }
            if let Some(dest) = register_operand(inst, 0) {
                match inst.mnemonic.as_str() {
                    "NEWTABLE" => {
                        newer_tables.insert(dest, pc);
                    }
                    "GETTABLE" | "SELF" | "GETGLOBAL" | "GETUPVAL" if reachable_elsewhere => {
                        possible_aliases.insert(dest);
                    }
                    _ => {}
                }
            }
        }

        if let Some((dest, same, possible, newer)) = copied {
            if same {
                aliases.insert(dest);
            }
            if possible {
                possible_aliases.insert(dest);
            }
            newer_tables.extend(newer.map(|created| (dest, created)));
        }

        // Reconstructed aliases obey the same lifetime boundary as dataflow.
        // A discarded result does not preserve aliases in callee scratch slots.
        if let Some(start) = crate::call_frame::invalidation_start(inst) {
            aliases.retain(|register| *register < start);
            newer_tables.retain(|register, _| *register < start);
            possible_aliases.retain(|register| *register < start);
            for register in closure_writes.registers_changed_by(pc).iter() {
                aliases.remove(&register);
                newer_tables.remove(&register);
                if reachable_elsewhere {
                    possible_aliases.insert(register);
                }
            }
            if reachable_elsewhere {
                // What the call returned.
                possible_aliases.extend(start..=u8::MAX);
            }
        }
    }

    if !aliases.contains(&arg_register) {
        return None;
    }

    if let Some(escape_pc) = last_escape_pc {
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

/// Constant-key table accesses whose base resolves to a parameter of this prototype, and
/// whether a limit hides the base of any other access.
fn collect_parameter_fields(
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    in_states: &[RegisterState],
    captures: Captures<OriginExpression>,
) -> (Vec<ParameterFieldFact>, bool) {
    if proto.numparams == 0 {
        return (Vec::new(), false);
    }
    let frame_size = usize::from(proto.maxstacksize);
    let mut facts = Vec::new();
    let mut lost = LostFields::new(proto, captures);
    let mut has_hidden_base = false;
    let mut incomplete = false;
    // The second time, the fields that a loop brings back are known too.
    for repeated in [false, true] {
        if repeated && (incomplete || !has_hidden_base || lost.reads.is_empty()) {
            break;
        }
        let known_before = lost.reads.len();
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
                    if let Some(base) = hidden_base(instruction, &state, access) {
                        has_hidden_base = true;
                        // Where a limit stopped the search for writes by inner functions, a
                        // call may have made any local unknown, also one that has a parameter.
                        incomplete |= captures.limited || lost.may_be(base);
                    } else if !repeated {
                        facts.extend(parameter_field_fact(proto, instruction, &state, access));
                    }
                }
                let reads = access == Some(ParameterFieldAccess::Read);
                let hides = reads && lost.may_hide(instruction, &state);
                transfer(instruction, &mut state, captures, frame_size);
                if hides {
                    lost.note_result(instruction, &state);
                }
            }
        }
        // More loops could bring back still more, and following them all is not worth it.
        incomplete |= repeated && lost.reads.len() > known_before;
    }
    facts.sort_by_key(|fact| fact.pc);
    (facts, incomplete)
}

/// Reads of a parameter's fields whose result a limit left unknown.
///
/// Only a further access to such a result is missing from the list. An unknown table that
/// comes from elsewhere is no field of a parameter, whatever limit it reached.
struct LostFields<'a> {
    owner: &'a ProtoPath,
    /// Captured values that a limit left unknown. One may be the key of a field.
    captures: BTreeSet<StableId>,
    reads: BTreeSet<StableId>,
}

impl<'a> LostFields<'a> {
    fn new(proto: &'a Prototype, captures: Captures<OriginExpression>) -> Self {
        let limited = captures
            .upvalues
            .iter()
            .filter(|(_, value)| first_cutoff(value).is_some())
            .map(|(&index, _)| StableId::upvalue(proto.path.clone(), usize::from(index)))
            .collect();
        Self {
            owner: &proto.path,
            captures: limited,
            reads: BTreeSet::new(),
        }
    }

    /// Whether this read is of a parameter's field, and a limit in it is not one on its key.
    ///
    /// A key with too many possible values names no single field, so nothing is lost with it.
    fn may_hide(&self, instruction: &SemanticInstruction, before: &RegisterState) -> bool {
        let origin = |ordinal| {
            register_operand(instruction, ordinal)
                .and_then(|register| before.get(usize::from(register)))
        };
        let Some(FlowValue::Origin(base)) = origin(1) else {
            return false;
        };
        if parameter_root_path(base, self.owner).is_none() && !self.may_be(base) {
            return false;
        }
        match origin(2) {
            Some(FlowValue::Origin(key)) if first_cutoff(key).is_some() => {
                key.evidence.iter().any(|id| self.captures.contains(id))
            }
            _ => true,
        }
    }

    fn note_result(&mut self, instruction: &SemanticInstruction, after: &RegisterState) {
        let result =
            register_operand(instruction, 0).and_then(|register| after.get(usize::from(register)));
        if matches!(result, Some(FlowValue::Origin(value)) if first_cutoff(value).is_some()) {
            self.reads.insert(instruction.id.clone());
        }
    }

    fn may_be(&self, value: &OriginExpression) -> bool {
        value.evidence.iter().any(|id| self.reads.contains(id))
    }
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

/// The register of the table an instruction accesses, and the operand that holds the key.
///
/// `GETTABLE A B C` and `SELF A B C` read the table in B and the key in C; `SETTABLE A B C`
/// writes the table in A with the key in B and the value in C. Both the key and the value
/// can be constants, so the key is read by position: taking the first constant anywhere in
/// the instruction reports the assigned value as the key whenever the key is a register.
fn accessed_base_and_key(
    instruction: &SemanticInstruction,
    access: ParameterFieldAccess,
) -> Option<(u8, usize)> {
    match access {
        ParameterFieldAccess::Read => Some((register_operand(instruction, 1)?, 2)),
        ParameterFieldAccess::Write => Some((register_operand(instruction, 0)?, 1)),
    }
}

/// The table of a constant-key access, if a limit left it unknown.
fn hidden_base<'a>(
    instruction: &SemanticInstruction,
    state: &'a RegisterState,
    access: ParameterFieldAccess,
) -> Option<&'a OriginExpression> {
    let (base_register, key_position) = accessed_base_and_key(instruction, access)?;
    constant_at(instruction, key_position)?;
    match state.get(usize::from(base_register)) {
        Some(FlowValue::Origin(base)) => first_cutoff(base).map(|_| &*base.expression),
        _ => None,
    }
}

fn parameter_field_fact(
    proto: &Prototype,
    instruction: &SemanticInstruction,
    state: &RegisterState,
    access: ParameterFieldAccess,
) -> Option<ParameterFieldFact> {
    let (base_register, key_position) = accessed_base_and_key(instruction, access)?;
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
    captures: Captures<OriginExpression>,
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
        let mut stored_values = BTreeMap::new();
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
                    Ok(BlockWalk {
                        block,
                        stored_values: &stored_values,
                        closure_writes: captures.closure_writes,
                    }),
                    budget,
                ));
            }
            if let ("SETTABLE", Some(TypedOperand::Register { index })) =
                (instruction.mnemonic.as_str(), instruction.operands.get(2))
            {
                stored_values.insert(pc, get_register(&state, *index));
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

/// The block being walked, for describing the tables that its calls get.
#[derive(Clone, Copy)]
struct BlockWalk<'a> {
    block: &'a crate::BasicBlock,
    /// What each `SETTABLE` so far stored from a register.
    stored_values: &'a BTreeMap<usize, FlowValue>,
    closure_writes: &'a ClosureWrites,
}

/// The arguments of one call. `context` is the block being walked, or the reason no argument
/// of this call can be known.
fn call_fact(
    proto: &Prototype,
    instruction: &SemanticInstruction,
    instructions: &[SemanticInstruction],
    state: &[FlowValue],
    context: Result<BlockWalk, OriginUnknownReason>,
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
            Ok(walk) => {
                reconstruct_table_literal(walk, instructions, instruction.pc, register, budget)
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
    parent_captures: Captures<OriginExpression>,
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
            first_cutoff(left)
                .or_else(|| first_cutoff(right))
                .unwrap_or(OriginUnknownReason::AmbiguousCapture),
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
    parent_captures: Captures<OriginExpression>,
    summary: &crate::capture_mutation::CaptureMutationSummary,
) -> OriginExpression {
    let child_id = StableId::upvalue(child.path.clone(), slot as usize);
    if summary.exhausted {
        return unknown(
            OriginUnknownReason::AnalysisLimit,
            [child_id, closure.id.clone(), descriptor.id.clone()],
        );
    }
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
                    .upvalues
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
    captures: Captures<'a, OriginExpression>,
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
        captures: Captures<'a, OriginExpression>,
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

fn unknown_capture_environment(
    proto: &Prototype,
    reason: OriginUnknownReason,
) -> CaptureEnvironment {
    proto
        .upvalues
        .iter()
        .enumerate()
        .map(|(index, _)| {
            (
                index as u8,
                unknown(reason, [StableId::upvalue(proto.path.clone(), index)]),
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

/// The value of a numeric key. Numbers compare by value, so `0` and `-0` are one key, and so
/// is a whole number stored as an integer or as a float.
fn number_key(key: &OriginLiteral) -> Option<u64> {
    let number = match key {
        // Integers too large for a float to hold can only look equal, never different.
        #[allow(clippy::cast_precision_loss)]
        OriginLiteral::Integer { value, .. } => *value as f64,
        OriginLiteral::Float { raw_hex, .. } => float_from_raw_hex(raw_hex)?,
        _ => return None,
    };
    // Adding zero turns `-0` into `0`.
    Some((number + 0.0).to_bits())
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
        evidence: normalized(evidence),
    }
}

/// Evidence sorted and without repeats, as every expression keeps it.
fn normalized(evidence: impl IntoIterator<Item = StableId>) -> Vec<StableId> {
    let mut evidence: Vec<_> = evidence.into_iter().collect();
    evidence.sort_unstable();
    evidence.dedup();
    evidence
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
        OriginExpressionKind::Unknown { reason } if reason.is_limit() => Some(*reason),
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

/// What a loop goes over where two ways into it meet, as when an outer loop comes back to it.
fn meet_counts(left: &OriginExpression, right: &OriginExpression) -> Option<OriginExpression> {
    let (
        OriginExpressionKind::LoopVariable {
            loop_id,
            loop_kind: LoopKind::Numeric,
            variable_index,
            over,
        },
        OriginExpressionKind::LoopVariable {
            loop_id: other_id,
            over: other,
            ..
        },
    ) = (&left.kind, &right.kind)
    else {
        return None;
    };
    if loop_id != other_id || over.len() != other.len() {
        return None;
    }
    let either = |(left, right): (&OriginExpression, &OriginExpression)| {
        let [left, right] = [left, right].map(|value| FlowValue::origin(value.clone()));
        origin_from_flow(meet_value(&left, &right))
    };
    Some(bounded_expression(
        OriginExpressionKind::LoopVariable {
            loop_id: loop_id.clone(),
            loop_kind: LoopKind::Numeric,
            variable_index: *variable_index,
            over: over.iter().zip(other).map(either).collect(),
        },
        left.evidence.iter().chain(&right.evidence).cloned(),
    ))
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
    shapes_match(left, right, &Cell::new(0))
}

/// Bytes of a string that take about as long to compare as one node.
const BYTES_PER_NODE: usize = 32;

/// `same_shape`, adding the number of nodes compared to `compared`.
fn shapes_match(left: &OriginExpression, right: &OriginExpression, compared: &Cell<usize>) -> bool {
    compared.set(compared.get() + 1);
    let count_bytes = |left: &LuaString, right: &LuaString| {
        let bytes = left.raw_bytes.len().min(right.raw_bytes.len());
        compared.set(compared.get() + bytes / BYTES_PER_NODE);
    };
    let same_literal = |left: &OriginLiteral, right: &OriginLiteral| {
        if let (OriginLiteral::String { value: l }, OriginLiteral::String { value: r }) =
            (left, right)
        {
            count_bytes(l, r);
        }
        left == right
    };
    let all = |left: &[OriginExpression], right: &[OriginExpression]| {
        left.len() == right.len()
            && left
                .iter()
                .zip(right)
                .all(|(l, r)| shapes_match(l, r, compared))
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
        ) => {
            left_id == right_id
                && same_literal(left_key, right_key)
                && shapes_match(left_base, right_base, compared)
        }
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
                    l.key_id == r.key_id
                        && same_literal(&l.key, &r.key)
                        && shapes_match(&l.value, &r.value, compared)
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
        ) => left_operator == right_operator && shapes_match(left_operand, right_operand, compared),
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
                && shapes_match(left_left, right_left, compared)
                && shapes_match(left_right, right_right, compared)
        }
        // Every remaining kind is a leaf, whose evidence is outside its `kind`.
        (left, right) => {
            if let (
                OriginExpressionKind::Literal { value: l, .. },
                OriginExpressionKind::Literal { value: r, .. },
            ) = (left, right)
            {
                same_literal(l, r);
            }
            if let (
                OriginExpressionKind::Global { name: l },
                OriginExpressionKind::Global { name: r },
            ) = (left, right)
            {
                count_bytes(l, r);
            }
            left == right
        }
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
    left.evidence = normalized(left.evidence.iter().chain(&right.evidence).cloned());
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

fn collect_candidate_options<'a>(expr: &'a OriginExpression, out: &mut Vec<&'a OriginExpression>) {
    match &expr.kind {
        OriginExpressionKind::Alternatives { options } => {
            for opt in options {
                collect_candidate_options(opt, out);
            }
        }
        _ => {
            out.push(expr);
        }
    }
}

fn add_expression_evidence(
    mut expression: OriginExpression,
    evidence: impl IntoIterator<Item = StableId>,
) -> OriginExpression {
    expression.evidence = normalized(expression.evidence.into_iter().chain(evidence));
    expression
}

fn add_evidence(value: FlowValue, evidence: &StableId) -> FlowValue {
    match value {
        FlowValue::Origin(expression) => match expression.evidence.binary_search(evidence) {
            Ok(_) => FlowValue::Origin(expression),
            Err(_) => FlowValue::origin(add_expression_evidence(
                Arc::unwrap_or_clone(Arc::unwrap_or_clone(expression).expression),
                [evidence.clone()],
            )),
        },
        FlowValue::Bottom => FlowValue::Bottom,
    }
}

fn origin_from_flow(value: FlowValue) -> OriginExpression {
    match value {
        FlowValue::Origin(origin) => Arc::unwrap_or_clone(Arc::unwrap_or_clone(origin).expression),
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
        // Termination depends on this. The loop widening at `MAX_SLOT_CHANGES` writes a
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
