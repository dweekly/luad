//! Bounded, evidence-linked Lua 5.1 call-argument origin analysis.

mod table_literals;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory};
use luad_core::{
    model::{ConstantValue, LuaString, Prototype},
    scalar::{render_byte_string, render_float, render_integer},
    EffectTarget, ProtoPath, SemanticInstruction, StableId, TypedOperand,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::callees::{exceeds_state_slots, FileWork, ValueWork, COMPARED_PER_WORK};
use crate::closure_writes::{Captures, ClosureWrites};
use crate::escaped_tables::tables_within_reach;
use crate::key_loads::KeyLoads;
use crate::later_writes::{later_writers, IndexSet, LaterWrites, Writers};
use crate::merge_tree::{MergeTree, MANY_PREDECESSORS};
use crate::value_view::{
    self, captured_variables, immediate_constant, is_closure_binding, Captured,
};
use crate::ControlFlowGraph;
use table_literals::{BlockTables, Stored};

const MAX_EXPRESSION_DEPTH: usize = 24;
const MAX_EXPRESSION_NODES: usize = 512;
const MAX_REGISTER_WINDOW: usize = 256;
/// An instruction cannot name more upvalues than this.
pub(crate) const MAX_UPVALUES: usize = 256;
const MAX_TRANSFER_STEPS: usize = 1_000_000;
/// Looking at a node costs much less than building one.
const NODES_LOOKED_AT_PER_WORK: usize = 16;
/// Going through two equal expressions side by side costs less still.
const NODES_MATCHED_PER_WORK: usize = 64;
/// Most nodes and evidence IDs that the variables of one generic loop copy in all.
const MAX_COPIED_FOR_LOOP_VARIABLES: usize = 20_000;
const MAX_ALTERNATIVES: usize = 8;
/// How many entries of a list each `SETLIST` but the last stores, `LFIELDS_PER_FLUSH` in Lua.
const LIST_BATCH: usize = 50;
/// Instructions one file may have looked back over to describe tables passed to calls.
const MAX_TABLE_LOOKBACK_STEPS: usize = 20_000_000;
/// Expression nodes and evidence IDs one file may keep for the arguments of its calls.
/// Strings count too, because every argument is printed with all of its text.
const MAX_ARGUMENT_NODES: usize = 2_000_000;
/// Expression nodes and evidence IDs that one file may take to describe tables in others.
const MAX_NESTED_TABLE_NODES: usize = 1_000_000;
/// Most keys on the paths of the parameter fields listed for one chunk. A long key counts more.
const MAX_PARAMETER_FIELD_KEYS: usize = 1_000_000;
/// Evidence IDs of one function's values that may be looked up among the reads whose result a
/// limit left unknown.
const MAX_LOST_FIELD_LOOKUPS: usize = 2_000_000;
/// The same for all functions of one file.
const MAX_FILE_LOST_FIELD_LOOKUPS: usize = 100_000_000;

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
    /// Origin of the called value, which only `calls` asks for. Not part of the serialized
    /// fact, which leaves naming the callee to `callees`.
    #[serde(skip)]
    #[schemars(skip)]
    pub(crate) callee_origin: Option<OriginExpression>,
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
            .filter(|call| has_unsettled_argument(&call.argument_window));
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

/// Whether an argument is missing, or could have another kind of origin if more were known.
pub(crate) fn has_unsettled_argument(window: &CallArgumentWindow) -> bool {
    let unsettled = |argument: &FixedArgumentOrigin| kind_is_unsettled(&argument.origin);
    match window {
        CallArgumentWindow::Fixed { arguments } => arguments.iter().any(unsettled),
        CallArgumentWindow::Open {
            arguments,
            argument_count,
            ..
        } => argument_count.is_some_and(|count| count > 0) || arguments.iter().any(unsettled),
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
    /// What comparing the text of its strings costs on top of that. Copies share the text.
    text_cost: usize,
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

impl HeldOrigin {
    /// What comparing the expression with another one may cost, in nodes and evidence IDs.
    fn comparison_cost(&self) -> usize {
        self.cost + self.text_cost
    }
}

impl std::ops::Deref for HeldOrigin {
    type Target = OriginExpression;

    fn deref(&self) -> &OriginExpression {
        &self.expression
    }
}

impl FlowValue {
    /// Whether both are the same shared value, without comparing what is in it.
    fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bottom, Self::Bottom) => true,
            (Self::Origin(left), Self::Origin(right)) => Arc::ptr_eq(left, right),
            _ => false,
        }
    }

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
            text_cost: text_cost(&expression),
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
            text_cost: text_cost(&expression) + text_cost(&counts),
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
                text_cost: held.text_cost,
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
    nested_nodes: Cell<usize>,
    /// Keys on the paths of the parameter fields that can still be listed.
    field_keys: Cell<usize>,
    lost_field_lookups: Cell<usize>,
    /// Arguments that can still be listed without their origin once `nodes` runs out.
    placeholders: Cell<usize>,
    /// Whether to describe the called values too, which takes from the same limits.
    with_callees: bool,
    /// Whether a limit on the work for a function or the file was reached.
    stopped: Cell<bool>,
    work: FileWork,
}

impl ArgumentBudget {
    fn new(with_callees: bool) -> Self {
        Self {
            with_callees,
            lookback_steps: Cell::new(MAX_TABLE_LOOKBACK_STEPS),
            nodes: Cell::new(MAX_ARGUMENT_NODES),
            nested_nodes: Cell::new(MAX_NESTED_TABLE_NODES),
            field_keys: Cell::new(MAX_PARAMETER_FIELD_KEYS),
            lost_field_lookups: Cell::new(MAX_FILE_LOST_FIELD_LOOKUPS),
            placeholders: Cell::new(MAX_ARGUMENT_PLACEHOLDERS),
            stopped: Cell::new(false),
            work: FileWork::new(),
        }
    }

    fn look_back(&self, steps: usize) -> bool {
        self.charge(&self.lookback_steps, steps)
    }

    fn keep(&self, expression: &OriginExpression) -> bool {
        self.charge(&self.nodes, retained_nodes(expression))
    }

    /// Whether a table may be described as part of another. Otherwise it is only an unsupported
    /// value there, and nothing else about the file is less certain.
    fn build_nested(&self, expression: &OriginExpression) -> bool {
        let left = self
            .nested_nodes
            .get()
            .checked_sub(retained_nodes(expression));
        self.nested_nodes.set(left.unwrap_or(0));
        left.is_some()
    }

    fn charge_nodes(&self, count: usize) -> bool {
        self.charge(&self.nodes, count)
    }

    /// `keep` for an argument, which is printed with all of its text. `list_calls` has its own
    /// limit for that, because it prints only some of the calls.
    fn keep_argument(&self, expression: &OriginExpression) -> bool {
        let text = match self.with_callees {
            true => 0,
            false => printed_text_cost(expression),
        };
        self.charge(&self.nodes, retained_nodes(expression) + text)
    }

    /// Whether no expression fits any more, so there is no use in building one.
    fn is_used_up(&self) -> bool {
        let is_used_up = self.nodes.get() == 0;
        self.stopped.set(self.stopped.get() || is_used_up);
        is_used_up
    }

    /// Whether a parameter field fits, with the text of the keys that lead to it. The arguments
    /// don't depend on that.
    fn keep_field(&self, fact: &ParameterFieldFact) -> bool {
        let keys = fact.base_path.iter().chain([&fact.key]);
        let cost = keys
            .map(|key| 1 + literal_text_len(key) / PRINTED_BYTES_PER_NODE)
            .sum();
        let left = self.field_keys.get().checked_sub(cost);
        self.field_keys.set(left.unwrap_or(0));
        left.is_some()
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
    analyze_origins(chunk, false)
}

/// `analyze_chunk_origins`, with `callee_origin` for the calls.
pub(crate) fn analyze_origins_with_callees(chunk: &luad_core::model::Chunk) -> ChunkOriginAnalysis {
    analyze_origins(chunk, true)
}

fn analyze_origins(chunk: &luad_core::model::Chunk, with_callees: bool) -> ChunkOriginAnalysis {
    let summary = crate::capture_mutation::CaptureMutationSummary::build(
        chunk,
        crate::callees::DEFAULT_CAPTURE_MUTATION_BUDGET,
    );
    let mut prototypes = Vec::new();
    let root_captures = root_capture_environment(&chunk.main_proto, &summary);
    let budget = ArgumentBudget::new(with_callees);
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
    let instructions = value_view::lift(dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    let closure_writes = ClosureWrites::new(&instructions, &cfg, |child, slot| {
        summary.assigns_slot(child, slot)
    });
    let key_loads = KeyLoads::new(&instructions, &cfg);
    let captured = captured_registers(&instructions);
    let tables_within_reach = tables_within_reach(&instructions, &cfg);
    let captures = Captures {
        upvalues: captures,
        closure_writes: &closure_writes,
        key_loads: &key_loads,
        captured,
        tables_within_reach: Some(&tables_within_reach),
        loses_stack_top: crate::call_frame::can_lose_stack_top(
            luad_dialect_lua51::is_lua51_profile(dialect),
            &instructions,
            &cfg,
        ),
        limited: summary.exhausted,
        // Not if the file assigns something else to it.
        globals_are_an_upvalue: value_view::globals_are_an_upvalue(dialect)
            && summary.is_first_upvalue(&ProtoPath::root(), 0),
    };
    let dataflow = run_dataflow(dialect, proto, &instructions, &cfg, captures, &budget.work);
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
    let (mut parameter_fields, parameter_fields_incomplete) = if dataflow.exhausted {
        (
            Vec::new(),
            may_access_parameter_fields(proto, &instructions),
        )
    } else {
        collect_parameter_fields(
            proto,
            &instructions,
            &cfg,
            &dataflow.in_states,
            captures,
            budget,
        )
    };
    for fact in &mut parameter_fields {
        if let Some(mnemonic) = value_view::file_mnemonic(dialect, proto, fact.pc) {
            fact.mnemonic = mnemonic;
        }
    }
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
    let globals = captures
        .upvalues
        .values()
        .find(|value| is_globals(value, captures));
    let globals = globals.cloned();
    // Freed before going deeper, so nesting does not hold one function's registers per level.
    drop((instructions, cfg, dataflow));
    for (index, child) in proto.protos.iter().enumerate() {
        let mut environment = children
            .get(&index)
            .cloned()
            .unwrap_or_else(|| unknown_capture_environment(child, missing_capture));
        if let Some(globals) = &globals {
            for slot in (0..=u8::MAX).take(child.upvalues.len()) {
                if summary.is_first_upvalue(&child.path, slot) {
                    environment.insert(slot, globals.clone());
                }
            }
        }
        analyze_proto_tree(dialect, child, &environment, summary, budget, results);
    }
}

fn run_dataflow(
    dialect: &str,
    proto: &Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    captures: Captures<OriginExpression>,
    file_work: &FileWork,
) -> DataflowResult {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    let frame_size = usize::from(proto.maxstacksize);
    if frame_size > MAX_REGISTER_WINDOW
        || exceeds_state_slots(cfg, frame_size)
        || captures.loses_stack_top
    {
        return DataflowResult {
            in_states: vec![vec![]; cfg.blocks.len()],
            exhausted: true,
        };
    }

    let mut entry =
        vec![FlowValue::origin(unknown(OriginUnknownReason::MissingDefinition, [])); frame_size];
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
    // A Lua 5.1 call clears the registers after the parameters, so the compiler does not set a
    // local that starts as nil at the top of a function. With `VARARG_NEEDSARG`, the first of
    // them is `arg`.
    if luad_dialect_lua51::is_lua51_profile(dialect) {
        let needs_arg = usize::from(proto.is_vararg & 4 != 0);
        for slot in entry
            .iter_mut()
            .skip(usize::from(proto.numparams) + needs_arg)
        {
            *slot = FlowValue::origin(literal(None, &ConstantValue::Nil, [proto.id.clone()]));
        }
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
    let work = ValueWork::new(file_work);
    let mut changes_by_block: Vec<Option<Vec<SlotChanges>>> = vec![None; cfg.blocks.len()];
    while let Some(block_index) = worklist.pop_first() {
        let block = &cfg.blocks[block_index];
        if !block.is_reachable {
            continue;
        }
        work.charge_meet(block.predecessors.len(), frame_size);
        let mut incoming = meet_predecessors(
            block,
            &cfg.blocks,
            &out_states,
            &skip_states,
            frame_size,
            &work,
        );
        // A loop may lead back to the first instruction, so the call is one of several ways in.
        if block.is_entry {
            for (slot, initial) in incoming.iter_mut().zip(&entry) {
                *slot = meet_value(slot, initial, &work);
            }
        }
        work.charge(incoming.iter().map(value_cost).sum());
        if work.exceeded() {
            exhausted = true;
            break;
        }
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
                work.charge_step(frame_size);
                work.charge(transfer(
                    instruction,
                    &mut state,
                    &mut before,
                    captures,
                    frame_size,
                ));
                if let Some((register, value)) = variable {
                    let mut ended = state.clone();
                    set_register(&mut ended, register, value);
                    skip_state = Some((crate::CfgEdgeKind::Fallthrough, ended));
                }
                // Without a round, Lua 5.4 may not have set the loop's variable.
                if instruction.mnemonic == "FORPREP"
                    && value_view::is_lua54_numeric_loop(instruction)
                {
                    let variable = register_operand(instruction, 0).and_then(|r| r.checked_add(3));
                    if let Some(variable) = variable {
                        let unset =
                            unknown(OriginUnknownReason::Overwritten, [instruction.id.clone()]);
                        let mut skipped = state.clone();
                        set_register(&mut skipped, variable, FlowValue::origin(unset));
                        skip_state = Some((crate::CfgEdgeKind::ConditionalTrue, skipped));
                    }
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
        let kept = &out_states[block_index];
        work.charge_compared(states_comparison_cost(&state, kept));
        if let (Some(next), Some(kept)) = (&skip_state, &skip_states[block_index]) {
            work.charge_compared(states_comparison_cost(&next.1, &kept.1));
        }
        if work.exceeded() {
            exhausted = true;
            break;
        }
        if state != *kept || skip_state != skip_states[block_index] {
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
                pool_evidence(&mut state, &out_states[block_index], &circulating, &work);
                if work.exceeded() {
                    exhausted = true;
                    break;
                }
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
    work: &ValueWork,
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

/// Numbers for expressions, the same for those that are equal apart from their evidence.
#[derive(Default)]
struct Shapes<'a>(Vec<&'a HeldOrigin>);

impl<'a> Shapes<'a> {
    /// Means nothing once `work` is used up.
    fn find(&mut self, value: &'a HeldOrigin, work: &ValueWork) -> usize {
        let known = self.0.iter().position(|known| {
            if work.exceeded() || Arc::ptr_eq(&known.expression, &value.expression) {
                return true;
            }
            let compared = known.comparison_cost().min(value.comparison_cost());
            work.charge(compared.div_ceil(NODES_MATCHED_PER_WORK));
            same_shape(known, value)
        });
        known.unwrap_or_else(|| {
            self.0.push(value);
            self.0.len() - 1
        })
    }
}

/// The groups of two or more registers whose values reach each other.
///
/// Every instruction that copies a value adds itself to the evidence, so one register's value
/// reached another when all of its evidence did. Two registers with equal values are not
/// enough: each may have its own source.
fn circles(held: &[(usize, Arc<HeldOrigin>, &HeldOrigin)], work: &ValueWork) -> Vec<Vec<usize>> {
    let mut reached_by: Vec<Vec<usize>> = Vec::with_capacity(held.len());
    let mut reaches: Vec<Vec<usize>> = vec![Vec::new(); held.len()];
    let mut shapes = Shapes::default();
    // Only evidence was added since `prior`, so it has the same shape as `next`.
    let shapes: Vec<usize> = held
        .iter()
        .map(|(_, next, _)| shapes.find(next, work))
        .collect();
    // `prior` has no more evidence than `next`.
    work.charge(held.iter().map(|(_, next, _)| next.evidence.len()).sum());
    if work.exceeded() {
        return Vec::new();
    }
    let sets = EvidenceSets::new(held.iter().flat_map(|(_, next, prior)| [&**next, *prior]));
    let priors: Vec<_> = held.iter().map(|(_, _, prior)| sets.set(prior)).collect();
    for (to, (_, next, _)) in held.iter().enumerate() {
        let next_set = sets.set(next);
        let sources: Vec<usize> = held
            .iter()
            .enumerate()
            .filter(|(from, _)| {
                let may_reach = *from != to && !work.exceeded() && shapes[to] == shapes[*from];
                may_reach && {
                    work.charge(next_set.len().div_ceil(NODES_MATCHED_PER_WORK));
                    includes(&next_set, &priors[*from])
                }
            })
            .map(|(from, _)| from)
            .collect();
        work.charge(held.len());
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

/// Sets of evidence IDs, one bit for each ID in any of them, so that two sets of many IDs are
/// quick to compare.
struct EvidenceSets<'a>(Vec<&'a StableId>);

impl<'a> EvidenceSets<'a> {
    fn new(values: impl Iterator<Item = &'a HeldOrigin>) -> Self {
        let mut ids: Vec<_> = values.flat_map(|value| &value.evidence).collect();
        ids.sort();
        ids.dedup();
        Self(ids)
    }

    fn set(&self, value: &HeldOrigin) -> Vec<u64> {
        let mut bits = vec![0; self.0.len().div_ceil(64)];
        for id in &value.evidence {
            if let Ok(index) = self.0.binary_search(&id) {
                bits[index / 64] |= 1 << (index % 64);
            }
        }
        bits
    }
}

/// Whether `all` has every ID of `part`.
fn includes(all: &[u64], part: &[u64]) -> bool {
    all.iter().zip(part).all(|(all, part)| part & !all == 0)
}

/// Join the states reaching a block, selecting each predecessor's out-state by edge kind.
///
/// A predecessor ending in an instruction whose write is conditional has two distinct
/// out-states, and which one reaches this block is a property of the edge, not of the
/// predecessor. Stops early, with a result that means nothing, once `work` is used up.
/// `skip_states` holds the state for the one kind of edge that differs, where there is one;
/// every other edge takes the ordinary out-state.
fn meet_predecessors(
    block: &crate::BasicBlock,
    blocks: &[crate::BasicBlock],
    out_states: &[RegisterState],
    skip_states: &[Option<EdgeState>],
    frame_size: usize,
    work: &ValueWork,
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
            if work.exceeded() {
                break;
            }
            *slot = meet_many(states.iter().filter_map(|state| state.get(index)), work);
        }
        return result;
    }
    for state in states {
        for (slot, incoming) in result.iter_mut().zip(state) {
            if work.exceeded() {
                break;
            }
            *slot = meet_value(slot, incoming, work);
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
fn meet_many<'a>(values: impl Iterator<Item = &'a FlowValue>, work: &ValueWork) -> FlowValue {
    /// Different values kept apart. A set of alternatives holds fewer, so with more than this
    /// the result is one unknown value.
    const MAX_KINDS: usize = 2 * MAX_ALTERNATIVES;

    let same = |left: &FlowValue, right: &FlowValue| match (left, right) {
        (FlowValue::Origin(left), FlowValue::Origin(right)) => {
            let one = Arc::ptr_eq(&left.expression, &right.expression);
            if !one {
                work.charge_compared(left.comparison_cost().min(right.comparison_cost()));
            }
            one || same_shape(left, right)
        }
        _ => false,
    };
    let meet = |left: &FlowValue, right: &FlowValue| meet_value(left, right, work);
    let mut kinds: Vec<(&FlowValue, MergeTree<FlowValue>)> = Vec::new();
    let mut others = MergeTree::default();
    let mut last_other: Option<&FlowValue> = None;
    let mut cutoff = None;
    let mut has_conflict = false;
    for value in values {
        let FlowValue::Origin(origin) = value else {
            continue;
        };
        // Most branches leave a register alone, and the same value again changes nothing.
        let mut seen = kinds.iter().map(|(first, _)| *first).chain(last_other);
        let is_repeated = seen.any(|seen| match seen {
            FlowValue::Origin(seen) => Arc::ptr_eq(seen, origin),
            FlowValue::Bottom => false,
        });
        if is_repeated {
            continue;
        }
        if work.exceeded() {
            break;
        }
        work.charge_compared(origin.comparison_cost());
        cutoff = cutoff.or_else(|| first_cutoff(origin));
        has_conflict = has_conflict || has_control_flow_conflict(origin);
        let known = kinds.iter().position(|(first, _)| same(first, value));
        let tree = match known {
            Some(index) => &mut kinds[index].1,
            None if kinds.len() < MAX_KINDS => {
                kinds.push((value, MergeTree::default()));
                &mut kinds.last_mut().expect("just added").1
            }
            None => {
                last_other = Some(value);
                &mut others
            }
        };
        tree.push(value.clone(), meet);
    }
    let joined = kinds
        .into_iter()
        .map(|(_, tree)| tree)
        .chain([others])
        .filter_map(|tree| tree.finish(meet))
        .reduce(|left, right| meet(&left, &right))
        .unwrap_or(FlowValue::Bottom);
    let reason = cutoff.or(has_conflict.then_some(OriginUnknownReason::ControlFlowConflict));
    match (joined, reason) {
        (FlowValue::Origin(joined), Some(reason)) if first_cutoff(&joined).is_some() => {
            FlowValue::origin(unknown(reason, joined.evidence.iter().cloned()))
        }
        (joined, _) => joined,
    }
}

fn meet_value(left: &FlowValue, right: &FlowValue, work: &ValueWork) -> FlowValue {
    match (left, right) {
        (FlowValue::Bottom, value) | (value, FlowValue::Bottom) => value.clone(),
        (FlowValue::Origin(same), FlowValue::Origin(right)) if Arc::ptr_eq(same, right) => {
            left.clone()
        }
        (FlowValue::Origin(left), FlowValue::Origin(right)) => {
            // The one that may have a copy, if either does.
            let known = if left.is_only_copy { right } else { left };
            let shares_loop = match (&left.counts, &right.counts) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            };
            if Arc::ptr_eq(&left.expression, &right.expression) && shares_loop {
                return FlowValue::Origin(Arc::clone(known));
            }
            // A loop variable and an overwritten value usually meet after the loop, where a compiler
            // never reads the register, so only say that it was overwritten. The evidence of both
            // sides stays: `FORLOOP` takes a value that is just as `FORPREP` left it for unchanged.
            let is_loop_variable = |value: &OriginExpression| {
                matches!(value.kind, OriginExpressionKind::LoopVariable { .. })
            };
            if (is_loop_variable(left) && is_overwritten(right))
                || (is_overwritten(left) && is_loop_variable(right))
            {
                return FlowValue::origin(unknown(
                    OriginUnknownReason::Overwritten,
                    left.evidence.iter().chain(&right.evidence).cloned(),
                ));
            }
            work.charge_compared(left.comparison_cost() + right.comparison_cost());
            if left.expression == right.expression && left.counts == right.counts {
                return FlowValue::Origin(Arc::clone(known));
            }
            // Either way both are copied from here on.
            work.charge(left.cost + right.cost);
            if let Some(merged) = merge_equal(left, right) {
                if let (Some(counts), Some(other)) = (&left.counts, &right.counts) {
                    if let Some(counts) = meet_counts(counts, other, work) {
                        return FlowValue::counter(merged, Arc::new(counts));
                    }
                }
                if merged == *known.expression && known.counts.is_none() {
                    return FlowValue::Origin(Arc::clone(known));
                }
                return FlowValue::origin(merged);
            }
            // The variable of one loop, seen from its first round and from the others.
            if let Some(variable) = meet_counts(left, right, work) {
                return FlowValue::origin(variable);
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

/// Most nodes, evidence IDs and text looked at to compare the registers of two states.
fn states_comparison_cost(left: &RegisterState, right: &RegisterState) -> usize {
    let slots = left.iter().zip(right);
    slots
        .map(|slots| match slots {
            (FlowValue::Origin(left), FlowValue::Origin(right))
                if !Arc::ptr_eq(&left.expression, &right.expression) =>
            {
                left.comparison_cost() + right.comparison_cost()
            }
            _ => 0,
        })
        .sum()
}

/// Make `copy` equal to `state`, touching only the registers that differ. Most instructions
/// change one of up to 250.
fn copy_changed(copy: &mut RegisterState, state: &RegisterState) {
    copy.resize(state.len(), FlowValue::Bottom);
    for (copy, value) in copy.iter_mut().zip(state) {
        if !copy.is_same(value) {
            copy.clone_from(value);
        }
    }
}

/// Update the registers for one instruction, and return what that cost besides the value of its
/// first operand.
fn transfer(
    instruction: &SemanticInstruction,
    state: &mut RegisterState,
    before: &mut RegisterState,
    captures: Captures<OriginExpression>,
    frame_size: usize,
) -> usize {
    if is_closure_binding(instruction) {
        return 0;
    }
    if !value_view::is_known(&instruction.mnemonic) {
        invalidate_all(
            state,
            OriginUnknownReason::UnsupportedInstruction,
            [instruction.id.clone()],
        );
        return 0;
    }

    note_copies(instruction, state);
    let mut cost = 0;
    copy_changed(before, state);
    let before: &RegisterState = before;
    // The result still shows its operands as they were given.
    if captures
        .tables_within_reach
        .is_some_and(|within_reach| within_reach.contains_key(&instruction.pc))
    {
        cost += invalidate_table_values(state, instruction, captures);
    }
    invalidate_writes(instruction, state, frame_size);
    if let Some(start) = crate::call_frame::runs_functions_from(instruction) {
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
                    add_evidence(get_register(before, source), &instruction.id),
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
                    add_evidence(get_register(before, source), &instruction.id),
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
        "LOADI" | "LOADF" => {
            if let (Some(destination), Some(value)) = (
                register_operand(instruction, 0),
                expression_operand(instruction, 1, before),
            ) {
                set_register(state, destination, FlowValue::origin(value));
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
        "GETTABLE" | "GETTABUP" => transfer_gettable(instruction, before, state, captures, false),
        "SELF" => transfer_gettable(instruction, before, state, captures, true),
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
        "SETLIST" => cost += transfer_setlist(instruction, before, state, captures),
        "SETTABLE" => {
            let base = register_operand(instruction, 0);
            cost += invalidate_table_aliases(state, before, base, instruction, captures);
        }
        // The table may be a copy of any in a register, unless it is the table of globals.
        "SETTABUP" => {
            let table = captured_operand(instruction, 0, captures);
            if !table.is_some_and(|table| is_globals(&table, captures)) {
                cost += invalidate_table_values(state, instruction, captures);
            }
        }
        "ADD" | "SUB" | "MUL" | "DIV" | "MOD" | "POW" | "IDIV" | "BAND" | "BOR" | "BXOR"
        | "SHL" | "SHR" => transfer_binary(instruction, before, state),
        "UNM" | "NOT" | "LEN" | "BNOT" => transfer_unary(instruction, before, state),
        "CONCAT" => transfer_concat(instruction, before, state),
        // A tail call to a C function goes on with the next instruction.
        "CALL" | "TAILCALL" => {
            cost += invalidate_table_values(state, instruction, captures);
            transfer_call_results(instruction, state, frame_size);
        }
        "VARARG" => transfer_vararg(instruction, state, frame_size),
        // The `__close` metamethods can change tables, like any call.
        _ if value_view::runs_close_methods(instruction) => {
            cost += invalidate_table_values(state, instruction, captures);
        }
        "FORPREP" => transfer_forprep(instruction, before, state),
        "FORLOOP" => cost += transfer_forloop(instruction, before, state),
        "TFORLOOP" | "TFORCALL" => {
            // The iterator is a call like any other, and can change tables.
            cost += invalidate_table_values(state, instruction, captures);
            cost += transfer_tforloop(instruction, before, state);
        }
        _ => {}
    }
    cost + lost_operands_cost(instruction, before, state)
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
            | "GETTABUP"
            | "IDIV"
            | "BAND"
            | "BOR"
            | "BXOR"
            | "SHL"
            | "SHR"
            | "BNOT"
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
        // `FORLOOP` counts as evidence from the start. If it only came with the second round, that
        // round would look at every loop inside this one again, and so on for each of those.
        std::iter::once(instruction.id.clone()).chain(
            value_view::end_of_numeric_loop(instruction)
                .map(|pc| StableId::instruction(proto_from_instruction(&instruction.id), pc)),
        ),
    );
    let hidden = unknown(OriginUnknownReason::Overwritten, [instruction.id.clone()]);
    // Lua turns a limit or step that is a string into a number here. `FORLOOP` also tells by
    // these marks that nothing has written the registers since.
    for register in [1, 2].into_iter().filter_map(|n| base.checked_add(n)) {
        set_register(state, register, FlowValue::origin(hidden.clone()));
    }
    // Lua 5.4 starts the first round from here, without going through `FORLOOP`.
    if value_view::is_lua54_numeric_loop(instruction) {
        if let Some(variable) = base.checked_add(3) {
            set_register(state, variable, FlowValue::origin(counts.clone()));
        }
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
    if value_view::is_lua54_numeric_loop(instruction) {
        // Lua 5.4 counts the rounds that are left in the register of the limit.
        if let Some(rounds) = base.checked_add(1) {
            set_register(state, rounds, get_register(before, rounds));
        }
    }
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
    let Some(base) = register_operand(instruction, 0) else {
        return 0;
    };
    let (first, count) = match instruction.operands.get(1) {
        Some(TypedOperand::Count { value, .. }) => (3, *value),
        // `TFORCALL`, which leaves a register for the value to close.
        Some(TypedOperand::ImmediateInt { value }) => (4, usize::try_from(*value).unwrap_or(0)),
        _ => return 0,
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
    let variables: Vec<_> = (0..count)
        .map_while(|index| {
            let register = base
                .checked_add(first)?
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
    captures: Captures<OriginExpression>,
    is_self: bool,
) {
    let Some(destination) = register_operand(instruction, 0) else {
        return;
    };
    let table = match instruction.operands.get(1) {
        Some(TypedOperand::Register { index }) => get_register(before, *index),
        _ => match captured_operand(instruction, 1, captures) {
            Some(captured) => FlowValue::origin(captured),
            None => return,
        },
    };
    if is_self {
        set_register(
            state,
            destination.saturating_add(1),
            add_evidence(table.clone(), &instruction.id),
        );
    }
    let Some((constant_index, constant)) = literal_at(instruction, 2) else {
        // The key is a register rather than a constant operand, but the register may still
        // hold a bounded set of reaching definitions, as it does for `local k = "dir"` or a
        // key chosen by a branch. `dynamic-key` is reserved for a key that is genuinely not
        // determinable, so the field is reconstructed where the key is.
        let key_origin = register_operand(instruction, 2)
            .map(|key_register| origin_from_flow(get_register(before, key_register)));
        let resolved = match (&table, key_origin.as_ref()) {
            (FlowValue::Origin(base), Some(key)) => field_over_literal_keys(base, key, instruction)
                .map(|field| name_global_fields(field, captures)),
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
    let key_id = constant_index
        .map(|index| StableId::constant(proto_from_instruction(&instruction.id), index));
    let result = bounded_expression(
        OriginExpressionKind::Field {
            base: Box::new(origin_from_flow(table)),
            key,
            key_id: key_id.clone(),
        },
        key_id.into_iter().chain([instruction.id.clone()]),
    );
    let result = name_global_fields(result, captures);
    set_register(state, destination, FlowValue::origin(result));
}

/// The value that an upvalue operand names.
fn captured_operand(
    instruction: &SemanticInstruction,
    position: usize,
    captures: Captures<OriginExpression>,
) -> Option<OriginExpression> {
    let Some(TypedOperand::Upvalue { index, .. }) = instruction.operands.get(position) else {
        return None;
    };
    Some(captures.upvalues.get(index).cloned().unwrap_or_else(|| {
        unknown(
            OriginUnknownReason::AmbiguousCapture,
            [instruction.id.clone()],
        )
    }))
}

/// Whether the value is the table of globals, in versions of Lua that keep it in an upvalue.
fn is_globals(value: &OriginExpression, captures: Captures<OriginExpression>) -> bool {
    captures.globals_are_an_upvalue
        && matches!(
            &value.kind,
            OriginExpressionKind::Upvalue { owner, index: 0, .. } if owner.depth() == 0
        )
}

/// Call a field of the table of globals what it is.
fn name_global_fields(
    mut value: OriginExpression,
    captures: Captures<OriginExpression>,
) -> OriginExpression {
    match &mut value.kind {
        OriginExpressionKind::Field {
            base,
            key: OriginLiteral::String { value: name },
            ..
        } if is_globals(base, captures) => {
            value.kind = OriginExpressionKind::Global { name: name.clone() };
        }
        OriginExpressionKind::Alternatives { options } => {
            for option in options {
                *option = name_global_fields(option.clone(), captures);
            }
        }
        _ => {}
    }
    value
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
    // Lua joins the values where they are: the first register gets the result too, and
    // numbers in the others become strings.
    let gone = FlowValue::origin(unknown(
        OriginUnknownReason::Overwritten,
        [instruction.id.clone()],
    ));
    for register in *start..=*end {
        set_register(state, register, gone.clone());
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

/// The entries that a `SETLIST` stores, if it says which positions it fills.
fn list_entries(
    instruction: &SemanticInstruction,
    state: &RegisterState,
    tables: &mut BlockTables,
    budget: &ArgumentBudget,
) -> Option<Stored> {
    let base = register_operand(instruction, 0)?;
    let counts = count_operands(instruction);
    let (count, variable) = *counts.first()?;
    let batches_before = counts.get(1)?.0.checked_sub(1)?;
    let first = batches_before.checked_mul(LIST_BATCH)?.checked_add(1)?;
    let count = if variable {
        determinable_prefix_length(state, base, state.len()).len()
    } else {
        count
    };
    let kept = count.min(tables.entries_to_keep(base));
    let values = (0..kept)
        .map_while(|offset| u8::try_from(usize::from(base) + 1 + offset).ok())
        .map(|register| tables.stored_value(base, register, &get_register(state, register), budget))
        .collect::<Vec<_>>();
    Some(Stored::Entries {
        first: i64::try_from(first).ok()?,
        more: variable || values.len() < count,
        values,
    })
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
    if !base.has_table {
        return 0;
    }
    aliases.retain(|alias| contains_table(alias));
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
    let mut all = IndexSet::default();
    for closure in instructions.iter().filter(|i| i.mnemonic == "CLOSURE") {
        for captured in captured_variables(instructions, closure.pc) {
            if let EffectTarget::Register { index } = captured.variable {
                all.insert(*index);
            }
        }
    }
    all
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
    budget: &ArgumentBudget,
) -> (Vec<ParameterFieldFact>, bool) {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    if proto.numparams == 0 {
        return (Vec::new(), false);
    }
    let frame_size = usize::from(proto.maxstacksize);
    let mut facts = Vec::new();
    let mut lost = LostFields::new(proto, captures, budget);
    let mut has_hidden_base = false;
    let mut incomplete = false;
    // The second time, the fields that a loop brings back are known too.
    for repeated in [false, true] {
        if repeated && (incomplete || !has_hidden_base || lost.read_count == 0) {
            break;
        }
        let known_before = lost.read_count;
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
                        if let Some(fact) = parameter_field_fact(proto, instruction, &state, access)
                        {
                            if budget.keep_field(&fact) {
                                facts.push(fact);
                            } else {
                                incomplete = true;
                            }
                        }
                    }
                }
                let reads = access == Some(ParameterFieldAccess::Read);
                let hides = reads && lost.may_hide(instruction, &state);
                transfer(instruction, &mut state, &mut before, captures, frame_size);
                if hides {
                    lost.note_result(instruction, &state);
                }
            }
        }
        // More loops could bring back still more, and following them all is not worth it.
        incomplete |= repeated && lost.read_count > known_before;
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
    /// Upvalues whose value a limit left unknown. One may be the key of a field.
    captures: BTreeSet<usize>,
    /// Whether each instruction of the function is such a read.
    reads: Vec<bool>,
    read_count: usize,
    /// How many more IDs may be looked up for this function.
    lookups_left: Cell<usize>,
    budget: &'a ArgumentBudget,
}

impl<'a> LostFields<'a> {
    fn new(
        proto: &'a Prototype,
        captures: Captures<OriginExpression>,
        budget: &'a ArgumentBudget,
    ) -> Self {
        let limited = captures
            .upvalues
            .iter()
            .filter(|(_, value)| first_cutoff(value).is_some())
            .map(|(&index, _)| usize::from(index))
            .collect();
        Self {
            owner: &proto.path,
            captures: limited,
            reads: vec![false; proto.instructions.len()],
            read_count: 0,
            lookups_left: Cell::new(MAX_LOST_FIELD_LOOKUPS),
            budget,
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
                let is_limited = |id: &StableId| match id {
                    StableId::Upvalue { proto, index } => {
                        self.captures.contains(index) && proto == self.owner
                    }
                    _ => false,
                };
                !self.captures.is_empty() && self.any_evidence(key, is_limited)
            }
            _ => true,
        }
    }

    fn note_result(&mut self, instruction: &SemanticInstruction, after: &RegisterState) {
        let result =
            register_operand(instruction, 0).and_then(|register| after.get(usize::from(register)));
        if matches!(result, Some(FlowValue::Origin(value)) if first_cutoff(value).is_some()) {
            if let Some(is_read) = self.reads.get_mut(instruction.pc) {
                self.read_count += usize::from(!*is_read);
                *is_read = true;
            }
        }
    }

    /// Whether the value may come from one of the reads.
    fn may_be(&self, value: &OriginExpression) -> bool {
        // The path comes last, because it can be long and evidence is often from other functions.
        let is_read = |id: &StableId| match id {
            StableId::Instruction { proto, pc } => {
                self.reads.get(*pc) == Some(&true) && proto == self.owner
            }
            _ => false,
        };
        self.read_count > 0 && self.any_evidence(value, is_read)
    }

    /// Whether any evidence of the value is as wanted. It may be once no lookups are left.
    fn any_evidence(&self, value: &OriginExpression, wanted: impl Fn(&StableId) -> bool) -> bool {
        let fits = [&self.lookups_left, &self.budget.lost_field_lookups].map(|left| {
            let rest = left.get().checked_sub(value.evidence.len());
            left.set(rest.unwrap_or(0));
            rest.is_some()
        });
        fits.contains(&false) || value.evidence.iter().any(wanted)
    }
}

/// The constant at an exact operand position, or `None` if that operand is not a constant.
///
/// Distinct from `constant_operand`, which returns the nth constant anywhere in the
/// instruction. Where an instruction has two `RK` operands only a positional lookup can say
/// which one was read: `SETTABLE A B C` with a register key and a constant value has exactly
/// one constant, and it is the value.
///
/// The index is that of the constant, or `None` for a number in the instruction itself.
fn literal_at(
    instruction: &SemanticInstruction,
    position: usize,
) -> Option<(Option<usize>, ConstantValue)> {
    match instruction.operands.get(position)? {
        TypedOperand::Constant { index, value } => Some((Some(*index), value.clone())),
        operand => Some((None, immediate_constant(operand)?)),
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
    literal_at(instruction, key_position)?;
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
    let Some(FlowValue::Origin(base)) = state.get(usize::from(base_register)) else {
        return None;
    };
    let (parameter_index, base_path) = parameter_root_path(base, &proto.path)?;
    let (constant_index, constant) = literal_at(instruction, key_position)?;
    let key = origin_literal(&constant)?;
    let key_id = constant_index
        .map(|index| StableId::constant(proto_from_instruction(&instruction.id), index));
    Some(ParameterFieldFact {
        access_id: instruction.id.clone(),
        proto_path: proto.path.clone(),
        pc: instruction.pc,
        mnemonic: instruction.mnemonic.clone(),
        access,
        parameter_index,
        base_path,
        key,
        key_id: key_id.clone(),
        evidence: [instruction.id.clone()].into_iter().chain(key_id).collect(),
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
            literal_at(instruction, key_position).is_some()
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
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    let mut calls = Vec::new();
    let reachable_pcs: BTreeSet<_> = cfg
        .blocks
        .iter()
        .filter(|block| block.is_reachable)
        .flat_map(|block| block.instruction_pcs.iter().copied())
        .collect();
    for block in cfg.blocks.iter().filter(|block| block.is_reachable) {
        let mut state = in_states[block.index].clone();
        let mut tables = BlockTables::new(
            block,
            instructions,
            captures.closure_writes,
            captures.tables_within_reach,
        );
        for &pc in &block.instruction_pcs {
            let Some(instruction) = instructions.get(pc) else {
                continue;
            };
            if is_call(instruction) {
                calls.push(call_fact(
                    proto,
                    instruction,
                    &state,
                    Ok(&mut tables),
                    budget,
                ));
            }
            let stored = match instruction.mnemonic.as_str() {
                "SETTABLE" => {
                    let table = register_operand(instruction, 0);
                    let value = match (table, instruction.operands.get(2)) {
                        (Some(table), Some(TypedOperand::Register { index })) => {
                            let held = get_register(&state, *index);
                            Some(tables.stored_value(table, *index, &held, budget))
                        }
                        _ => None,
                    };
                    let key = match instruction.operands.get(1) {
                        Some(TypedOperand::Register { index }) => {
                            match origin_from_flow(get_register(&state, *index)).kind {
                                OriginExpressionKind::Literal { value, .. } => Some(value),
                                _ => None,
                            }
                        }
                        _ => None,
                    };
                    Some(Stored::Field { key, value })
                }
                "SETLIST" => list_entries(instruction, &state, &mut tables, budget),
                _ => None,
            };
            tables.pass(instruction, stored);
            transfer(
                instruction,
                &mut state,
                &mut before,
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
        .map(|instruction| call_fact(proto, instruction, &[], Err(reason), budget))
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

/// The arguments of one call. `context` has the tables of the block being walked, or the
/// reason no argument of this call can be known.
fn call_fact(
    proto: &Prototype,
    instruction: &SemanticInstruction,
    state: &[FlowValue],
    mut context: Result<&mut BlockTables, OriginUnknownReason>,
    budget: &ArgumentBudget,
) -> CallOriginFact {
    let base = register_operand(instruction, 0).unwrap_or(0);
    let argument_count = count_operands(instruction).first().copied();
    let frame_size = usize::from(proto.maxstacksize);
    let stopped = context.as_ref().err().copied();
    let fixed_argument = |argument_index: usize| {
        let register = base
            .checked_add(1)
            .and_then(|first| first.checked_add(argument_index as u8))
            .unwrap_or(u8::MAX);
        let described = if budget.is_used_up() {
            None
        } else {
            let origin = match &mut context {
                Ok(tables) => tables
                    .describe(register, budget)
                    .unwrap_or_else(|| origin_from_flow(get_register(state, register))),
                Err(reason) => unknown(*reason, [instruction.id.clone()]),
            };
            budget.keep_argument(&origin).then_some(origin)
        };
        let origin = match described {
            Some(origin) => origin,
            None if budget.keep_placeholder() => unknown(OriginUnknownReason::AnalysisLimit, []),
            None => return None,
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
                    reason: stopped.unwrap_or(OriginUnknownReason::OpenArgumentWindow),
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
            reason: stopped.unwrap_or(OriginUnknownReason::UnsupportedInstruction),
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
        callee_origin: (budget.with_callees && stopped.is_none() && !budget.is_used_up())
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
    let later_writes = LaterWrites::new(instructions, cfg, parent_captures.closure_writes);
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
    let own_variables = own_variables(instructions, cfg, parent_captures.closure_writes, &closures);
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
        let own_variables = own_variables.get(&pc).copied();
        let candidate = environments.entry(child_index).or_default();
        let mut captured = captured_variables(instructions, pc);
        for slot in 0..child.upvalues.len().min(MAX_UPVALUES) {
            let limited = unknown(OriginUnknownReason::AnalysisLimit, []);
            let captured = captured.next();
            let value = if budget.is_used_up() {
                limited
            } else {
                let value = captured
                    .map(|captured| {
                        captured_by_closure(
                            child,
                            slot as u8,
                            closure,
                            own_variables,
                            &captured,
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
                if budget.keep(&value) {
                    value
                } else {
                    limited
                }
            };
            let captured = candidate.entry(slot as u8).or_default();
            // From the second closure of one prototype on, each value is compared with another.
            let is_joined = !captured.is_empty();
            let fits =
                !is_joined || budget.charge_nodes(text_cost(&value).div_ceil(COMPARED_PER_WORK));
            let value = if fits {
                value
            } else {
                unknown(OriginUnknownReason::AnalysisLimit, [])
            };
            captured.push(value, join_capture);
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

/// Where each closure goes before anything can run it.
fn own_variables(
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    closure_writes: &ClosureWrites,
    closures: &BTreeMap<usize, (usize, usize)>,
) -> BTreeMap<usize, OwnVariables> {
    let mut own = BTreeMap::new();
    let mut moves = BTreeMap::new();
    for (&pc, &(block, position)) in closures {
        let Some(made_in) = register_operand(&instructions[pc], 0) else {
            continue;
        };
        own.insert(
            pc,
            OwnVariables {
                made_in,
                moved_to: None,
            },
        );
        let next = cfg.blocks[block].instruction_pcs[position + 1..]
            .iter()
            .filter_map(|&pc| instructions.get(pc))
            .find(|instruction| !is_closure_binding(instruction));
        if let Some((next, register)) = next
            .filter(|next| next.mnemonic == "MOVE" && register_operand(next, 1) == Some(made_in))
            .and_then(|next| Some((next.pc, register_operand(next, 0)?)))
        {
            let captures_it = captured_variables(instructions, pc)
                .any(|captured| *captured.variable == EffectTarget::Register { index: register });
            if captures_it {
                moves.insert((pc, register), next);
            }
        }
    }
    let asked = moves.keys().copied().collect();
    for ((pc, register), writers) in later_writers(instructions, cfg, closure_writes, &asked) {
        if writers == Writers::One(moves[&(pc, register)]) {
            if let Some(own) = own.get_mut(&pc) {
                own.moved_to = Some(register);
            }
        }
    }
    own
}

/// The registers that a closure goes into before anything can run it.
#[derive(Clone, Copy)]
struct OwnVariables {
    made_in: u8,
    /// A captured variable that the next instruction moves the closure to, if nothing else
    /// changes it while the closure shares it. Lua 5.4 compiles `f = function() f() end` so.
    moved_to: Option<u8>,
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
fn captured_by_closure(
    child: &Prototype,
    slot: u8,
    closure: &SemanticInstruction,
    own_variables: Option<OwnVariables>,
    captured: &Captured<'_>,
    state: &RegisterState,
    later_writes: &LaterWrites,
    parent_captures: Captures<OriginExpression>,
    summary: &crate::capture_mutation::CaptureMutationSummary,
) -> OriginExpression {
    let evidence = || {
        [
            Some(StableId::upvalue(child.path.clone(), slot as usize)),
            Some(closure.id.clone()),
            captured.binding.cloned(),
        ]
        .into_iter()
        .flatten()
    };
    if summary.exhausted {
        return unknown(OriginUnknownReason::AnalysisLimit, evidence());
    }
    let value = match captured.variable {
        EffectTarget::Register { index } => {
            let made_here = own_variables.is_some_and(|own| own.made_in == *index);
            let moved_here = own_variables.is_some_and(|own| own.moved_to == Some(*index));
            if parent_captures
                .closure_writes
                .may_write_captured(closure.pc, *index)
                || (!moved_here && later_writes.may_write_register(closure.pc, *index))
            {
                unknown(OriginUnknownReason::MutableCapture, [])
            } else if made_here || moved_here {
                // The closure cannot run before it is stored, so what it sees is itself.
                expression(
                    OriginExpressionKind::Prototype {
                        prototype: child.path.clone(),
                    },
                    [],
                )
            } else {
                origin_from_flow(get_register(state, *index))
            }
        }
        // Assignments to it, also those in this function and in the functions inside it, were
        // seen where the variable was captured first.
        EffectTarget::Upvalue { index, .. } => parent_captures
            .upvalues
            .get(index)
            .cloned()
            .unwrap_or_else(|| unknown(OriginUnknownReason::AmbiguousCapture, [])),
        _ => unknown(OriginUnknownReason::AmbiguousCapture, []),
    };
    if contains_table(&value) {
        return unknown(OriginUnknownReason::MutableCapture, evidence());
    }
    if contains_alternatives(&value) {
        return unknown(OriginUnknownReason::AmbiguousCapture, evidence());
    }
    add_expression_evidence(value, evidence())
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
    /// Reused by `transfer`.
    previous: RegisterState,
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
            previous: RegisterState::default(),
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
                transfer(
                    instruction,
                    &mut self.state,
                    &mut self.previous,
                    self.captures,
                    self.frame_size,
                );
            }
        }
        self.applied = position;
        &self.state
    }
}

fn root_capture_environment(
    proto: &Prototype,
    summary: &crate::capture_mutation::CaptureMutationSummary,
) -> CaptureEnvironment {
    proto
        .upvalues
        .iter()
        .take(MAX_UPVALUES)
        .enumerate()
        .map(|(index, upvalue)| {
            let id = StableId::upvalue(proto.path.clone(), index);
            if !summary.exhausted && summary.is_upvalue_slot_mutated(&proto.path, index as u8) {
                return (
                    index as u8,
                    unknown(OriginUnknownReason::MutableCapture, [id]),
                );
            }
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
        .take(MAX_UPVALUES)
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
        operand => {
            immediate_constant(operand).map(|value| literal(None, &value, [instruction.id.clone()]))
        }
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
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NumberKey {
    /// Any number that an integer can hold.
    Whole(i64),
    /// The bits of any other float.
    Float(u64),
}

fn number_key(key: &OriginLiteral) -> Option<NumberKey> {
    let float = match key {
        OriginLiteral::Integer { value, .. } => return Some(NumberKey::Whole(*value)),
        OriginLiteral::Float { raw_hex, .. } => float_from_raw_hex(raw_hex)?,
        _ => return None,
    };
    // From -2^63 up to but not including 2^63.
    const LIMIT: f64 = 9_223_372_036_854_775_808.0;
    let is_whole = float.trunc() == float && (-LIMIT..LIMIT).contains(&float);
    #[allow(clippy::cast_possible_truncation)]
    Some(if is_whole {
        NumberKey::Whole(float as i64)
    } else {
        NumberKey::Float(float.to_bits())
    })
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
    // The IDs are mostly a few sorted lists in a row, which a stable sort merges.
    evidence.sort();
    evidence.dedup();
    evidence
}

pub(crate) fn unknown(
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

/// Bytes of a string that take about as long to compare as one node.
const BYTES_PER_NODE: usize = 32;

/// Bytes of a string that make about as much output as one node. JSON lists every byte as a
/// number.
const PRINTED_BYTES_PER_NODE: usize = 8;

fn literal_text_len(literal: &OriginLiteral) -> usize {
    match literal {
        OriginLiteral::String { value } => value.raw_bytes.len(),
        _ => 0,
    }
}

/// What comparing the strings in an expression costs, in nodes. Only long ones add anything.
pub(crate) fn text_cost(expression: &OriginExpression) -> usize {
    sum_of_texts(expression, &|len| len / BYTES_PER_NODE)
}

/// What printing the strings in an expression costs, in nodes.
fn printed_text_cost(expression: &OriginExpression) -> usize {
    sum_of_texts(expression, &|len| len / PRINTED_BYTES_PER_NODE)
}

/// The sum of `cost` for the length of every string and name in an expression.
fn sum_of_texts(expression: &OriginExpression, cost: &impl Fn(usize) -> usize) -> usize {
    let of_key = |key| cost(literal_text_len(key));
    let of = |expression| sum_of_texts(expression, cost);
    match &expression.kind {
        OriginExpressionKind::Literal { value, .. } => of_key(value),
        OriginExpressionKind::Global { name } => cost(name.raw_bytes.len()),
        OriginExpressionKind::Upvalue {
            name: Some(name), ..
        } => cost(name.len()),
        OriginExpressionKind::Field { base, key, .. } => of_key(key) + of(base),
        OriginExpressionKind::Unary { operand, .. } => of(operand),
        OriginExpressionKind::Binary { left, right, .. } => of(left) + of(right),
        OriginExpressionKind::Concat { parts }
        | OriginExpressionKind::Table { entries: parts }
        | OriginExpressionKind::LoopVariable { over: parts, .. }
        | OriginExpressionKind::Alternatives { options: parts } => parts.iter().map(of).sum(),
        OriginExpressionKind::TableLiteral { fields, .. } => fields
            .iter()
            .map(|field| of_key(&field.key) + of(&field.value))
            .sum(),
        _ => 0,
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
fn meet_counts(
    left: &OriginExpression,
    right: &OriginExpression,
    work: &ValueWork,
) -> Option<OriginExpression> {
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
        origin_from_flow(meet_value(&left, &right, work))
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

/// `same_shape`, adding the number of nodes compared to `compared`.
fn shapes_match(left: &OriginExpression, right: &OriginExpression, compared: &Cell<usize>) -> bool {
    compared.set(compared.get() + 1);
    let count_bytes = |left: &LuaString, right: &LuaString| {
        if left.is_copy_of(right) {
            return;
        }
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
        // Lua 5.4 may store one constant twice.
        (
            OriginExpressionKind::Literal { value: left, .. },
            OriginExpressionKind::Literal { value: right, .. },
        ) => same_literal(left, right),
        // Every remaining kind is a leaf, whose evidence is outside its `kind`.
        (left, right) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparing_long_strings_counts_their_bytes() {
        let long = |end: &str| {
            let text = "a".repeat(BYTES_PER_NODE * 100) + end;
            literal(
                None,
                &ConstantValue::LongString(LuaString::from_bytes(text.as_bytes())),
                [],
            )
        };
        let compared = Cell::new(0);
        assert!(!shapes_match(&long("b"), &long("c"), &compared));
        assert!(compared.get() >= 100);
    }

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
        let joined = meet_value(&parameter, &literal, &ValueWork::new(&FileWork::new()));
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
        let joined = meet_value(
            &root_parameter(),
            &unresolved,
            &ValueWork::new(&FileWork::new()),
        );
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
            for joined in [
                meet_value(&widened, &other, &ValueWork::new(&FileWork::new())),
                meet_value(&other, &widened, &ValueWork::new(&FileWork::new())),
            ] {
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
        let joined = meet_value(
            &embedded,
            &root_parameter(),
            &ValueWork::new(&FileWork::new()),
        );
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
