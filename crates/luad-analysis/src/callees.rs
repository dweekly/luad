//! Bounded symbolic callee analysis over the normalized instruction and CFG facts.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::sync::Arc;

use luad_core::diagnostic::Diagnostic;
use luad_core::{EffectTarget, ProtoPath, SemanticInstruction, StableId, TypedOperand};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::closure_writes::{Captures, ClosureWrites};
use crate::key_loads::KeyLoads;
use crate::later_writes::{later_writers, IndexSet, LaterWrites, Writers};
use crate::merge_tree::{MergeTree, MANY_PREDECESSORS};
use crate::origins::MAX_UPVALUES;
use crate::value_view::{
    self, captured_variables, globals_are_an_upvalue, immediate_constant, is_closure_binding,
    Captured,
};
use crate::ControlFlowGraph;

const MAX_PATH_SEGMENTS: usize = 32;
/// Longest module name split into a path, in bytes of its escaped form. Every `require` of a
/// name copies its segments.
const MAX_MODULE_NAME_BYTES: usize = 1024;
const MAX_TRANSFER_STEPS: usize = 1_000_000;
/// Most register values kept for one function: one per register at the start of every block.
const MAX_STATE_SLOTS: usize = 4_000_000;

/// Most work spent building the register values of one function, in nodes and evidence IDs.
///
/// A value repeats the evidence of the value it came from, so code that keeps passing one
/// value along costs the square of its length in time and memory.
const MAX_VALUE_WORK: usize = 4_000_000;

/// Most work spent building the register values of all functions in one file.
///
/// A small function can cost as much as `MAX_VALUE_WORK`, and a file can repeat it.
const MAX_FILE_VALUE_WORK: usize = 24_000_000;

/// Registers compared where paths meet, for each unit of work.
const REGISTERS_MET_PER_WORK: usize = 16;

/// Registers copied for an instruction, for each unit of work.
const REGISTERS_COPIED_PER_WORK: usize = 64;

/// Nodes or evidence IDs compared for each unit of work.
pub(crate) const COMPARED_PER_WORK: usize = 8;

/// What the register values of the functions in one file may still cost.
pub(crate) struct FileWork(Cell<usize>);

impl FileWork {
    pub(crate) fn new() -> Self {
        Self(Cell::new(MAX_FILE_VALUE_WORK))
    }
}

/// What the register values of one function may still cost.
pub(crate) struct ValueWork<'a> {
    file: &'a FileWork,
    left: Cell<usize>,
    exceeded: Cell<bool>,
}

impl<'a> ValueWork<'a> {
    pub(crate) fn new(file: &'a FileWork) -> Self {
        Self {
            file,
            left: Cell::new(MAX_VALUE_WORK),
            // Nothing is left for the functions after the one that reached the limit.
            exceeded: Cell::new(file.0.get() == 0),
        }
    }

    pub(crate) fn charge(&self, cost: usize) {
        for remaining in [&self.left, &self.file.0] {
            if cost > remaining.get() {
                self.exceeded.set(true);
            }
            remaining.set(remaining.get().saturating_sub(cost));
        }
    }

    /// Count nodes and evidence IDs that were compared, not built.
    pub(crate) fn charge_compared(&self, count: usize) {
        self.charge(count.div_ceil(COMPARED_PER_WORK));
    }

    /// Count the comparison of every register in each state that reaches a block.
    pub(crate) fn charge_meet(&self, predecessors: usize, frame_size: usize) {
        self.charge((predecessors * frame_size).div_ceil(REGISTERS_MET_PER_WORK));
    }

    /// Count the copy of every register made for one instruction.
    pub(crate) fn charge_step(&self, frame_size: usize) {
        self.charge(frame_size.div_ceil(REGISTERS_COPIED_PER_WORK));
    }

    pub(crate) fn exceeded(&self) -> bool {
        self.exceeded.get()
    }
}

/// Most evidence IDs kept in one chunk's callees, or in the copies of one value that its
/// global stores and closures take.
///
/// A value carries the evidence of every instruction it passed through, and each call, store
/// and capture of it copies that list.
const MAX_KEPT_EVIDENCE: usize = 2_000_000;

/// Evidence one chunk may still keep.
///
/// Stores have their own allowance, because they are only collected for some callers and what
/// a callee resolves to must not depend on who asked.
pub(crate) struct EvidenceBudget {
    values: Cell<usize>,
    stores: Cell<usize>,
    /// Whether any limit on the work for a function or the file was reached.
    stopped: Cell<bool>,
    work: FileWork,
}

impl EvidenceBudget {
    pub(crate) fn new() -> Self {
        Self {
            values: Cell::new(MAX_KEPT_EVIDENCE),
            stores: Cell::new(MAX_KEPT_EVIDENCE),
            stopped: Cell::new(false),
            work: FileWork::new(),
        }
    }

    /// Whether `count` more IDs fit for a call or a capture.
    fn keep(&self, count: usize) -> bool {
        self.charge(&self.values, count)
    }

    /// Whether nothing more fits for a call or a capture, so there is no use in building one.
    fn is_used_up(&self) -> bool {
        let is_used_up = self.values.get() == 0;
        self.stopped.set(self.stopped.get() || is_used_up);
        is_used_up
    }

    /// Whether `count` more IDs fit for a global store.
    fn keep_store(&self, count: usize) -> bool {
        self.charge(&self.stores, count)
    }

    /// Once something does not fit, nothing later does, so a result does not depend on the
    /// sizes of what follows.
    fn charge(&self, remaining: &Cell<usize>, count: usize) -> bool {
        let left = remaining.get().checked_sub(count);
        remaining.set(left.unwrap_or(0));
        self.stopped.set(self.stopped.get() || left.is_none());
        left.is_some()
    }
}

/// Whether keeping the registers at every block boundary would take too much memory. Such a
/// function reports `analysis-limit` instead.
pub(crate) fn exceeds_state_slots(cfg: &ControlFlowGraph, frame_size: usize) -> bool {
    cfg.blocks.len().saturating_mul(frame_size) > MAX_STATE_SLOTS
}

/// Which physical opcode selected the callee value.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CalleeLookupKind {
    /// Lookup via `GETTABLE`.
    Gettable,
    /// Lookup via `SELF`.
    #[serde(rename = "self")]
    SelfOp,
}

/// Epistemic basis for a symbolic Lua value label.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SymbolicPathBasis {
    /// A path rooted in a literal global-table lookup.
    GlobalLabel,
    /// A path rooted in the result of a literal `require` call.
    ModuleLabel,
}

/// Closed reasons why a call target is not resolved.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CalleeUnresolvedReason {
    MissingDefinition,
    ControlFlowConflict,
    DynamicKey,
    Overwritten,
    CallResult,
    OpenRegisterWindow,
    UnsupportedValue,
    UnsupportedInstruction,
    MutableCapture,
    AmbiguousCapture,
    PathLimit,
    AnalysisLimit,
    Unreachable,
}

impl CalleeUnresolvedReason {
    /// True for a value that is unknown only because a limit stopped the analysis.
    ///
    /// Whatever is computed from such a value is unknown for the same reason: a join, a
    /// lookup, a `require` or a capture keeps the limit instead of giving a reason of its own.
    /// That is what lets a list of known targets tell whether it is complete.
    #[must_use]
    pub const fn is_limit(self) -> bool {
        matches!(self, Self::PathLimit | Self::AnalysisLimit)
    }
}

/// Resolution attached to one physical call instruction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum CalleeResolution {
    /// A constant-key lookup selector proved by the listed bytecode instructions.
    LookupLabel {
        lookup_kind: CalleeLookupKind,
        key: luad_core::model::ConstantValue,
        evidence: Vec<StableId>,
    },
    /// A symbolic label path proved by the listed bytecode instructions.
    ResolvedPath {
        basis: SymbolicPathBasis,
        segments: Vec<Arc<str>>,
        evidence: Vec<StableId>,
    },
    /// A directly constructed closure whose child prototype identity is proved.
    ResolvedPrototype {
        prototype: ProtoPath,
        evidence: Vec<StableId>,
    },
    /// No symbolic label path is proved.
    Unresolved { reason: CalleeUnresolvedReason },
}

/// One auditable callee result for a `CALL` or `TAILCALL` instruction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CalleeFact {
    pub call_id: StableId,
    pub proto_path: ProtoPath,
    pub pc: usize,
    pub call_kind: String,
    pub callee_register: u8,
    pub resolution: CalleeResolution,
}

/// Callee facts for one prototype.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CalleeAnalysis {
    pub proto_id: StableId,
    pub calls: Vec<CalleeFact>,
}

/// Callee facts for every prototype in one parsed chunk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ChunkCalleeAnalysis {
    pub prototypes: Vec<CalleeAnalysis>,
    /// True when a limit on the work for a function or the file was reached, so that any call
    /// without a target could have one.
    #[serde(skip)]
    pub stopped: bool,
}

impl ChunkCalleeAnalysis {
    /// Says that call targets may be missing because of a limit, for output that lists only
    /// the calls whose target is known.
    #[must_use]
    pub fn limit_diagnostic(&self) -> Option<Diagnostic> {
        self.limit_diagnostic_where(|_| true)
    }

    /// [`Self::limit_diagnostic`] for the calls whose target is not known to be a path that is
    /// too long.
    pub(crate) fn work_limit_diagnostic(&self) -> Option<Diagnostic> {
        self.limit_diagnostic_where(|call| {
            !matches!(
                call.resolution,
                CalleeResolution::Unresolved {
                    reason: CalleeUnresolvedReason::PathLimit
                }
            )
        })
    }

    fn limit_diagnostic_where(&self, selected: impl Fn(&CalleeFact) -> bool) -> Option<Diagnostic> {
        crate::callgraph::missing_targets(
            self.prototypes
                .iter()
                .flat_map(|prototype| &prototype.calls)
                .filter(|call| selected(call))
                .filter(|call| match call.resolution {
                    CalleeResolution::Unresolved { reason } => self.stopped || reason.is_limit(),
                    CalleeResolution::LookupLabel { .. } => self.stopped,
                    _ => false,
                })
                .map(|call| &call.call_id),
        )
    }
}

/// A caller-supplied fact about one captured upvalue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum CaptureValue {
    LookupLabel {
        lookup_kind: CalleeLookupKind,
        key: luad_core::model::ConstantValue,
        evidence: Vec<StableId>,
    },
    SymbolicPath {
        basis: SymbolicPathBasis,
        segments: Vec<Arc<str>>,
        evidence: Vec<StableId>,
    },
    LiteralString {
        value: Arc<str>,
        evidence: Vec<StableId>,
    },
    Closure {
        prototype: ProtoPath,
        evidence: Vec<StableId>,
    },
    Unknown {
        reason: CalleeUnresolvedReason,
    },
}

impl CaptureValue {
    /// Bytes of text that comparing this value looks at.
    fn text_len(&self) -> usize {
        match self {
            Self::LookupLabel { key, .. } => key_len(key),
            Self::SymbolicPath { segments, .. } => segments.iter().map(|text| text.len()).sum(),
            Self::LiteralString { value, .. } => value.len(),
            Self::Closure { .. } | Self::Unknown { .. } => 0,
        }
    }

    fn evidence_len(&self) -> usize {
        match self {
            Self::LookupLabel { evidence, .. }
            | Self::SymbolicPath { evidence, .. }
            | Self::LiteralString { evidence, .. }
            | Self::Closure { evidence, .. } => evidence.len(),
            Self::Unknown { .. } => 0,
        }
    }
}

/// Conservative upvalue facts supplied to a prototype analysis.
pub type CaptureEnvironment = BTreeMap<u8, CaptureValue>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GlobalStoreValue {
    Closure {
        prototype: ProtoPath,
        evidence: Vec<StableId>,
    },
    NonClosure {
        evidence: Vec<StableId>,
    },
    Unknown {
        reason: CalleeUnresolvedReason,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GlobalStoreFact {
    pub name_raw: Arc<[u8]>,
    pub store_id: StableId,
    pub value: GlobalStoreValue,
}

#[derive(Debug, Clone, PartialEq)]
enum ValueKind {
    LookupLabel {
        lookup_kind: CalleeLookupKind,
        key: luad_core::model::ConstantValue,
    },
    /// With no segments, the table of globals itself.
    SymbolicPath {
        basis: SymbolicPathBasis,
        segments: Vec<Arc<str>>,
    },
    LiteralString(Arc<str>),
    Closure(ProtoPath),
    NonClosure,
    /// Nil or a boolean. Calling or indexing it is an error, so where it is one of two possible
    /// values, a call that runs has the other.
    Empty,
}

struct DataflowResult {
    in_states: Vec<RegisterState>,
    exhausted: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct KnownValue {
    kind: ValueKind,
    evidence: BTreeSet<StableId>,
}

#[derive(Debug, Clone, PartialEq)]
enum FlowValue {
    Bottom,
    /// Shared, because most values cross most instructions and blocks unchanged.
    Known(Arc<KnownValue>),
    Unknown(CalleeUnresolvedReason),
}

/// A `FlowValue` whose contents can be taken apart.
enum UnsharedValue {
    Bottom,
    Known(KnownValue),
    Unknown(CalleeUnresolvedReason),
}

impl FlowValue {
    /// Whether both are the same shared value, without comparing what is in it.
    fn is_same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Bottom, Self::Bottom) => true,
            (Self::Known(left), Self::Known(right)) => Arc::ptr_eq(left, right),
            (Self::Unknown(left), Self::Unknown(right)) => left == right,
            _ => false,
        }
    }

    fn known(value: KnownValue) -> Self {
        Self::Known(Arc::new(value))
    }

    fn evidence_len(&self) -> usize {
        match self {
            Self::Known(value) => value.evidence.len(),
            _ => 0,
        }
    }

    fn into_unshared(self) -> UnsharedValue {
        match self {
            Self::Bottom => UnsharedValue::Bottom,
            Self::Known(value) => UnsharedValue::Known(Arc::unwrap_or_clone(value)),
            Self::Unknown(reason) => UnsharedValue::Unknown(reason),
        }
    }
}

type RegisterState = Vec<FlowValue>;

/// Analyze one prototype using a conservative environment for its captured upvalues.
#[must_use]
pub fn analyze_callees(
    proto_path: &ProtoPath,
    maxstacksize: u8,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    captures: &CaptureEnvironment,
) -> CalleeAnalysis {
    // Nothing tells which captured registers the closures write, so all of them may be.
    let closure_writes = ClosureWrites::new(instructions, cfg, |_, _| true);
    let key_loads = KeyLoads::new(instructions, cfg);
    let captures = Captures {
        upvalues: captures,
        closure_writes: &closure_writes,
        key_loads: &key_loads,
        captured: IndexSet::default(),
        tables_within_reach: None,
        loses_stack_top: crate::call_frame::can_lose_stack_top(true, instructions, cfg),
        limited: false,
        globals_are_an_upvalue: false,
    };
    let dataflow = run_dataflow(
        unknown_entry(maxstacksize),
        instructions,
        cfg,
        captures,
        &FileWork::new(),
    );
    let calls = if dataflow.exhausted {
        enumerate_with_reason(
            proto_path,
            instructions,
            CalleeUnresolvedReason::AnalysisLimit,
        )
    } else {
        collect_final_calls(
            proto_path,
            instructions,
            cfg,
            &dataflow.in_states,
            captures,
            maxstacksize as usize,
            &EvidenceBudget::new(),
        )
    };

    CalleeAnalysis {
        proto_id: StableId::proto(proto_path.clone()),
        calls,
    }
}

/// The registers where a function starts, when nothing is known of them.
fn unknown_entry(maxstacksize: u8) -> RegisterState {
    vec![FlowValue::Unknown(CalleeUnresolvedReason::MissingDefinition); usize::from(maxstacksize)]
}

/// The registers where a function starts.
fn entry_state(dialect: &str, proto: &luad_core::model::Prototype) -> RegisterState {
    let mut entry = unknown_entry(proto.maxstacksize);
    // A Lua 5.1 call clears the registers after the parameters. With `VARARG_NEEDSARG`, the
    // first of them is `arg`.
    if luad_dialect_lua51::is_lua51_profile(dialect) {
        let needs_arg = usize::from(proto.is_vararg & 4 != 0);
        let locals = usize::from(proto.numparams) + needs_arg;
        for slot in entry.iter_mut().skip(locals) {
            *slot = empty([]);
        }
    }
    entry
}

fn empty(evidence: impl IntoIterator<Item = StableId>) -> FlowValue {
    FlowValue::known(KnownValue {
        kind: ValueKind::Empty,
        evidence: evidence.into_iter().collect(),
    })
}

fn is_empty(value: &FlowValue) -> bool {
    matches!(value, FlowValue::Known(known) if known.kind == ValueKind::Empty)
}

fn run_dataflow(
    entry_state: RegisterState,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    captures: Captures<CaptureValue>,
    file_work: &FileWork,
) -> DataflowResult {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    let frame_size = entry_state.len();
    if exceeds_state_slots(cfg, frame_size) || captures.loses_stack_top {
        return DataflowResult {
            in_states: vec![vec![]; cfg.blocks.len()],
            exhausted: true,
        };
    }
    let bottom = vec![FlowValue::Bottom; frame_size];
    let mut in_states = vec![bottom.clone(); cfg.blocks.len()];
    let mut out_states = vec![bottom; cfg.blocks.len()];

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

    while let Some(block_idx) = worklist.pop_first() {
        let block = &cfg.blocks[block_idx];
        if !block.is_reachable {
            continue;
        }

        work.charge_meet(block.predecessors.len(), frame_size);
        let mut incoming = meet_predecessors(block, &out_states, frame_size, &work);
        // A loop may lead back to the first instruction, so the call is one of several ways in.
        if block.is_entry {
            for (slot, initial) in incoming.iter_mut().zip(&entry_state) {
                work.charge_compared(comparison_cost(slot, initial));
                *slot = meet_value(slot, initial);
                work.charge(value_cost(slot));
            }
        }
        work.charge_compared(states_comparison_cost(&incoming, &in_states[block_idx]));
        if work.exceeded() {
            exhausted = true;
            break;
        }
        if !register_states_equal(&incoming, &in_states[block_idx]) {
            work.charge(incoming.iter().map(value_cost).sum());
            in_states[block_idx] = incoming.clone();
        }

        let mut state = incoming;
        for &pc in &block.instruction_pcs {
            steps = steps.saturating_add(1);
            if steps > MAX_TRANSFER_STEPS {
                exhausted = true;
                break;
            }
            if let Some(inst) = instructions.get(pc) {
                work.charge_step(frame_size);
                transfer(inst, &mut state, &mut before, captures, frame_size);
                if let Some(value) =
                    register_operand(inst, 0).and_then(|index| state.get(usize::from(index)))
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

        work.charge_compared(states_comparison_cost(&state, &out_states[block_idx]));
        if work.exceeded() {
            exhausted = true;
            break;
        }
        if !register_states_equal(&state, &out_states[block_idx]) {
            out_states[block_idx] = state;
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

/// What building this value cost, or nothing if it is an existing value passed along.
fn value_cost(value: &FlowValue) -> usize {
    match value {
        FlowValue::Known(known) if Arc::strong_count(known) == 1 => {
            let own_text: usize = match &known.kind {
                ValueKind::SymbolicPath { segments, .. } => segments
                    .iter()
                    .filter(|segment| Arc::strong_count(segment) == 1)
                    .map(|segment| segment.len())
                    .sum(),
                _ => 0,
            };
            1 + known.evidence.len() + own_text / size_of::<StableId>()
        }
        _ => 0,
    }
}

/// Bytes of text that take about as long to compare as one evidence ID.
const TEXT_COMPARED_PER_EVIDENCE: usize = 32;
/// Bytes of a call target's name that make about as much output as one evidence ID. JSON can
/// list every byte as a number.
const TEXT_PRINTED_PER_EVIDENCE: usize = 8;

fn text_len(kind: &ValueKind) -> usize {
    match kind {
        ValueKind::LiteralString(text) => text.len(),
        ValueKind::SymbolicPath { segments, .. } => segments.iter().map(|text| text.len()).sum(),
        ValueKind::LookupLabel { key, .. } => key_len(key),
        _ => 0,
    }
}

fn key_len(key: &luad_core::model::ConstantValue) -> usize {
    match key {
        luad_core::model::ConstantValue::ShortString(key)
        | luad_core::model::ConstantValue::LongString(key) => key.raw_bytes.len(),
        _ => 0,
    }
}

/// What listing a call with this target costs, in evidence IDs.
fn listing_cost(value: &FlowValue) -> usize {
    match value {
        FlowValue::Known(known) => {
            let printed = match &known.kind {
                kind @ (ValueKind::LookupLabel { .. } | ValueKind::SymbolicPath { .. }) => {
                    text_len(kind)
                }
                // The value is not a target, or has no text.
                _ => 0,
            };
            known.evidence.len() + printed / TEXT_PRINTED_PER_EVIDENCE
        }
        _ => 0,
    }
}

/// Most evidence IDs looked at to compare two values, or nothing if they are one value.
fn comparison_cost(left: &FlowValue, right: &FlowValue) -> usize {
    match (left, right) {
        (FlowValue::Known(left), FlowValue::Known(right)) if !Arc::ptr_eq(left, right) => {
            left.evidence.len()
                + right.evidence.len()
                + text_len(&left.kind).min(text_len(&right.kind)) / TEXT_COMPARED_PER_EVIDENCE
        }
        _ => 0,
    }
}

fn states_comparison_cost(left: &RegisterState, right: &RegisterState) -> usize {
    let slots = left.iter().zip(right);
    slots
        .map(|(left, right)| comparison_cost(left, right))
        .sum()
}

/// Join the states of all predecessors. Stops early, with a result that means nothing, once
/// `work` is used up.
fn meet_predecessors(
    block: &crate::BasicBlock,
    out_states: &[RegisterState],
    frame_size: usize,
    work: &ValueWork,
) -> RegisterState {
    let meet = |left: &FlowValue, right: &FlowValue| {
        work.charge_compared(comparison_cost(left, right));
        let joined = meet_value(left, right);
        work.charge(value_cost(&joined));
        joined
    };
    let mut result = vec![FlowValue::Bottom; frame_size];
    let states = || {
        let predecessors = block.predecessors.iter();
        predecessors.filter_map(|predecessor| out_states.get(*predecessor))
    };
    if block.predecessors.len() >= MANY_PREDECESSORS {
        for (index, slot) in result.iter_mut().enumerate() {
            if work.exceeded() {
                break;
            }
            let mut joined = MergeTree::default();
            for value in states().filter_map(|state| state.get(index)) {
                if work.exceeded() {
                    break;
                }
                joined.push(value.clone(), meet);
            }
            *slot = joined.finish(meet).unwrap_or(FlowValue::Bottom);
        }
        return result;
    }
    for predecessor in &block.predecessors {
        if let Some(state) = out_states.get(*predecessor) {
            for (slot, incoming) in result.iter_mut().zip(state) {
                if work.exceeded() {
                    break;
                }
                *slot = meet(slot, incoming);
            }
        }
    }
    result
}

fn keys_join(
    left: &luad_core::model::ConstantValue,
    right: &luad_core::model::ConstantValue,
) -> bool {
    match (left, right) {
        (luad_core::model::ConstantValue::Nil, luad_core::model::ConstantValue::Nil) => true,
        (
            luad_core::model::ConstantValue::Boolean(a),
            luad_core::model::ConstantValue::Boolean(b),
        ) => a == b,
        (
            luad_core::model::ConstantValue::Integer {
                val: v1,
                raw_hex: h1,
            },
            luad_core::model::ConstantValue::Integer {
                val: v2,
                raw_hex: h2,
            },
        ) => v1 == v2 && h1 == h2,
        (
            luad_core::model::ConstantValue::Float {
                raw_hex: h1,
                is_nan: n1,
                ..
            },
            luad_core::model::ConstantValue::Float {
                raw_hex: h2,
                is_nan: n2,
                ..
            },
        ) => {
            if *n1 || *n2 {
                false
            } else {
                h1 == h2
            }
        }
        (
            luad_core::model::ConstantValue::ShortString(s1),
            luad_core::model::ConstantValue::ShortString(s2),
        )
        | (
            luad_core::model::ConstantValue::LongString(s1),
            luad_core::model::ConstantValue::LongString(s2),
        ) => s1.raw_bytes == s2.raw_bytes,
        _ => false,
    }
}

fn constant_values_equal_for_state(
    left: &luad_core::model::ConstantValue,
    right: &luad_core::model::ConstantValue,
) -> bool {
    match (left, right) {
        (luad_core::model::ConstantValue::Nil, luad_core::model::ConstantValue::Nil) => true,
        (
            luad_core::model::ConstantValue::Boolean(left),
            luad_core::model::ConstantValue::Boolean(right),
        ) => left == right,
        (
            luad_core::model::ConstantValue::Integer {
                val: left_val,
                raw_hex: left_hex,
            },
            luad_core::model::ConstantValue::Integer {
                val: right_val,
                raw_hex: right_hex,
            },
        ) => left_val == right_val && left_hex == right_hex,
        (
            luad_core::model::ConstantValue::Float {
                val: left_val,
                raw_hex: left_hex,
                is_nan: left_nan,
                is_inf: left_inf,
            },
            luad_core::model::ConstantValue::Float {
                val: right_val,
                raw_hex: right_hex,
                is_nan: right_nan,
                is_inf: right_inf,
            },
        ) => {
            left_val.to_bits() == right_val.to_bits()
                && left_hex == right_hex
                && left_nan == right_nan
                && left_inf == right_inf
        }
        (
            luad_core::model::ConstantValue::ShortString(left),
            luad_core::model::ConstantValue::ShortString(right),
        )
        | (
            luad_core::model::ConstantValue::LongString(left),
            luad_core::model::ConstantValue::LongString(right),
        ) => left == right,
        _ => false,
    }
}

fn value_kinds_equal_for_state(left: &ValueKind, right: &ValueKind) -> bool {
    match (left, right) {
        (
            ValueKind::LookupLabel {
                lookup_kind: left_kind,
                key: left_key,
            },
            ValueKind::LookupLabel {
                lookup_kind: right_kind,
                key: right_key,
            },
        ) => left_kind == right_kind && constant_values_equal_for_state(left_key, right_key),
        (
            ValueKind::SymbolicPath {
                basis: left_basis,
                segments: left_segments,
            },
            ValueKind::SymbolicPath {
                basis: right_basis,
                segments: right_segments,
            },
        ) => left_basis == right_basis && left_segments == right_segments,
        (ValueKind::LiteralString(left), ValueKind::LiteralString(right)) => left == right,
        (ValueKind::Closure(left), ValueKind::Closure(right)) => left == right,
        (ValueKind::NonClosure, ValueKind::NonClosure) | (ValueKind::Empty, ValueKind::Empty) => {
            true
        }
        _ => false,
    }
}

fn flow_values_equal_for_state(left: &FlowValue, right: &FlowValue) -> bool {
    match (left, right) {
        (FlowValue::Bottom, FlowValue::Bottom) => true,
        (FlowValue::Unknown(left), FlowValue::Unknown(right)) => left == right,
        (FlowValue::Known(left), FlowValue::Known(right)) => {
            Arc::ptr_eq(left, right)
                || left.evidence == right.evidence
                    && value_kinds_equal_for_state(&left.kind, &right.kind)
        }
        _ => false,
    }
}

fn register_states_equal(left: &RegisterState, right: &RegisterState) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .all(|(left, right)| flow_values_equal_for_state(left, right))
}

fn values_join(left: &ValueKind, right: &ValueKind) -> bool {
    match (left, right) {
        (
            ValueKind::LookupLabel {
                lookup_kind: lk,
                key: lkey,
            },
            ValueKind::LookupLabel {
                lookup_kind: rk,
                key: rkey,
            },
        ) => lk == rk && keys_join(lkey, rkey),
        (
            ValueKind::SymbolicPath {
                basis: lb,
                segments: ls,
            },
            ValueKind::SymbolicPath {
                basis: rb,
                segments: rs,
            },
        ) => lb == rb && ls == rs,
        (ValueKind::LiteralString(l), ValueKind::LiteralString(r)) => l == r,
        (ValueKind::Closure(l), ValueKind::Closure(r)) => l == r,
        (ValueKind::NonClosure, ValueKind::NonClosure) | (ValueKind::Empty, ValueKind::Empty) => {
            true
        }
        _ => false,
    }
}

fn meet_value(left: &FlowValue, right: &FlowValue) -> FlowValue {
    match (left, right) {
        (FlowValue::Bottom, value) | (value, FlowValue::Bottom) => value.clone(),
        // A key that is NaN joins with nothing, not even itself.
        (FlowValue::Known(a), FlowValue::Known(b))
            if Arc::ptr_eq(a, b) && !matches!(a.kind, ValueKind::LookupLabel { .. }) =>
        {
            left.clone()
        }
        (FlowValue::Known(a), FlowValue::Known(b)) if values_join(&a.kind, &b.kind) => {
            if Arc::ptr_eq(a, b) || b.evidence.is_subset(&a.evidence) {
                return left.clone();
            }
            let mut evidence = a.evidence.clone();
            evidence.extend(b.evidence.iter().cloned());
            FlowValue::known(KnownValue {
                kind: a.kind.clone(),
                evidence,
            })
        }
        (empty, value) | (value, empty) if is_empty(empty) => value.clone(),
        (FlowValue::Unknown(a), FlowValue::Unknown(b)) if a == b => FlowValue::Unknown(*a),
        _ if flow_limit(left).max(flow_limit(right)).is_some() => {
            FlowValue::Unknown(flow_limit(left).max(flow_limit(right)).expect("a limit"))
        }
        _ => FlowValue::Unknown(CalleeUnresolvedReason::ControlFlowConflict),
    }
}

/// The limit that left this value unknown, if one did.
fn flow_limit(value: &FlowValue) -> Option<CalleeUnresolvedReason> {
    match value {
        FlowValue::Unknown(reason) if reason.is_limit() => Some(*reason),
        _ => None,
    }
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
fn transfer(
    inst: &SemanticInstruction,
    state: &mut RegisterState,
    before: &mut RegisterState,
    captures: Captures<CaptureValue>,
    frame_size: usize,
) {
    if is_closure_binding(inst) {
        return;
    }

    copy_changed(before, state);
    let before: &RegisterState = before;
    if let Some((start, end)) = crate::call_frame::changed_in_place(inst) {
        for register in start..=end {
            set_register(
                state,
                register,
                FlowValue::Unknown(CalleeUnresolvedReason::Overwritten),
            );
        }
    }
    if let Some(start) = crate::call_frame::runs_functions_from(inst) {
        invalidate_from(
            state,
            start,
            frame_size,
            CalleeUnresolvedReason::Overwritten,
        );
        let reason = if captures.limited {
            CalleeUnresolvedReason::AnalysisLimit
        } else {
            CalleeUnresolvedReason::MutableCapture
        };
        let changed = captures.closure_writes.registers_changed_by(inst.pc);
        for register in changed.below(start).iter() {
            set_register(state, register, FlowValue::Unknown(reason));
        }
    }
    invalidate_writes(inst, state, frame_size);

    match inst.mnemonic.as_str() {
        "LOADI" | "LOADF" => {
            if let Some(dest) = register_operand(inst, 0) {
                set_known(state, dest, ValueKind::NonClosure, [inst.id.clone()]);
            }
        }
        "LOADK" => {
            if let Some(dest) = register_operand(inst, 0) {
                if let Some(value) = string_operand(inst) {
                    set_known(
                        state,
                        dest,
                        ValueKind::LiteralString(value),
                        [inst.id.clone()],
                    );
                } else if has_constant_operand(inst) {
                    set_known(state, dest, ValueKind::NonClosure, [inst.id.clone()]);
                }
            }
        }
        "LOADNIL" | "LOADBOOL" => {
            for write in &inst.writes {
                let (start, end) = match write {
                    EffectTarget::Register { index } => (*index, *index),
                    EffectTarget::RegisterRange { start, end } => (*start, *end),
                    _ => continue,
                };
                for register in start..=end {
                    set_register(state, register, empty([inst.id.clone()]));
                }
            }
        }
        "GETGLOBAL" => {
            if let (Some(dest), Some(name)) = (register_operand(inst, 0), string_operand(inst)) {
                set_path(
                    state,
                    dest,
                    SymbolicPathBasis::GlobalLabel,
                    vec![name],
                    [inst.id.clone()],
                );
            }
        }
        "MOVE" => {
            if let (Some(dest), Some(source)) =
                (register_operand(inst, 0), register_operand(inst, 1))
            {
                let value = get_register(before, source);
                set_register(state, dest, add_evidence(value, &inst.id));
            }
        }
        "GETUPVAL" => {
            if let (Some(dest), Some(index)) = (register_operand(inst, 0), upvalue_operand(inst)) {
                let value = captured_value(captures, index);
                let value = if is_globals(&value) {
                    add_evidence(value, &inst.id)
                } else {
                    value
                };
                set_register(state, dest, value);
            }
        }
        "GETTABLE" => transfer_table_lookup(inst, before, state, captures, false),
        "GETTABUP" => transfer_table_lookup(inst, before, state, captures, false),
        "SELF" => transfer_table_lookup(inst, before, state, captures, true),
        "CALL" => transfer_require(inst, before, state, frame_size),
        "CLOSURE" => {
            if let (Some(dest), Some(path)) = (register_operand(inst, 0), prototype_operand(inst)) {
                set_known(state, dest, ValueKind::Closure(path), [inst.id.clone()]);
            }
        }
        "VARARG" => transfer_vararg(inst, state, frame_size),
        _ => {}
    }
}

fn transfer_table_lookup(
    inst: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
    captures: Captures<CaptureValue>,
    is_self: bool,
) {
    let Some(dest) = register_operand(inst, 0) else {
        return;
    };
    let Some(table) = (match inst.operands.get(1) {
        Some(TypedOperand::Register { index }) => Some(get_register(before, *index)),
        Some(TypedOperand::Upvalue { index, .. }) => Some(captured_value(captures, *index)),
        _ => None,
    }) else {
        return;
    };
    if is_self {
        set_register(state, dest.saturating_add(1), table.clone());
    }
    let loaded = || {
        let (key, load) = captures.key_loads.at(inst.pc)?;
        Some((key.clone(), Some(load.clone())))
    };
    let named = constant_operand(inst)
        .or_else(|| inst.operands.iter().find_map(immediate_constant))
        .map(|key| (key, None));
    let Some((key_val, key_load)) = named.or_else(loaded) else {
        set_register(
            state,
            dest,
            FlowValue::Unknown(CalleeUnresolvedReason::DynamicKey),
        );
        return;
    };
    let lookup_kind = if is_self {
        CalleeLookupKind::SelfOp
    } else {
        CalleeLookupKind::Gettable
    };
    let receiver = table;
    let str_segment = match &key_val {
        luad_core::model::ConstantValue::ShortString(s)
        | luad_core::model::ConstantValue::LongString(s) => Some(s.display.clone()),
        _ => None,
    };
    let path = match &receiver {
        FlowValue::Known(known) => match &known.kind {
            ValueKind::SymbolicPath { basis, segments } => Some((basis, segments, known)),
            _ => None,
        },
        _ => None,
    };
    match (path, str_segment) {
        (Some((basis, segments, known)), Some(segment)) => {
            // Copied only for a result that holds it.
            let value = if segments.len() >= MAX_PATH_SEGMENTS {
                FlowValue::Unknown(CalleeUnresolvedReason::PathLimit)
            } else {
                let mut segments = segments.clone();
                segments.push(segment);
                let mut evidence = known.evidence.clone();
                evidence.extend(key_load);
                evidence.insert(inst.id.clone());
                FlowValue::known(KnownValue {
                    kind: ValueKind::SymbolicPath {
                        basis: *basis,
                        segments,
                    },
                    evidence,
                })
            };
            set_register(state, dest, value);
        }
        // The receiver could have been a path or a module, so the key alone is not the answer.
        _ if flow_limit(&receiver).is_some() => set_register(state, dest, receiver),
        _ => {
            set_register(
                state,
                dest,
                FlowValue::known(KnownValue {
                    kind: ValueKind::LookupLabel {
                        lookup_kind,
                        key: key_val,
                    },
                    evidence: key_load.into_iter().chain([inst.id.clone()]).collect(),
                }),
            );
        }
    }
}

fn transfer_require(
    inst: &SemanticInstruction,
    before: &RegisterState,
    state: &mut RegisterState,
    frame_size: usize,
) {
    let Some(base) = register_operand(inst, 0) else {
        return;
    };
    let counts: Vec<_> = inst
        .operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Count { value, is_variable } => Some((*value, *is_variable)),
            _ => None,
        })
        .collect();
    let exact_shape = matches!(counts.as_slice(), [(2, false), (2, false)]);
    let is_require = match before.get(usize::from(base)) {
        Some(FlowValue::Known(callee)) => matches!(
            &callee.kind,
            ValueKind::SymbolicPath {
                basis: SymbolicPathBasis::GlobalLabel,
                segments,
            } if matches!(segments.as_slice(), [name] if &**name == "require")
        ),
        _ => false,
    };
    let argument = get_register(before, base.saturating_add(1));
    let limit = flow_limit(&get_register(before, base))
        .or_else(|| flow_limit(&argument).filter(|_| is_require));
    if let (true, Some(reason)) = (exact_shape, limit) {
        set_register(state, base, FlowValue::Unknown(reason));
    } else if exact_shape && is_require {
        let argument = match &argument {
            FlowValue::Known(known) => match &known.kind {
                ValueKind::LiteralString(module) => Some((module, &known.evidence)),
                _ => None,
            },
            _ => None,
        };
        if let Some((module, evidence)) = argument {
            let too_long = module.len() > MAX_MODULE_NAME_BYTES;
            let segments: Vec<_> = module
                .split('.')
                .take(if too_long { 0 } else { usize::MAX })
                .filter(|segment| !segment.is_empty())
                .take(MAX_PATH_SEGMENTS + 1)
                .map(|segment| {
                    if segment.len() == module.len() {
                        Arc::clone(module)
                    } else {
                        Arc::from(segment)
                    }
                })
                .collect();
            if segments.is_empty() && !too_long {
                // A name such as "" or "." has no path, which is not a limit.
                let reason = CalleeUnresolvedReason::UnsupportedValue;
                set_register(state, base, FlowValue::Unknown(reason));
            } else if too_long || segments.len() > MAX_PATH_SEGMENTS {
                set_register(
                    state,
                    base,
                    FlowValue::Unknown(CalleeUnresolvedReason::PathLimit),
                );
            } else {
                let mut evidence = evidence.clone();
                if let FlowValue::Known(callee) = get_register(before, base) {
                    evidence.extend(callee.evidence.iter().cloned());
                }
                evidence.insert(inst.id.clone());
                set_register(
                    state,
                    base,
                    FlowValue::known(KnownValue {
                        kind: ValueKind::SymbolicPath {
                            basis: SymbolicPathBasis::ModuleLabel,
                            segments,
                        },
                        evidence,
                    }),
                );
            }
        }
    } else if let Some((_, true)) = counts.get(1) {
        invalidate_from(
            state,
            base,
            frame_size,
            CalleeUnresolvedReason::OpenRegisterWindow,
        );
    }
}

fn transfer_vararg(inst: &SemanticInstruction, state: &mut RegisterState, frame_size: usize) {
    let Some(base) = register_operand(inst, 0) else {
        return;
    };
    let is_variable = inst.operands.iter().any(|operand| {
        matches!(
            operand,
            TypedOperand::Count {
                is_variable: true,
                ..
            }
        )
    });
    if is_variable {
        invalidate_from(
            state,
            base,
            frame_size,
            CalleeUnresolvedReason::OpenRegisterWindow,
        );
    }
}

fn invalidate_writes(inst: &SemanticInstruction, state: &mut RegisterState, frame_size: usize) {
    if !value_view::is_known(&inst.mnemonic) {
        invalidate_all(
            state,
            frame_size,
            CalleeUnresolvedReason::UnsupportedInstruction,
        );
        return;
    }
    let reason = if inst.mnemonic == "CALL" {
        CalleeUnresolvedReason::CallResult
    } else {
        CalleeUnresolvedReason::Overwritten
    };
    for write in &inst.writes {
        match write {
            EffectTarget::Register { index } => {
                set_register(state, *index, FlowValue::Unknown(reason))
            }
            EffectTarget::RegisterRange { start, end } => {
                for index in *start..=*end {
                    set_register(state, index, FlowValue::Unknown(reason));
                }
            }
            EffectTarget::RegisterRangeToTop { start } => {
                invalidate_from(
                    state,
                    *start,
                    frame_size,
                    CalleeUnresolvedReason::OpenRegisterWindow,
                );
            }
            _ => {}
        }
    }
}

fn collect_final_calls(
    proto_path: &ProtoPath,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    in_states: &[RegisterState],
    captures: Captures<CaptureValue>,
    frame_size: usize,
    budget: &EvidenceBudget,
) -> Vec<CalleeFact> {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    let mut facts = Vec::new();
    let reachable_pcs: BTreeSet<_> = cfg
        .blocks
        .iter()
        .filter(|block| block.is_reachable)
        .flat_map(|block| block.instruction_pcs.iter().copied())
        .collect();

    for block in cfg.blocks.iter().filter(|block| block.is_reachable) {
        let mut state = in_states[block.index].clone();
        for &pc in &block.instruction_pcs {
            let Some(inst) = instructions.get(pc) else {
                continue;
            };
            if is_call(inst) {
                let callee = register_operand(inst, 0).unwrap_or(0);
                facts.push(
                    if budget.keep(listing_cost(&get_register(&state, callee))) {
                        fact_from_state(proto_path, inst, &state)
                    } else {
                        fact_with_reason(proto_path, inst, CalleeUnresolvedReason::AnalysisLimit)
                    },
                );
            }
            transfer(inst, &mut state, &mut before, captures, frame_size);
        }
    }
    for inst in instructions.iter().filter(|inst| is_call(inst)) {
        if !reachable_pcs.contains(&inst.pc) {
            facts.push(fact_with_reason(
                proto_path,
                inst,
                CalleeUnresolvedReason::Unreachable,
            ));
        }
    }
    facts.sort_by_key(|fact| fact.pc);
    facts
}

fn enumerate_with_reason(
    proto_path: &ProtoPath,
    instructions: &[SemanticInstruction],
    reason: CalleeUnresolvedReason,
) -> Vec<CalleeFact> {
    instructions
        .iter()
        .filter(|inst| is_call(inst))
        .map(|inst| fact_with_reason(proto_path, inst, reason))
        .collect()
}

fn fact_from_state(
    proto_path: &ProtoPath,
    inst: &SemanticInstruction,
    state: &[FlowValue],
) -> CalleeFact {
    let register = register_operand(inst, 0).unwrap_or(0);
    let resolution = match get_register(state, register).into_unshared() {
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::LookupLabel { lookup_kind, key },
            evidence,
        }) => CalleeResolution::LookupLabel {
            lookup_kind,
            key,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::SymbolicPath { basis, segments },
            evidence,
        }) if !segments.is_empty() => CalleeResolution::ResolvedPath {
            basis,
            segments,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::Closure(prototype),
            evidence,
        }) => CalleeResolution::ResolvedPrototype {
            prototype,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind:
                ValueKind::NonClosure | ValueKind::LiteralString(_) | ValueKind::SymbolicPath { .. },
            ..
        }) => CalleeResolution::Unresolved {
            reason: CalleeUnresolvedReason::UnsupportedValue,
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::Empty,
            evidence,
        }) if !evidence.is_empty() => CalleeResolution::Unresolved {
            reason: CalleeUnresolvedReason::Overwritten,
        },
        UnsharedValue::Unknown(reason) => CalleeResolution::Unresolved { reason },
        _ => CalleeResolution::Unresolved {
            reason: CalleeUnresolvedReason::MissingDefinition,
        },
    };
    CalleeFact {
        call_id: inst.id.clone(),
        proto_path: proto_path.clone(),
        pc: inst.pc,
        call_kind: inst.mnemonic.clone(),
        callee_register: register,
        resolution,
    }
}

fn fact_with_reason(
    proto_path: &ProtoPath,
    inst: &SemanticInstruction,
    reason: CalleeUnresolvedReason,
) -> CalleeFact {
    let mut fact = fact_from_state(proto_path, inst, &[]);
    fact.resolution = CalleeResolution::Unresolved { reason };
    fact
}

fn is_call(inst: &SemanticInstruction) -> bool {
    matches!(inst.mnemonic.as_str(), "CALL" | "TAILCALL")
}

fn register_operand(inst: &SemanticInstruction, ordinal: usize) -> Option<u8> {
    inst.operands
        .iter()
        .filter_map(|operand| match operand {
            TypedOperand::Register { index } => Some(*index),
            _ => None,
        })
        .nth(ordinal)
}

fn upvalue_operand(inst: &SemanticInstruction) -> Option<u8> {
    inst.operands.iter().find_map(|operand| match operand {
        TypedOperand::Upvalue { index, .. } => Some(*index),
        _ => None,
    })
}

fn prototype_operand(inst: &SemanticInstruction) -> Option<ProtoPath> {
    inst.operands.iter().find_map(|operand| match operand {
        TypedOperand::Prototype { path, .. } => Some(path.clone()),
        _ => None,
    })
}

fn constant_operand(inst: &SemanticInstruction) -> Option<luad_core::model::ConstantValue> {
    inst.operands.iter().find_map(|operand| match operand {
        TypedOperand::Constant { value, .. } => Some(value.clone()),
        _ => None,
    })
}

fn string_operand(inst: &SemanticInstruction) -> Option<Arc<str>> {
    lua_string_operand(inst).map(|value| value.display.clone())
}

fn lua_string_operand(inst: &SemanticInstruction) -> Option<&luad_core::model::LuaString> {
    inst.operands.iter().find_map(|operand| match operand {
        TypedOperand::Constant { value, .. } => lua_string(value),
        _ => None,
    })
}

fn lua_string(value: &luad_core::model::ConstantValue) -> Option<&luad_core::model::LuaString> {
    match value {
        luad_core::model::ConstantValue::ShortString(value)
        | luad_core::model::ConstantValue::LongString(value) => Some(value),
        _ => None,
    }
}

fn has_constant_operand(inst: &SemanticInstruction) -> bool {
    inst.operands
        .iter()
        .any(|operand| matches!(operand, TypedOperand::Constant { .. }))
}

/// The table of globals, as a captured variable. Its evidence is the instruction that uses it.
fn globals_capture() -> CaptureValue {
    CaptureValue::SymbolicPath {
        basis: SymbolicPathBasis::GlobalLabel,
        segments: Vec::new(),
        evidence: Vec::new(),
    }
}

fn is_globals(value: &FlowValue) -> bool {
    matches!(
        value,
        FlowValue::Known(known)
            if matches!(&known.kind, ValueKind::SymbolicPath { segments, .. } if segments.is_empty())
    )
}

/// What is known of the main function's upvalues.
fn main_captures(
    chunk: &luad_core::model::Chunk,
    summary: &crate::capture_mutation::CaptureMutationSummary,
) -> CaptureEnvironment {
    let mut captures = CaptureEnvironment::new();
    if globals_are_an_upvalue(&chunk.dialect) {
        captures.insert(
            0,
            CaptureValue::Unknown {
                reason: CalleeUnresolvedReason::MutableCapture,
            },
        );
        name_globals(&chunk.main_proto, summary, &mut captures);
    }
    captures
}

/// Mark the upvalues of a function that are the table of globals.
fn name_globals(
    proto: &luad_core::model::Prototype,
    summary: &crate::capture_mutation::CaptureMutationSummary,
    captures: &mut CaptureEnvironment,
) {
    for slot in (0..=u8::MAX).take(proto.upvalues.len()) {
        if summary.is_first_upvalue(&proto.path, slot) {
            captures.insert(slot, globals_capture());
        }
    }
}

fn captured_value(captures: Captures<CaptureValue>, index: u8) -> FlowValue {
    captures.upvalues.get(&index).map_or(
        FlowValue::Unknown(CalleeUnresolvedReason::AmbiguousCapture),
        flow_from_capture,
    )
}

fn flow_from_capture(value: &CaptureValue) -> FlowValue {
    match value {
        CaptureValue::LookupLabel {
            lookup_kind,
            key,
            evidence,
        } => FlowValue::known(KnownValue {
            kind: ValueKind::LookupLabel {
                lookup_kind: *lookup_kind,
                key: key.clone(),
            },
            evidence: evidence.iter().cloned().collect(),
        }),
        CaptureValue::SymbolicPath {
            basis,
            segments,
            evidence,
        } => FlowValue::known(KnownValue {
            kind: ValueKind::SymbolicPath {
                basis: *basis,
                segments: segments.clone(),
            },
            evidence: evidence.iter().cloned().collect(),
        }),
        CaptureValue::LiteralString { value, evidence } => FlowValue::known(KnownValue {
            kind: ValueKind::LiteralString(value.clone()),
            evidence: evidence.iter().cloned().collect(),
        }),
        CaptureValue::Closure {
            prototype,
            evidence,
        } => FlowValue::known(KnownValue {
            kind: ValueKind::Closure(prototype.clone()),
            evidence: evidence.iter().cloned().collect(),
        }),
        CaptureValue::Unknown { reason } => FlowValue::Unknown(*reason),
    }
}

fn add_evidence(value: FlowValue, evidence: &StableId) -> FlowValue {
    match value {
        FlowValue::Known(mut known) => {
            Arc::make_mut(&mut known).evidence.insert(evidence.clone());
            FlowValue::Known(known)
        }
        other => other,
    }
}

fn get_register(state: &[FlowValue], index: u8) -> FlowValue {
    state
        .get(index as usize)
        .cloned()
        .unwrap_or(FlowValue::Unknown(
            CalleeUnresolvedReason::OpenRegisterWindow,
        ))
}

fn set_register(state: &mut RegisterState, index: u8, value: FlowValue) {
    if let Some(slot) = state.get_mut(index as usize) {
        *slot = value;
    }
}

fn set_known(
    state: &mut RegisterState,
    index: u8,
    kind: ValueKind,
    evidence: impl IntoIterator<Item = StableId>,
) {
    set_register(
        state,
        index,
        FlowValue::known(KnownValue {
            kind,
            evidence: evidence.into_iter().collect(),
        }),
    );
}

fn set_path(
    state: &mut RegisterState,
    index: u8,
    basis: SymbolicPathBasis,
    segments: Vec<Arc<str>>,
    evidence: impl IntoIterator<Item = StableId>,
) {
    if segments.len() > MAX_PATH_SEGMENTS {
        set_register(
            state,
            index,
            FlowValue::Unknown(CalleeUnresolvedReason::PathLimit),
        );
    } else {
        set_known(
            state,
            index,
            ValueKind::SymbolicPath { basis, segments },
            evidence,
        );
    }
}

fn invalidate_all(state: &mut RegisterState, frame_size: usize, reason: CalleeUnresolvedReason) {
    for slot in state.iter_mut().take(frame_size) {
        *slot = FlowValue::Unknown(reason);
    }
}

fn invalidate_from(
    state: &mut RegisterState,
    start: u8,
    frame_size: usize,
    reason: CalleeUnresolvedReason,
) {
    for slot in state.iter_mut().take(frame_size).skip(usize::from(start)) {
        *slot = FlowValue::Unknown(reason);
    }
}

pub const DEFAULT_CAPTURE_MUTATION_BUDGET: usize = 100_000;

/// Analyze every prototype in structural order with conservative closure captures under a finite mutation budget.
#[must_use]
pub fn analyze_chunk_callees_with_mutation_budget(
    chunk: &luad_core::model::Chunk,
    budget: usize,
) -> ChunkCalleeAnalysis {
    let summary = crate::capture_mutation::CaptureMutationSummary::build(chunk, budget);
    let mut prototypes = Vec::new();
    let evidence = EvidenceBudget::new();
    analyze_proto_tree(
        &chunk.dialect,
        &chunk.main_proto,
        &main_captures(chunk, &summary),
        &summary,
        &evidence,
        &mut prototypes,
        None,
    );
    ChunkCalleeAnalysis {
        prototypes,
        stopped: evidence.stopped.get(),
    }
}

/// The global names one chunk loads and stores, found while its callees are analyzed.
#[derive(Default)]
pub(crate) struct GlobalFacts {
    pub(crate) stores: Vec<GlobalStoreFact>,
    /// The name each `GETGLOBAL` loads.
    pub(crate) lookups: BTreeMap<StableId, Arc<[u8]>>,
}

/// [`analyze_chunk_callees`], with the global facts that call relations need as well.
pub(crate) fn analyze_chunk_callees_and_globals(
    chunk: &luad_core::model::Chunk,
) -> (ChunkCalleeAnalysis, GlobalFacts) {
    let summary = crate::capture_mutation::CaptureMutationSummary::build(
        chunk,
        DEFAULT_CAPTURE_MUTATION_BUDGET,
    );
    let mut prototypes = Vec::new();
    let mut globals = GlobalFacts::default();
    let evidence = EvidenceBudget::new();
    analyze_proto_tree(
        &chunk.dialect,
        &chunk.main_proto,
        &main_captures(chunk, &summary),
        &summary,
        &evidence,
        &mut prototypes,
        Some(&mut globals),
    );
    globals
        .stores
        .sort_by(|left, right| left.store_id.cmp(&right.store_id));
    let callees = ChunkCalleeAnalysis {
        prototypes,
        stopped: evidence.stopped.get(),
    };
    (callees, globals)
}

/// Analyze every prototype in structural order with conservative closure captures.
#[must_use]
pub fn analyze_chunk_callees(chunk: &luad_core::model::Chunk) -> ChunkCalleeAnalysis {
    analyze_chunk_callees_with_mutation_budget(chunk, DEFAULT_CAPTURE_MUTATION_BUDGET)
}

/// Root initialization stores only; creating a closure does not execute its body.
/// The linker admits a bounded linear initialization before using this authority.
pub(crate) fn analyze_root_global_stores(
    chunk: &luad_core::model::Chunk,
) -> Result<Vec<GlobalStoreFact>, CalleeUnresolvedReason> {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    let proto = &chunk.main_proto;
    let instructions = value_view::lift(&chunk.dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    let summary = crate::capture_mutation::CaptureMutationSummary::build(
        chunk,
        DEFAULT_CAPTURE_MUTATION_BUDGET,
    );
    let closure_writes = ClosureWrites::new(&instructions, &cfg, |child, slot| {
        summary.assigns_slot(child, slot)
    });
    let key_loads = KeyLoads::new(&instructions, &cfg);
    let captures = Captures {
        upvalues: &main_captures(chunk, &summary),
        closure_writes: &closure_writes,
        key_loads: &key_loads,
        captured: IndexSet::default(),
        tables_within_reach: None,
        loses_stack_top: crate::call_frame::can_lose_stack_top(
            luad_dialect_lua51::is_lua51_profile(&chunk.dialect),
            &instructions,
            &cfg,
        ),
        limited: summary.exhausted,
        globals_are_an_upvalue: globals_are_an_upvalue(&chunk.dialect),
    };
    let frame_size = proto.maxstacksize as usize;
    let mut state = vec![FlowValue::Bottom; frame_size];
    let mut stores = Vec::new();
    let budget = EvidenceBudget::new();
    // Value transfer runs in PC order, without visiting lexical children or building a
    // separate interpreter. The strict linker has proved its roots linear. The
    // trusted-init admission accepts branchy roots, and keeps a closure value only
    // when all of its evidence lies in the storing block.
    for (step, instruction) in instructions.iter().enumerate() {
        if step >= MAX_TRANSFER_STEPS {
            return Err(CalleeUnresolvedReason::AnalysisLimit);
        }
        if is_closure_binding(instruction) {
            continue;
        }
        if instruction.mnemonic == "SETGLOBAL" {
            if let (Some(name), Some(source)) = (
                lua_string_operand(instruction),
                register_operand(instruction, 0),
            ) {
                let value = get_register(&state, source);
                if !budget.keep_store(value.evidence_len()) {
                    return Err(CalleeUnresolvedReason::AnalysisLimit);
                }
                stores.push(GlobalStoreFact {
                    name_raw: name.raw_bytes.clone(),
                    store_id: instruction.id.clone(),
                    value: initialization_store_value(value, instruction),
                });
            }
        }
        transfer(instruction, &mut state, &mut before, captures, frame_size);
        // Callee analysis need not retain the type of a non-callable overwrite.
        // Root export absence does: these two instructions prove non-closures.
        if matches!(instruction.mnemonic.as_str(), "LOADNIL" | "LOADBOOL") {
            for target in &instruction.writes {
                let (start, end) = match target {
                    EffectTarget::Register { index } => (*index, *index),
                    EffectTarget::RegisterRange { start, end } => (*start, *end),
                    _ => continue,
                };
                for register in start..=end {
                    set_known(
                        &mut state,
                        register,
                        ValueKind::NonClosure,
                        [instruction.id.clone()],
                    );
                }
            }
        }
    }
    Ok(stores)
}

fn collect_global_facts(
    proto: &luad_core::model::Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    dataflow: &DataflowResult,
    captures: Captures<CaptureValue>,
    budget: &EvidenceBudget,
    globals: &mut GlobalFacts,
) {
    for instruction in instructions {
        let loads_global = match (instruction.mnemonic.as_str(), instruction.operands.get(1)) {
            ("GETGLOBAL", _) => true,
            ("GETTABUP", Some(TypedOperand::Upvalue { index, .. })) => {
                is_globals(&captured_value(captures, *index))
            }
            _ => false,
        };
        if loads_global {
            if let Some(name) = lua_string_operand(instruction) {
                globals
                    .lookups
                    .insert(instruction.id.clone(), name.raw_bytes.clone());
            }
        }
    }
    if dataflow.exhausted {
        let reachable = cfg.blocks.iter().filter(|block| block.is_reachable);
        globals.stores.extend(
            reachable
                .flat_map(|block| &block.instruction_pcs)
                .filter_map(|&pc| instructions.get(pc))
                .filter_map(|instruction| {
                    // Without the registers, a store through one is not known to be of a global.
                    global_store(instruction, &[], captures).map(|(name, _)| GlobalStoreFact {
                        name_raw: name,
                        store_id: instruction.id.clone(),
                        value: GlobalStoreValue::Unknown {
                            reason: CalleeUnresolvedReason::AnalysisLimit,
                        },
                    })
                }),
        );
    } else {
        collect_reachable_global_stores(
            proto,
            instructions,
            cfg,
            &dataflow.in_states,
            captures,
            budget,
            globals,
        );
    }
}

fn collect_reachable_global_stores(
    proto: &luad_core::model::Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    in_states: &[RegisterState],
    captures: Captures<CaptureValue>,
    budget: &EvidenceBudget,
    GlobalFacts { stores, lookups }: &mut GlobalFacts,
) {
    // Reused by `transfer`.
    let mut before = RegisterState::new();
    for block in cfg.blocks.iter().filter(|block| block.is_reachable) {
        let mut state = in_states[block.index].clone();
        for &pc in &block.instruction_pcs {
            let Some(instruction) = instructions.get(pc) else {
                continue;
            };
            if let Some(name) = global_loaded_through_register(instruction, &state, captures) {
                lookups.insert(instruction.id.clone(), name);
            }
            if let Some((name, value)) = global_store(instruction, &state, captures) {
                let value = if budget.keep_store(value.evidence_len()) {
                    global_store_value(value, instruction)
                } else {
                    GlobalStoreValue::Unknown {
                        reason: CalleeUnresolvedReason::AnalysisLimit,
                    }
                };
                stores.push(GlobalStoreFact {
                    name_raw: name,
                    store_id: instruction.id.clone(),
                    value,
                });
            }
            transfer(
                instruction,
                &mut state,
                &mut before,
                captures,
                proto.maxstacksize as usize,
            );
        }
    }
}

/// The name and value of a global that this instruction assigns to.
fn global_store(
    instruction: &SemanticInstruction,
    state: &[FlowValue],
    captures: Captures<CaptureValue>,
) -> Option<(Arc<[u8]>, FlowValue)> {
    let (table, name, value) = match (instruction.mnemonic.as_str(), &instruction.operands[..]) {
        ("SETGLOBAL", [TypedOperand::Register { index }, ..]) => {
            let name = lua_string_operand(instruction)?.raw_bytes.clone();
            return Some((name, get_register(state, *index)));
        }
        ("SETTABUP", [TypedOperand::Upvalue { index, .. }, name, value]) => {
            (captured_value(captures, *index), name, value)
        }
        ("SETTABLE", [TypedOperand::Register { index }, name, value]) => {
            (get_register(state, *index), name, value)
        }
        _ => return None,
    };
    if !is_globals(&table) {
        return None;
    }
    let name = match name {
        TypedOperand::Constant { value, .. } => lua_string(value)?.raw_bytes.clone(),
        TypedOperand::Register { index } => match get_register(state, *index) {
            FlowValue::Known(known) => match &known.kind {
                ValueKind::LiteralString(text) => unescape(text)?.into(),
                _ => return None,
            },
            _ => return None,
        },
        _ => return None,
    };
    let value = match value {
        TypedOperand::Register { index } => get_register(state, *index),
        _ => FlowValue::known(KnownValue {
            kind: ValueKind::NonClosure,
            evidence: [instruction.id.clone()].into_iter().collect(),
        }),
    };
    Some((name, value))
}

/// The bytes that `escape_bytes` wrote as `text`.
fn unescape(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.bytes();
    while let Some(byte) = rest.next() {
        bytes.push(match byte {
            b'\\' => match rest.next()? {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'x' => {
                    let mut digit = || char::from(rest.next()?).to_digit(16);
                    u8::try_from(digit()? * 16 + digit()?).ok()?
                }
                other => other,
            },
            other => other,
        });
    }
    Some(bytes)
}

/// The name of a global that this instruction reads from the table of globals in a register.
fn global_loaded_through_register(
    instruction: &SemanticInstruction,
    state: &[FlowValue],
    captures: Captures<CaptureValue>,
) -> Option<Arc<[u8]>> {
    let ("GETTABLE" | "SELF", [_, TypedOperand::Register { index }, key]) =
        (instruction.mnemonic.as_str(), &instruction.operands[..])
    else {
        return None;
    };
    if !is_globals(&get_register(state, *index)) {
        return None;
    }
    let loaded = captures.key_loads.at(instruction.pc);
    match (key, loaded) {
        (TypedOperand::Constant { value, .. }, _) | (_, Some((value, _))) => {
            Some(lua_string(value)?.raw_bytes.clone())
        }
        _ => None,
    }
}

fn initialization_store_value(value: FlowValue, store: &SemanticInstruction) -> GlobalStoreValue {
    // A symbolic lookup labels a value; it does not prove that value is a
    // non-closure. A final opaque assignment must not prove export absence.
    if matches!(
        &value,
        FlowValue::Known(known)
            if matches!(
                known.kind,
                ValueKind::LookupLabel { .. } | ValueKind::SymbolicPath { .. }
            )
    ) {
        return GlobalStoreValue::Unknown {
            reason: CalleeUnresolvedReason::UnsupportedValue,
        };
    }
    global_store_value(value, store)
}

fn global_store_value(value: FlowValue, store: &SemanticInstruction) -> GlobalStoreValue {
    match value.into_unshared() {
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::Closure(prototype),
            mut evidence,
        }) => {
            evidence.insert(store.id.clone());
            GlobalStoreValue::Closure {
                prototype,
                evidence: evidence.into_iter().collect(),
            }
        }
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::Empty,
            ..
        }) => GlobalStoreValue::Unknown {
            reason: CalleeUnresolvedReason::Overwritten,
        },
        UnsharedValue::Known(KnownValue { mut evidence, .. }) => {
            evidence.insert(store.id.clone());
            GlobalStoreValue::NonClosure {
                evidence: evidence.into_iter().collect(),
            }
        }
        UnsharedValue::Unknown(reason) => GlobalStoreValue::Unknown { reason },
        UnsharedValue::Bottom => GlobalStoreValue::Unknown {
            reason: CalleeUnresolvedReason::MissingDefinition,
        },
    }
}

fn analyze_proto_tree(
    dialect: &str,
    proto: &luad_core::model::Prototype,
    captures: &CaptureEnvironment,
    summary: &crate::capture_mutation::CaptureMutationSummary,
    budget: &EvidenceBudget,
    results: &mut Vec<CalleeAnalysis>,
    mut globals: Option<&mut GlobalFacts>,
) {
    let instructions = value_view::lift(dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    let closure_writes = ClosureWrites::new(&instructions, &cfg, |child, slot| {
        summary.assigns_slot(child, slot)
    });
    let key_loads = KeyLoads::new(&instructions, &cfg);
    let captures = Captures {
        upvalues: captures,
        closure_writes: &closure_writes,
        key_loads: &key_loads,
        captured: IndexSet::default(),
        tables_within_reach: None,
        loses_stack_top: crate::call_frame::can_lose_stack_top(
            luad_dialect_lua51::is_lua51_profile(dialect),
            &instructions,
            &cfg,
        ),
        limited: summary.exhausted,
        globals_are_an_upvalue: globals_are_an_upvalue(dialect),
    };
    let dataflow = run_dataflow(
        entry_state(dialect, proto),
        &instructions,
        &cfg,
        captures,
        &budget.work,
    );
    if summary.exhausted || dataflow.exhausted {
        budget.stopped.set(true);
    }
    let analysis = if summary.exhausted || dataflow.exhausted {
        CalleeAnalysis {
            proto_id: proto.id.clone(),
            calls: enumerate_with_reason(
                &proto.path,
                &instructions,
                CalleeUnresolvedReason::AnalysisLimit,
            ),
        }
    } else {
        CalleeAnalysis {
            proto_id: proto.id.clone(),
            calls: collect_final_calls(
                &proto.path,
                &instructions,
                &cfg,
                &dataflow.in_states,
                captures,
                proto.maxstacksize as usize,
                budget,
            ),
        }
    };
    results.push(analysis);
    if let Some(globals) = globals.as_deref_mut() {
        collect_global_facts(
            proto,
            &instructions,
            &cfg,
            &dataflow,
            captures,
            budget,
            globals,
        );
    }

    let child_captures =
        derive_child_captures(proto, &instructions, &cfg, &dataflow, captures, budget);
    // Without the registers of this function, nothing is known of what its children capture.
    let missing_capture = if dataflow.exhausted {
        CalleeUnresolvedReason::AnalysisLimit
    } else {
        CalleeUnresolvedReason::AmbiguousCapture
    };
    // Freed before going deeper, so nesting does not hold one function's registers per level.
    drop((instructions, cfg, dataflow));
    for (index, child) in proto.protos.iter().enumerate() {
        let mut environment = child_captures
            .get(&index)
            .cloned()
            .unwrap_or_else(|| unknown_capture_environment(child, missing_capture));
        if globals_are_an_upvalue(dialect) {
            name_globals(child, summary, &mut environment);
        }
        analyze_proto_tree(
            dialect,
            child,
            &environment,
            summary,
            budget,
            results,
            globals.as_deref_mut(),
        );
    }
}

fn derive_child_captures(
    proto: &luad_core::model::Prototype,
    instructions: &[SemanticInstruction],
    cfg: &ControlFlowGraph,
    dataflow: &DataflowResult,
    parent_captures: Captures<CaptureValue>,
    budget: &EvidenceBudget,
) -> BTreeMap<usize, CaptureEnvironment> {
    if dataflow.exhausted {
        return BTreeMap::new();
    }
    let mut environments: BTreeMap<usize, BTreeMap<u8, MergeTree<CaptureValue>>> = BTreeMap::new();
    let later_writes = LaterWrites::new(instructions, cfg, parent_captures.closure_writes);
    let mut cursor = StateCursor::new(
        cfg,
        &dataflow.in_states,
        instructions,
        parent_captures,
        proto.maxstacksize as usize,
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
    let shared = SharedVariables {
        proto,
        instructions,
        cfg,
        dataflow,
        parent_captures,
    }
    .values_written_later(&closures, &later_writes);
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
        let closure_dest = register_operand(closure, 0);
        let derivation = CaptureDerivation {
            closure,
            closure_dest,
            state,
            shared: &shared,
            parent_captures,
        };
        let candidate = environments.entry(child_index).or_default();

        let mut captured = captured_variables(instructions, pc);
        for slot in 0..child.upvalues.len().min(MAX_UPVALUES) {
            let limited = CaptureValue::Unknown {
                reason: CalleeUnresolvedReason::AnalysisLimit,
            };
            let captured = captured.next();
            let value = if budget.is_used_up() {
                limited
            } else {
                let value = captured.map_or(
                    CaptureValue::Unknown {
                        reason: CalleeUnresolvedReason::AmbiguousCapture,
                    },
                    |captured| captured_by_closure(&captured, &derivation),
                );
                if budget.keep(value.evidence_len()) {
                    value
                } else {
                    limited
                }
            };
            let captured = candidate.entry(slot as u8).or_default();
            // From the second closure of one prototype on, each value is compared with another.
            let is_joined = !captured.is_empty();
            let compared = value.text_len() / TEXT_COMPARED_PER_EVIDENCE;
            let fits = !is_joined || budget.keep(compared.div_ceil(COMPARED_PER_WORK));
            let value = if fits {
                value
            } else {
                CaptureValue::Unknown {
                    reason: CalleeUnresolvedReason::AnalysisLimit,
                }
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

/// Replays blocks up to chosen instructions, going on from the last one where it can.
struct StateCursor<'a> {
    cfg: &'a ControlFlowGraph,
    in_states: &'a [RegisterState],
    instructions: &'a [SemanticInstruction],
    captures: Captures<'a, CaptureValue>,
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
        captures: Captures<'a, CaptureValue>,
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

/// A function whose local variables are shared with the closures it makes.
struct SharedVariables<'a> {
    proto: &'a luad_core::model::Prototype,
    instructions: &'a [SemanticInstruction],
    cfg: &'a ControlFlowGraph,
    dataflow: &'a DataflowResult,
    parent_captures: Captures<'a, CaptureValue>,
}

impl SharedVariables<'_> {
    /// For each closure and captured register that the function writes at or after the
    /// `CLOSURE`, the value it writes. Unknown where several instructions write one.
    fn values_written_later(
        &self,
        closures: &BTreeMap<usize, (usize, usize)>,
        later_writes: &LaterWrites,
    ) -> BTreeMap<(usize, u8), FlowValue> {
        let mut own = BTreeSet::new();
        let mut wanted = BTreeSet::new();
        for &pc in closures.keys() {
            let closure_dest = register_operand(&self.instructions[pc], 0);
            for captured in captured_variables(self.instructions, pc) {
                let EffectTarget::Register { index } = captured.variable else {
                    continue;
                };
                if self
                    .parent_captures
                    .closure_writes
                    .may_write_captured(pc, *index)
                {
                    continue;
                }
                if Some(*index) == closure_dest {
                    own.insert((pc, *index));
                }
                if later_writes.may_write_register(pc, *index) {
                    wanted.insert((pc, *index));
                }
            }
        }
        let writers = later_writers(
            self.instructions,
            self.cfg,
            self.parent_captures.closure_writes,
            &wanted,
        );

        let single = writers
            .iter()
            .filter_map(|(&(_, register), writers)| match writers {
                Writers::One(pc) => Some((*pc, register)),
                _ => None,
            });
        let mut written: BTreeMap<_, _> = own
            .iter()
            .copied()
            .chain(single)
            .map(|write| (write, FlowValue::Bottom))
            .collect();
        let mut cursor = StateCursor::new(
            self.cfg,
            &self.dataflow.in_states,
            self.instructions,
            self.parent_captures,
            self.proto.maxstacksize as usize,
        );
        let places = self
            .cfg
            .blocks
            .iter()
            .filter(|block| block.is_reachable)
            .flat_map(|block| {
                let pcs = block.instruction_pcs.iter().enumerate();
                pcs.map(|(position, &pc)| (pc, (block.index, position)))
            })
            .collect::<BTreeMap<_, _>>();
        let mutable = FlowValue::Unknown(CalleeUnresolvedReason::MutableCapture);
        for (&(pc, register), value) in &mut written {
            *value = places.get(&pc).map_or(mutable.clone(), |&(block, at)| {
                get_register(cursor.before(block, at + 1), register)
            });
        }

        own.union(&wanted)
            .map(|&(closure, register)| {
                let first = written
                    .get(&(closure, register))
                    .filter(|_| own.contains(&(closure, register)))
                    .unwrap_or(&FlowValue::Bottom);
                let later = match writers.get(&(closure, register)) {
                    Some(Writers::One(pc)) => &written[&(*pc, register)],
                    Some(Writers::Several) => &mutable,
                    // A `CLOSURE` in no block has no answer, though it may be written to.
                    None if wanted.contains(&(closure, register)) => &mutable,
                    Some(Writers::None) | None => &FlowValue::Bottom,
                };
                ((closure, register), meet_value(first, later))
            })
            .collect()
    }
}

struct CaptureDerivation<'a> {
    closure: &'a SemanticInstruction,
    closure_dest: Option<u8>,
    state: &'a RegisterState,
    shared: &'a BTreeMap<(usize, u8), FlowValue>,
    parent_captures: Captures<'a, CaptureValue>,
}

fn captured_by_closure(captured: &Captured<'_>, context: &CaptureDerivation<'_>) -> CaptureValue {
    let mut value = match captured.variable {
        EffectTarget::Register { index } => {
            let mutable = CalleeUnresolvedReason::MutableCapture;
            if context
                .parent_captures
                .closure_writes
                .may_write_captured(context.closure.pc, *index)
            {
                CaptureValue::Unknown { reason: mutable }
            } else {
                // The closure cannot run before it is stored, so where it goes into the
                // variable itself, it never sees what was there before.
                let first = if Some(*index) == context.closure_dest {
                    FlowValue::Bottom
                } else {
                    get_register(context.state, *index)
                };
                match context.shared.get(&(context.closure.pc, *index)) {
                    None => capture_from_flow(first),
                    Some(later) => match meet_value(&first, later) {
                        FlowValue::Unknown(reason) if !reason.is_limit() => {
                            CaptureValue::Unknown { reason: mutable }
                        }
                        value => capture_from_flow(value),
                    },
                }
            }
        }
        // Assignments to it, also those in this function and in the functions inside it, were
        // seen where the variable was captured first.
        EffectTarget::Upvalue { index, .. } => context
            .parent_captures
            .upvalues
            .get(index)
            .cloned()
            .unwrap_or(CaptureValue::Unknown {
                reason: CalleeUnresolvedReason::AmbiguousCapture,
            }),
        _ => CaptureValue::Unknown {
            reason: CalleeUnresolvedReason::AmbiguousCapture,
        },
    };
    add_capture_evidence(&mut value, &context.closure.id);
    if let Some(binding) = captured.binding {
        add_capture_evidence(&mut value, binding);
    }
    value
}

fn capture_from_flow(value: FlowValue) -> CaptureValue {
    match value.into_unshared() {
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::LookupLabel { lookup_kind, key },
            evidence,
        }) => CaptureValue::LookupLabel {
            lookup_kind,
            key,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::SymbolicPath { basis, segments },
            evidence,
        }) => CaptureValue::SymbolicPath {
            basis,
            segments,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::LiteralString(value),
            evidence,
        }) => CaptureValue::LiteralString {
            value,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::Closure(prototype),
            evidence,
        }) => CaptureValue::Closure {
            prototype,
            evidence: evidence.into_iter().collect(),
        },
        UnsharedValue::Known(KnownValue {
            kind: ValueKind::NonClosure | ValueKind::Empty,
            ..
        }) => CaptureValue::Unknown {
            reason: CalleeUnresolvedReason::UnsupportedValue,
        },
        UnsharedValue::Unknown(reason) => CaptureValue::Unknown { reason },
        UnsharedValue::Bottom => CaptureValue::Unknown {
            reason: CalleeUnresolvedReason::MissingDefinition,
        },
    }
}

fn join_capture(left: &CaptureValue, right: &CaptureValue) -> CaptureValue {
    match (left, right) {
        (
            CaptureValue::LookupLabel {
                lookup_kind: left_kind,
                key: left_key,
                evidence: left_evidence,
            },
            CaptureValue::LookupLabel {
                lookup_kind: right_kind,
                key: right_key,
                evidence: right_evidence,
            },
        ) if left_kind == right_kind && keys_join(left_key, right_key) => {
            CaptureValue::LookupLabel {
                lookup_kind: *left_kind,
                key: left_key.clone(),
                evidence: union_evidence(left_evidence, right_evidence),
            }
        }
        (
            CaptureValue::SymbolicPath {
                basis: left_basis,
                segments: left_segments,
                evidence: left_evidence,
            },
            CaptureValue::SymbolicPath {
                basis: right_basis,
                segments: right_segments,
                evidence: right_evidence,
            },
        ) if left_basis == right_basis && left_segments == right_segments => {
            CaptureValue::SymbolicPath {
                basis: *left_basis,
                segments: left_segments.clone(),
                evidence: union_evidence(left_evidence, right_evidence),
            }
        }
        (
            CaptureValue::LiteralString {
                value: left_value,
                evidence: left_evidence,
            },
            CaptureValue::LiteralString {
                value: right_value,
                evidence: right_evidence,
            },
        ) if left_value == right_value => CaptureValue::LiteralString {
            value: left_value.clone(),
            evidence: union_evidence(left_evidence, right_evidence),
        },
        (
            CaptureValue::Closure {
                prototype: left_proto,
                evidence: left_evidence,
            },
            CaptureValue::Closure {
                prototype: right_proto,
                evidence: right_evidence,
            },
        ) if left_proto == right_proto => CaptureValue::Closure {
            prototype: left_proto.clone(),
            evidence: union_evidence(left_evidence, right_evidence),
        },
        (CaptureValue::Unknown { reason: left }, CaptureValue::Unknown { reason: right })
            if left == right =>
        {
            CaptureValue::Unknown { reason: *left }
        }
        _ => CaptureValue::Unknown {
            reason: capture_limit(left)
                .max(capture_limit(right))
                .unwrap_or(CalleeUnresolvedReason::AmbiguousCapture),
        },
    }
}

fn capture_limit(value: &CaptureValue) -> Option<CalleeUnresolvedReason> {
    match value {
        CaptureValue::Unknown { reason } if reason.is_limit() => Some(*reason),
        _ => None,
    }
}

fn union_evidence(left: &[StableId], right: &[StableId]) -> Vec<StableId> {
    left.iter()
        .chain(right)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn add_capture_evidence(value: &mut CaptureValue, id: &StableId) {
    let evidence = match value {
        // How the table of globals got here says nothing: every function has it.
        CaptureValue::SymbolicPath { segments, .. } if segments.is_empty() => None,
        CaptureValue::LookupLabel { evidence, .. }
        | CaptureValue::SymbolicPath { evidence, .. }
        | CaptureValue::LiteralString { evidence, .. }
        | CaptureValue::Closure { evidence, .. } => Some(evidence),
        CaptureValue::Unknown { .. } => None,
    };
    if let Some(evidence) = evidence {
        evidence.push(id.clone());
        evidence.sort();
        evidence.dedup();
    }
}

fn unknown_capture_environment(
    proto: &luad_core::model::Prototype,
    reason: CalleeUnresolvedReason,
) -> CaptureEnvironment {
    (0..proto.upvalues.len().min(MAX_UPVALUES))
        .map(|index| (index as u8, CaptureValue::Unknown { reason }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_basis_participates_in_equality() {
        let evidence = BTreeSet::new();
        let global = FlowValue::known(KnownValue {
            kind: ValueKind::SymbolicPath {
                basis: SymbolicPathBasis::GlobalLabel,
                segments: vec!["luci".into()],
            },
            evidence: evidence.clone(),
        });
        let module = FlowValue::known(KnownValue {
            kind: ValueKind::SymbolicPath {
                basis: SymbolicPathBasis::ModuleLabel,
                segments: vec!["luci".into()],
            },
            evidence,
        });
        assert_eq!(
            meet_value(&global, &module),
            FlowValue::Unknown(CalleeUnresolvedReason::ControlFlowConflict)
        );
    }

    #[test]
    fn equal_join_unions_evidence_deterministically() {
        let kind = ValueKind::LiteralString("x".into());
        let left = FlowValue::known(KnownValue {
            kind: kind.clone(),
            evidence: [StableId::instruction(ProtoPath::root(), 9)]
                .into_iter()
                .collect(),
        });
        let right = FlowValue::known(KnownValue {
            kind,
            evidence: [StableId::instruction(ProtoPath::root(), 2)]
                .into_iter()
                .collect(),
        });
        let FlowValue::Known(joined) = meet_value(&left, &right) else {
            panic!("equal values must survive the join")
        };
        assert_eq!(
            joined.evidence.iter().cloned().collect::<Vec<_>>(),
            vec![
                StableId::instruction(ProtoPath::root(), 2),
                StableId::instruction(ProtoPath::root(), 9)
            ]
        );
    }

    #[test]
    fn resolution_is_a_tagged_union() {
        let unresolved = CalleeResolution::Unresolved {
            reason: CalleeUnresolvedReason::DynamicKey,
        };
        assert!(matches!(
            unresolved,
            CalleeResolution::Unresolved {
                reason: CalleeUnresolvedReason::DynamicKey
            }
        ));
    }

    #[test]
    fn lookup_label_joins_equal_keys_and_rejects_conflicts() {
        let key = luad_core::model::ConstantValue::ShortString(
            luad_core::model::LuaString::from_bytes(b"execute"),
        );
        let left = FlowValue::known(KnownValue {
            kind: ValueKind::LookupLabel {
                lookup_kind: CalleeLookupKind::Gettable,
                key: key.clone(),
            },
            evidence: [StableId::instruction(ProtoPath::root(), 2)]
                .into_iter()
                .collect(),
        });
        let right = FlowValue::known(KnownValue {
            kind: ValueKind::LookupLabel {
                lookup_kind: CalleeLookupKind::Gettable,
                key,
            },
            evidence: [StableId::instruction(ProtoPath::root(), 4)]
                .into_iter()
                .collect(),
        });
        let FlowValue::Known(joined) = meet_value(&left, &right) else {
            panic!("equal lookup labels must survive join");
        };
        assert_eq!(
            joined.evidence.iter().cloned().collect::<Vec<_>>(),
            vec![
                StableId::instruction(ProtoPath::root(), 2),
                StableId::instruction(ProtoPath::root(), 4)
            ]
        );
    }

    #[test]
    fn a_nan_key_never_joins_even_with_itself() {
        let value = FlowValue::known(KnownValue {
            kind: ValueKind::LookupLabel {
                lookup_kind: CalleeLookupKind::Gettable,
                key: luad_core::model::ConstantValue::Float {
                    val: f64::NAN,
                    raw_hex: "000000000000f87f".to_string(),
                    is_nan: true,
                    is_inf: false,
                },
            },
            evidence: [StableId::instruction(ProtoPath::root(), 2)]
                .into_iter()
                .collect(),
        });
        assert!(!matches!(meet_value(&value, &value), FlowValue::Known(_)));
        assert!(!matches!(
            meet_value(&value, &value.clone()),
            FlowValue::Known(_)
        ));
    }
}
