//! Calls by name, each with a readable description of its arguments.
//!
//! No resolution rule lives here. Names come from the callee analysis and argument values
//! from the origin analysis; this module selects calls and joins the two into one line.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;

use luad_core::model::{Chunk, ConstantValue, LuaString, Prototype};
use luad_core::scalar::render_byte_string_full;
use luad_core::{EffectTarget, ProtoPath, SemanticInstruction, StableId, TypedOperand};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::call_frame::{can_lose_stack_top, changed_in_place, runs_functions_from};
use crate::closure_writes::ClosureWrites;
use crate::origins::{has_unsettled_argument, text_cost, unknown};
use crate::value_view::{self, is_closure_binding};
use crate::{
    analyze_chunk_callees, CallArgumentWindow, CallOriginFact, CalleeResolution,
    CalleeUnresolvedReason, ControlFlowGraph, LoopKind, OriginExpression, OriginExpressionKind,
    OriginLiteral, OriginUnknownReason, SymbolicPathBasis,
};

/// Longest description in bytes. A cut description ends in `…`.
const MAX_EXPRESSION: usize = 2_000;
/// Longest name in bytes that calls can be selected by.
pub const MAX_CALL_NAME: usize = 1_000;
/// Values looked at for one description. Those of a choice that turn out the same don't count
/// towards its length.
const MAX_VALUES: usize = 8_000;
/// The same as [`MAX_EXPRESSION`] for a description that is only compared with others.
const MAX_COMPARED_EXPRESSION: usize = 8_000;
/// Marks in a description made for comparing. Text from a file can't hold them, because control
/// characters in it are escaped.
pub(crate) const CHOICE_START: char = '\u{1}';
pub(crate) const CHOICE_NEXT: char = '\u{2}';
pub(crate) const CHOICE_END: char = '\u{3}';
/// Something that is not known.
pub(crate) const UNKNOWN: char = '\u{4}';
/// Before and after a part that is compared but not shown.
pub(crate) const HIDDEN: char = '\u{5}';
/// How deeply results of other calls are described inside an argument.
const MAX_NESTING: usize = 12;
/// Text in the arguments listed for one file, in units of `text_cost`: about 16 MB.
const MAX_LISTED_TEXT: usize = 500_000;

/// How a call relates to the requested names.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum CallNameMatch {
    /// The function called is read from this name.
    Name,
    /// The name is one of several that a branch chooses between.
    OneOf,
    /// Only the last part of the name is known, as in `x.exec(...)` or `x:exec(...)`.
    LastPart,
    /// A function read from this name is an argument, as in `pcall(os.execute, ...)`.
    Argument,
    /// The function called has no known name, so it could be a requested one.
    Unnamed,
}

/// One listed call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ListedCall {
    pub call_id: StableId,
    pub caller_proto: ProtoPath,
    pub pc: usize,
    /// Position of the call instruction in the file.
    pub byte_offset: usize,
    pub call_kind: String,
    /// Absent when no name was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched: Option<CallNameMatch>,
    /// A bounded description of the call. It resembles Lua but is not recovered source.
    pub expression: String,
    /// Whether every argument is a constant.
    pub constant_arguments: bool,
    pub callee: CalleeResolution,
    pub argument_window: CallArgumentWindow,
}

/// Calls of one chunk selected by name.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CallListing {
    pub calls: Vec<ListedCall>,
    /// Every call instruction in the chunk, listed or not.
    pub call_sites: usize,
    /// Calls whose function has no known name, by what is known instead, such as `parameter`
    /// or `call-result`. Any of them could be a call to a requested name.
    pub unnamed: BTreeMap<String, usize>,
    /// Calls whose function or an argument is, or may be, unknown because of an analysis limit.
    /// Any of them could be a call to a requested name.
    pub limited: usize,
}

/// Whether `path` is `name`, or ends in it after a dot.
fn names(path: &str, name: &str) -> bool {
    path.strip_suffix(name)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

fn last_part(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

struct Call<'a> {
    callee: &'a CalleeResolution,
    /// The called value, for calls that `callee` does not fully name.
    origin: Option<&'a OriginExpression>,
    window: &'a CallArgumentWindow,
    /// What supplies the arguments after the fixed ones.
    tail: Option<&'a Tail>,
    /// Whether the function was looked up on its first argument, as in `x:f()`.
    is_method: bool,
}

/// The instruction whose results fill the end of an argument list.
struct Tail {
    producer: StableId,
    /// How many arguments come before those results.
    fixed: usize,
}

/// What the order of instructions says about calls.
#[derive(Default)]
struct Shapes {
    /// By call, for calls that take "all remaining values".
    tails: HashMap<StableId, Tail>,
    /// Instructions whose open results are used whole by the next instruction.
    whole: HashSet<StableId>,
    /// Calls written `x:f()`: one lookup supplied both the function and its first argument.
    methods: HashSet<StableId>,
}

/// A method lookup whose two results are still in place.
struct Lookup {
    register: u8,
    pc: usize,
    /// The last instruction that jumps to somewhere after the lookup.
    last_source: usize,
}

/// The lowest register an instruction can change.
fn lowest_write(instruction: &SemanticInstruction) -> Option<u8> {
    let written = instruction.writes.iter().filter_map(|write| match write {
        EffectTarget::Register { index } => Some(*index),
        EffectTarget::RegisterRange { start, .. } | EffectTarget::RegisterRangeToTop { start } => {
            Some(*start)
        }
        _ => None,
    });
    let changed = changed_in_place(instruction).map(|(start, _)| start);
    let clobbered = runs_functions_from(instruction);
    written.chain(changed).chain(clobbered).min()
}

/// The first and last instruction that can continue at each position other than from the
/// one before it.
fn jump_sources(cfg: &ControlFlowGraph, instructions: usize) -> Vec<Option<(usize, usize)>> {
    let mut sources: Vec<Option<(usize, usize)>> = vec![None; instructions];
    for block in &cfg.blocks {
        let Some(&pc) = block.instruction_pcs.last() else {
            continue;
        };
        for edge in &block.successors {
            let target = cfg.blocks[edge.to_block].instruction_pcs.first();
            let target = target.filter(|&&target| target != pc + 1);
            if let Some(found) = target.and_then(|&target| sources.get_mut(target)) {
                let (first, last) = found.unwrap_or((pc, pc));
                *found = Some((first.min(pc), last.max(pc)));
            }
        }
    }
    sources
}

fn register(instruction: &SemanticInstruction) -> Option<u8> {
    match instruction.operands.first()? {
        TypedOperand::Register { index } => Some(*index),
        _ => None,
    }
}

/// Whether the count at this place among the counts of an instruction means "all there are".
fn is_open(instruction: &SemanticInstruction, place: usize) -> bool {
    let mut counts = instruction.operands.iter().filter_map(|operand| {
        let TypedOperand::Count { is_variable, .. } = operand else {
            return None;
        };
        Some(*is_variable)
    });
    counts.nth(place) == Some(true)
}

fn find_shapes(dialect: &str, proto: &Prototype, shapes: &mut Shapes) {
    let instructions = value_view::lift(dialect, proto);
    let cfg = ControlFlowGraph::build(proto, &instructions);
    let closure_writes = ClosureWrites::new(&instructions, &cfg, |_, _| true);
    let is_lua51 = luad_dialect_lua51::is_lua51_profile(dialect);
    let keeps_registers = !can_lose_stack_top(is_lua51, &instructions, &cfg);
    let sources = jump_sources(&cfg, instructions.len());
    let mut lookups: Vec<Lookup> = Vec::new();
    for (pc, instruction) in instructions.iter().enumerate() {
        if let Some((first, last)) = sources[pc] {
            // A jump from before the lookup would arrive without it.
            lookups.retain(|lookup| lookup.pc < first);
            for lookup in &mut lookups {
                lookup.last_source = lookup.last_source.max(last);
            }
        }
        if is_closure_binding(instruction) {
            continue;
        }
        let is_call = matches!(instruction.mnemonic.as_str(), "CALL" | "TAILCALL");
        let base = register(instruction);
        let is_method = is_call
            && keeps_registers
            && lookups
                .iter()
                .any(|lookup| Some(lookup.register) == base && lookup.last_source < pc);
        if is_method {
            shapes.methods.insert(instruction.id.clone());
        }

        // Stock Lua loads an open result list only if the next instruction uses it.
        let takes_open = is_open(instruction, 0) && (is_call || instruction.mnemonic == "SETLIST");
        let producer = pc.checked_sub(1).filter(|_| sources[pc].is_none());
        let producer = producer
            .map(|at| &instructions[at])
            .filter(|producer| !is_closure_binding(producer));
        if let Some(producer) = producer {
            let gives_open = match producer.mnemonic.as_str() {
                "CALL" => is_open(producer, 1),
                "VARARG" => is_open(producer, 0),
                _ => false,
            };
            let fixed = register(producer)
                .zip(base)
                .and_then(|(first, base)| first.checked_sub(base)?.checked_sub(1));
            if let (true, true, Some(fixed)) = (takes_open, gives_open, fixed) {
                shapes.whole.insert(producer.id.clone());
                if is_call {
                    let tail = Tail {
                        producer: producer.id.clone(),
                        fixed: usize::from(fixed),
                    };
                    shapes.tails.insert(instruction.id.clone(), tail);
                }
            }
        }

        if runs_functions_from(instruction).is_some() {
            let changed = closure_writes.registers_changed_by(pc);
            lookups.retain(|lookup| {
                let both = [lookup.register, lookup.register.saturating_add(1)];
                !both.iter().any(|register| changed.contains(*register))
            });
        }
        if let Some(lowest) = lowest_write(instruction) {
            lookups.retain(|lookup| lookup.register.saturating_add(1) < lowest);
        }
        if let ("SELF", Some(base)) = (instruction.mnemonic.as_str(), base) {
            lookups.push(Lookup {
                register: base,
                pc,
                last_source: pc,
            });
        }
    }
    for child in &proto.protos {
        find_shapes(dialect, child, shapes);
    }
}

type Calls<'a> = HashMap<&'a StableId, Call<'a>>;

fn arguments(window: &CallArgumentWindow) -> impl Iterator<Item = &OriginExpression> {
    let (CallArgumentWindow::Fixed { arguments } | CallArgumentWindow::Open { arguments, .. }) =
        window;
    arguments.iter().map(|argument| &argument.origin)
}

/// `window` with every long text left out once `left` is used up. Many calls can share one long
/// string, and each is printed with all of it. Also returns whether any was left out.
fn bounded_window(window: &CallArgumentWindow, left: &mut usize) -> (CallArgumentWindow, bool) {
    let text = arguments(window).map(text_cost).sum();
    if let Some(rest) = left.checked_sub(text) {
        *left = rest;
        return (window.clone(), false);
    }
    *left = 0;
    let mut window = window.clone();
    let (CallArgumentWindow::Fixed { arguments } | CallArgumentWindow::Open { arguments, .. }) =
        &mut window;
    for argument in arguments {
        if text_cost(&argument.origin) > 0 {
            argument.origin = unknown(OriginUnknownReason::AnalysisLimit, []);
        }
    }
    (window, true)
}

/// The dotted names, such as `luci.sys.exec`, of the values an expression can have.
struct ValueNames {
    found: Vec<String>,
    /// Whether every value has a name.
    complete: bool,
}

fn value_names(expression: &OriginExpression, calls: &Calls<'_>) -> ValueNames {
    let named = |name: String| ValueNames {
        found: vec![name],
        complete: true,
    };
    match &expression.kind {
        OriginExpressionKind::Global { name } => named(dotted(&[&name.display])),
        OriginExpressionKind::Field {
            base,
            key: OriginLiteral::String { value },
            ..
        } => {
            let mut names = value_names(base, calls);
            for name in &mut names.found {
                *name = dotted(&[name.as_str(), &value.display]);
            }
            names
        }
        OriginExpressionKind::Alternatives { options } => {
            let options: Vec<_> = options.iter().map(|o| value_names(o, calls)).collect();
            ValueNames {
                complete: options.iter().all(|names| names.complete),
                found: options.into_iter().flat_map(|names| names.found).collect(),
            }
        }
        // `require` returns the module it names.
        OriginExpressionKind::CallResult {
            call_id,
            result_index: 0,
        } => calls
            .get(call_id)
            .and_then(required_module)
            .map_or_else(ValueNames::none, |module| named(dotted(&[&module.display]))),
        _ => ValueNames::none(),
    }
}

impl ValueNames {
    fn none() -> Self {
        Self {
            found: Vec::new(),
            complete: false,
        }
    }
}

/// The module that a call to the global `require` loads.
fn required_module<'a>(call: &Call<'a>) -> Option<&'a LuaString> {
    let CalleeResolution::ResolvedPath {
        basis: SymbolicPathBasis::GlobalLabel,
        segments,
        ..
    } = call.callee
    else {
        return None;
    };
    let OriginExpressionKind::Literal {
        value: OriginLiteral::String { value },
        ..
    } = &arguments(call.window).next()?.kind
    else {
        return None;
    };
    (segments.len() == 1 && *segments[0] == *"require").then_some(value)
}

/// Whether a branch chooses the value, or the table it is read from.
fn has_choice(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Alternatives { .. } => true,
        OriginExpressionKind::Field { base, .. } => has_choice(base),
        _ => false,
    }
}

fn string(expression: &OriginExpression) -> Option<&LuaString> {
    match &expression.kind {
        OriginExpressionKind::Literal {
            value: OriginLiteral::String { value },
            ..
        } => Some(value),
        _ => None,
    }
}

/// Whether this is written with `..`, which binds less tightly than the other operators.
fn is_joined(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Concat { parts } => parts.iter().any(|part| string(part).is_none()),
        _ => false,
    }
}

/// Whether this is written with a minus sign in front.
fn is_negative(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Unary { operator, .. } => operator == "UNM",
        OriginExpressionKind::Literal { value, .. } => {
            number(value).is_some_and(f64::is_sign_negative)
        }
        _ => false,
    }
}

/// Whether this has to be in parentheses to be called or looked into. As in Lua, that is all but
/// a name, a lookup or a call: `(a .. b):find(c)` is not `a .. b:find(c)`.
fn is_not_a_prefix(expression: &OriginExpression) -> bool {
    use OriginExpressionKind as Kind;
    matches!(
        expression.kind,
        Kind::Literal { .. }
            | Kind::Prototype { .. }
            | Kind::Table { .. }
            | Kind::TableLiteral { .. }
            | Kind::Concat { .. }
            | Kind::Unary { .. }
    )
}

fn is_constant(expression: &OriginExpression) -> bool {
    match &expression.kind {
        OriginExpressionKind::Literal { .. } => true,
        OriginExpressionKind::Concat { parts } => parts.iter().all(is_constant),
        OriginExpressionKind::Alternatives { options } => options.iter().all(is_constant),
        _ => false,
    }
}

/// Joins the parts of a name. A name that is too long loses its start, which leaves the parts
/// that a requested name is compared with.
fn dotted(parts: &[&str]) -> String {
    let mut room = MAX_CALL_NAME + 1;
    let mut kept = Vec::new();
    for part in parts.iter().rev() {
        if part.len() > room {
            let start = (part.len() - room..=part.len()).find(|&at| part.is_char_boundary(at));
            kept.push(format!("…{}", &part[start.unwrap_or(part.len())..]));
            break;
        }
        kept.push((*part).to_string());
        room = room.saturating_sub(part.len() + 1);
    }
    kept.reverse();
    kept.join(".")
}

/// The serialized name of a fieldless reason.
fn kebab(reason: impl std::fmt::Debug) -> String {
    let mut name = String::new();
    for c in format!("{reason:?}").chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('-');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

struct Describer<'a> {
    calls: &'a Calls<'a>,
    shapes: &'a Shapes,
    /// Whether the main function's first upvalue is `_ENV`.
    has_env: bool,
    /// Prototype the described call is in.
    caller: &'a ProtoPath,
    out: String,
    full: bool,
    /// Set when the text is only compared with that of another file. Then what can't be known is
    /// marked, equivalent forms look the same, and nothing depends on names for debugging or on
    /// the numbers of functions and upvalues. It has a number for each function that both files
    /// have.
    comparing: Option<&'a HashMap<ProtoPath, usize>>,
    /// How many more values this description may look at.
    values: usize,
    /// The calls whose description is under way, one inside the other.
    inside: Vec<StableId>,
}

impl Describer<'_> {
    fn is_comparing(&self) -> bool {
        self.comparing.is_some()
    }

    /// Longest description in bytes.
    fn most(&self) -> usize {
        if self.is_comparing() {
            MAX_COMPARED_EXPRESSION
        } else {
            MAX_EXPRESSION
        }
    }

    fn push(&mut self, text: &str) {
        if self.full {
            return;
        }
        let most = self.most();
        if self.out.len() + text.len() > most {
            let room = most.saturating_sub(self.out.len());
            let cut = (0..=room).rev().find(|&at| text.is_char_boundary(at));
            self.out.push_str(&text[..cut.unwrap_or(0)]);
            self.push_cut();
        } else {
            self.out.push_str(text);
        }
    }

    /// End the description here, because it is too long or has too many values.
    fn push_cut(&mut self) {
        self.out
            .push(if self.is_comparing() { UNKNOWN } else { '…' });
        self.full = true;
    }

    /// Something that luad can't tell, and how to show that.
    fn push_unknown(&mut self, shown: &str) {
        let mark = UNKNOWN.to_string();
        self.push(if self.is_comparing() { &mark } else { shown });
    }

    /// A function of the file. `label` is how it is shown.
    fn function(&mut self, label: &str, prototype: &ProtoPath) {
        match self.comparing.map(|numbers| numbers.get(prototype)) {
            Some(Some(number)) => self.push(&format!("{label}{HIDDEN}{number}{HIDDEN}")),
            // Which of the others it is.
            Some(None) => self.push(&format!("{label}{UNKNOWN}")),
            None => self.push(&format!("{label} {prototype}")),
        }
    }

    fn called_function(&mut self, prototype: &ProtoPath) {
        // The same as for one that a branch chooses.
        let (start, end) = if self.is_comparing() {
            ("(", ")")
        } else {
            ("<", ">")
        };
        self.push(start);
        self.function("function", prototype);
        self.push(end);
    }

    fn literal(&mut self, value: &OriginLiteral) {
        match value {
            OriginLiteral::String { value } => self.quoted(value),
            other => {
                let text = other.render();
                // Every number of Lua 5.1 is a float, and it prints whole ones like this.
                let whole = text.strip_suffix(".0").filter(|_| !self.has_env);
                self.push(whole.unwrap_or(&text));
            }
        }
    }

    /// The values that a branch chooses between, each once. They are sorted, because their
    /// order in the file depends on how the branches are laid out. Options that all read the
    /// same are one value, in parentheses if `needs_parentheses` says so of any. Text that is
    /// compared has them for each option, because the other file can have each on its own.
    fn choice(
        &mut self,
        options: &[OriginExpression],
        depth: usize,
        needs_parentheses: &dyn Fn(&OriginExpression) -> bool,
    ) {
        let before = std::mem::take(&mut self.out);
        let mut texts = Vec::new();
        for option in options {
            if self.is_comparing() {
                self.grouped(option, depth, needs_parentheses);
            } else {
                self.value(option, depth);
            }
            // Values that differ only after a cut are still two.
            let cut = self.full.then_some(texts.len());
            texts.push((std::mem::take(&mut self.out), cut));
            self.full = false;
        }
        self.out = before;
        texts.sort();
        texts.dedup();
        match &texts[..] {
            [(only, _)]
                if !self.is_comparing()
                    && options
                        .iter()
                        .any(|option| self.is_grouped(option, needs_parentheses)) =>
            {
                self.push(&format!("({only})"));
            }
            [(only, _)] => self.push(only),
            _ if self.is_comparing() => {
                self.push(&CHOICE_START.to_string());
                let next = CHOICE_NEXT.to_string();
                self.list(&texts, &next, |d, (text, _)| d.push(text));
                self.push(&CHOICE_END.to_string());
            }
            _ => {
                self.push("<");
                self.list(&texts, " | ", |d, (text, _)| d.push(text));
                self.push(">");
            }
        }
    }

    /// Escapes only as much of a long string as the description can hold.
    fn quoted(&mut self, value: &LuaString) {
        // Four more bytes, so that a character cut in half lies past the end of the output.
        let end = value.raw_bytes.len().min(self.most() + 4);
        self.push(&render_byte_string_full(&value.raw_bytes[..end]));
    }

    fn unknown(&mut self, reason: OriginUnknownReason) {
        self.push_unknown(&format!("<{}>", kebab(reason)));
    }

    fn key(&mut self, key: &OriginLiteral) {
        let word = match key {
            OriginLiteral::String { value } => is_name(&value.display).then_some(&value.display),
            _ => None,
        };
        match word {
            Some(word) => self.push(&format!(".{word}")),
            None => {
                self.push("[");
                self.literal(key);
                self.push("]");
            }
        }
    }

    fn path(&mut self, segments: &[std::sync::Arc<str>]) {
        for (at, segment) in segments.iter().enumerate() {
            if at == 0 {
                self.push(segment);
            } else if is_name(segment) {
                self.push(&format!(".{segment}"));
            } else {
                // A segment is already escaped.
                self.push(&format!("[\"{}\"]", prefix(segment)));
            }
        }
    }

    /// A value of another function shows which one.
    fn owned(&mut self, owner: &ProtoPath, text: &str) {
        if owner != self.caller {
            if self.is_comparing() {
                let levels = self.caller.depth().abs_diff(owner.depth());
                self.push(&format!("{levels} out:"));
            } else {
                self.push(&format!("{owner}:"));
            }
        }
        self.push(text);
    }

    fn list<T>(&mut self, items: &[T], separator: &str, mut each: impl FnMut(&mut Self, &T)) {
        for (at, item) in items.iter().enumerate() {
            if self.full {
                return;
            }
            if at > 0 {
                self.push(separator);
            }
            each(self, item);
        }
    }

    /// Whether the description can take one more value, which this counts.
    fn has_room(&mut self) -> bool {
        if self.full {
            return false;
        }
        let Some(left) = self.values.checked_sub(1) else {
            self.push_cut();
            return false;
        };
        self.values = left;
        true
    }

    /// Whether `needs_parentheses` says so of the value as it is shown.
    fn is_grouped(
        &self,
        expression: &OriginExpression,
        needs_parentheses: &dyn Fn(&OriginExpression) -> bool,
    ) -> bool {
        match self.folded(expression) {
            Some(value) => needs_parentheses(&OriginExpression {
                kind: OriginExpressionKind::Literal {
                    constant_id: None,
                    value,
                },
                evidence: Vec::new(),
            }),
            None => needs_parentheses(expression),
        }
    }

    /// A value inside a larger expression, in parentheses if `needs_parentheses` says so of it.
    fn grouped(
        &mut self,
        expression: &OriginExpression,
        depth: usize,
        needs_parentheses: &dyn Fn(&OriginExpression) -> bool,
    ) {
        if let OriginExpressionKind::Alternatives { options } = &expression.kind {
            if self.has_room() {
                self.choice(options, depth, needs_parentheses);
            }
            return;
        }
        let is_grouped = self.is_grouped(expression, needs_parentheses);
        if is_grouped {
            self.push("(");
        }
        self.value(expression, depth);
        if is_grouped {
            self.push(")");
        }
    }

    /// A value that is called or looked into.
    fn prefix(&mut self, expression: &OriginExpression, depth: usize) {
        self.grouped(expression, depth, &is_not_a_prefix);
    }

    /// Values joined with `..`. Strings next to each other are shown as the one they make.
    fn joined(&mut self, parts: &[OriginExpression], depth: usize) {
        let both = |left: &_, right: &_| string(left).is_some() && string(right).is_some();
        let groups: Vec<_> = parts.chunk_by(both).collect();
        let mut left = groups.len();
        self.list(&groups, " .. ", |d, group| {
            left -= 1;
            match group {
                // Lua joins from the right, so only the last part can be a join of its own.
                [only] if left > 0 => d.grouped(only, depth, &is_joined),
                [only] => d.value(only, depth),
                strings => {
                    // `quoted` shows no more of it than this.
                    let bytes = strings
                        .iter()
                        .filter_map(string)
                        .flat_map(|s| s.raw_bytes.iter());
                    let text: Vec<u8> = bytes.take(d.most() + 4).copied().collect();
                    d.quoted(&LuaString::from_bytes(&text));
                }
            }
        });
    }

    fn value(&mut self, expression: &OriginExpression, depth: usize) {
        use OriginExpressionKind as Kind;
        if !self.has_room() {
            return;
        }
        if let Some(number) = self.folded(expression) {
            return self.literal(&number);
        }
        match &expression.kind {
            Kind::Literal { value, .. } => self.literal(value),
            Kind::Parameter { owner, index } => self.owned(owner, &format!("param[{index}]")),
            Kind::Upvalue { owner, index, name } => match name {
                Some(name) if !self.is_comparing() => self.push(name),
                _ if self.has_env && owner.depth() == 0 && *index == 0 => self.push("_ENV"),
                _ if self.is_comparing() => self.owned(owner, "upvalue"),
                _ => self.owned(owner, &format!("upvalue[{index}]")),
            },
            Kind::Prototype { prototype } => self.function("function", prototype),
            Kind::Global { name } => self.push(&name.display),
            Kind::Field { base, key, .. } => {
                self.prefix(base, depth);
                self.key(key);
            }
            Kind::CallResult {
                call_id,
                result_index,
            } => {
                match self.calls.get(call_id) {
                    // The callee of a call names a module like this too.
                    Some(call) if self.is_comparing() && *result_index == 0 => {
                        match required_module(call) {
                            Some(module) => self.push(prefix(&module.display)),
                            None => self.call(call_id, call, depth + 1),
                        }
                    }
                    Some(call) => self.call(call_id, call, depth + 1),
                    None => self.push_unknown(&format!("<result of {call_id}>")),
                }
                if *result_index > 0 {
                    self.push(&format!("<result {}>", result_index + 1));
                }
            }
            Kind::LoopVariable {
                loop_kind: LoopKind::Numeric,
                over,
                ..
            } => {
                self.push("<number from ");
                self.list(&over[..over.len().min(2)], " to ", |d, part| {
                    d.value(part, depth);
                });
                // A step of 1 is what a loop has without one. In Lua 5.4, 1.0 makes the loop
                // count in floats.
                let one = if self.has_env { "1" } else { "1.0" };
                let is_one = |step: &OriginExpression| {
                    matches!(&step.kind, Kind::Literal { value, .. }
                        if matches!(value.render().as_str(), "1") || value.render() == one)
                };
                if let Some(step) = over.get(2).filter(|step| !is_one(step)) {
                    self.push(" by ");
                    self.value(step, depth);
                }
                self.push(">");
            }
            Kind::LoopVariable {
                variable_index,
                over,
                ..
            } => {
                self.push(&format!("<item {} of ", variable_index + 1));
                self.list(over, ", ", |d, part| d.value(part, depth));
                self.push(">");
            }
            Kind::Concat { parts } => self.joined(parts, depth),
            Kind::Table { entries } => {
                self.push("{");
                self.list(entries, ", ", |d, entry| d.value(entry, depth));
                self.push("}");
            }
            Kind::TableLiteral { fields, incomplete } => {
                self.push("{");
                if self.is_comparing() && *incomplete {
                    // The others could be anywhere among these.
                    self.push_unknown("");
                    return self.push("}");
                }
                let mut fields: Vec<_> = fields.iter().map(|f| (number(&f.key), f)).collect();
                // By number, then the other keys in their own order.
                fields.sort_by(|(left, _), (right, _)| match (left, right) {
                    (Some(left), Some(right)) => left.total_cmp(right),
                    _ => right.is_some().cmp(&left.is_some()),
                });
                let mut next = 1.0;
                self.list(&fields, ", ", |d, (number, field)| {
                    // As in `{a, b}`, which can also be filled one entry at a time.
                    if *number == Some(next) {
                        next += 1.0;
                        return d.value(&field.value, depth);
                    }
                    match &field.key {
                        OriginLiteral::String { value } if is_name(&value.display) => {
                            d.push(&value.display);
                        }
                        key => {
                            d.push("[");
                            d.literal(key);
                            d.push("]");
                        }
                    }
                    d.push(" = ");
                    d.value(&field.value, depth);
                });
                if *incomplete {
                    self.push(if fields.is_empty() {
                        "<more>"
                    } else {
                        ", <more>"
                    });
                }
                self.push("}");
            }
            Kind::Unary { operator, operand } => {
                self.push(match operator.as_str() {
                    "NOT" => "not ",
                    "UNM" => "-",
                    "LEN" => "#",
                    "BNOT" => "~",
                    other => other,
                });
                // `--` would start a comment.
                let is_minus = operator == "UNM";
                self.grouped(operand, depth, &|operand| {
                    is_joined(operand) || is_minus && is_negative(operand)
                });
            }
            Kind::Binary {
                operator,
                left,
                right,
            } => {
                self.push("(");
                // Only `^` binds more tightly than what stands before a value.
                let is_power = operator == "POW";
                self.grouped(left, depth, &|left| {
                    let has_operator = matches!(left.kind, Kind::Unary { .. }) || is_negative(left);
                    is_joined(left) || is_power && has_operator
                });
                self.push(match operator.as_str() {
                    "ADD" => " + ",
                    "SUB" => " - ",
                    "MUL" => " * ",
                    "DIV" => " / ",
                    "MOD" => " % ",
                    "POW" => " ^ ",
                    "IDIV" => " // ",
                    "BAND" => " & ",
                    "BOR" => " | ",
                    "BXOR" => " ~ ",
                    "SHL" => " << ",
                    "SHR" => " >> ",
                    other => other,
                });
                self.grouped(right, depth, &is_joined);
                self.push(")");
            }
            Kind::Alternatives { options } => self.choice(options, depth, &|_| false),
            // The last entry of a table that takes every result of a call.
            Kind::Unknown {
                reason: OriginUnknownReason::OpenResultWindow,
            } if matches!(&expression.evidence[..], [producer] if self.shapes.whole.contains(producer)) =>
            {
                self.tail(&expression.evidence[0], depth);
            }
            Kind::Unknown { reason } => self.unknown(*reason),
        }
    }

    /// The result of arithmetic on constants, which the compiler or a decompiler may have worked
    /// out for one of two files that are compared.
    fn folded(&self, expression: &OriginExpression) -> Option<OriginLiteral> {
        let is_arithmetic = matches!(
            expression.kind,
            OriginExpressionKind::Binary { .. } | OriginExpressionKind::Unary { .. }
        );
        (self.is_comparing() && is_arithmetic)
            .then(|| worked_out(expression, self.has_env))
            .flatten()
    }

    /// All values that a call or `...` supplies at the end of a list.
    fn tail(&mut self, producer: &StableId, depth: usize) {
        match self.calls.get(producer) {
            Some(call) => self.call(producer, call, depth + 1),
            None => self.push("..."),
        }
    }

    fn call(&mut self, call_id: &StableId, call: &Call<'_>, depth: usize) {
        // A loop can pass a result back to the call it came from.
        if self.is_comparing() && (depth > MAX_NESTING || self.inside.contains(call_id)) {
            return self.push_unknown("");
        }
        if depth > MAX_NESTING || self.inside.contains(call_id) {
            match call.callee {
                CalleeResolution::ResolvedPath { segments, .. } => match segments.as_slice() {
                    [object @ .., method]
                        if call.is_method && !object.is_empty() && is_name(method) =>
                    {
                        self.path(object);
                        self.push(&format!(":{method}"));
                    }
                    segments => self.path(segments),
                },
                CalleeResolution::LookupLabel {
                    key: ConstantValue::ShortString(name) | ConstantValue::LongString(name),
                    ..
                } if is_name(&name.display) => {
                    self.push(if call.is_method { "…:" } else { "…." });
                    self.push(&name.display);
                }
                _ => self.push("<function>"),
            }
            self.push("(…)");
            return;
        }
        self.inside.push(call_id.clone());
        let mut arguments: Vec<Option<&OriginExpression>> =
            arguments(call.window).map(Some).collect();
        if let Some(tail) = call.tail {
            // Origins gives up on the fixed arguments too when it cannot follow the call.
            arguments.resize(tail.fixed.max(arguments.len()), None);
        }
        // A limit can leave out the arguments but keep how many there are.
        if let Some(count) = call.window.argument_count() {
            arguments.resize(count.max(arguments.len()), None);
        }
        // `a:f(x)` and `a.f(a, x)` are the same call, but for a name that has no such form.
        let is_method =
            !self.is_comparing() && call.is_method && matches!(arguments.first(), Some(Some(_)));
        match call.callee {
            CalleeResolution::ResolvedPath { segments, .. } => match &segments[..] {
                [object @ .., method] if is_method && !object.is_empty() && is_name(method) => {
                    arguments.remove(0);
                    self.path(object);
                    self.push(&format!(":{method}"));
                }
                _ => self.path(segments),
            },
            CalleeResolution::ResolvedPrototype { prototype, .. } => {
                self.called_function(prototype);
            }
            CalleeResolution::LookupLabel { key, .. } => {
                let name = match key {
                    ConstantValue::ShortString(name) | ConstantValue::LongString(name) => {
                        is_name(&name.display).then_some(&name.display)
                    }
                    _ => None,
                };
                let known = call
                    .origin
                    .filter(|origin| !matches!(origin.kind, OriginExpressionKind::Unknown { .. }));
                match (name, arguments.first(), known) {
                    (Some(name), Some(Some(object)), _) if is_method => {
                        self.prefix(object, depth);
                        self.push(&format!(":{name}"));
                        arguments.remove(0);
                    }
                    (.., Some(origin)) => self.prefix(origin, depth),
                    (Some(name), ..) => {
                        self.push_unknown("<unknown>");
                        self.push(&format!(".{name}"));
                    }
                    (None, ..) => {
                        self.push_unknown("<unknown>");
                        self.push("[");
                        match key {
                            ConstantValue::ShortString(key) | ConstantValue::LongString(key) => {
                                self.quoted(key);
                            }
                            other => self.push(&luad_core::scalar::render_constant_full(other)),
                        }
                        self.push("]");
                    }
                }
            }
            CalleeResolution::Unresolved { reason } => match call.origin {
                Some(origin) => match &origin.kind {
                    OriginExpressionKind::Prototype { prototype } => {
                        self.called_function(prototype);
                    }
                    _ => self.prefix(origin, depth),
                },
                None => self.push_unknown(&format!("<{}>", kebab(reason))),
            },
        }
        self.push("(");
        self.list(&arguments, ", ", |d, argument| {
            match (argument, call.window) {
                (Some(argument), _) => d.value(argument, depth),
                (None, CallArgumentWindow::Open { reason, .. }) => d.unknown(*reason),
                (None, CallArgumentWindow::Fixed { .. }) => d.push_unknown("<unknown>"),
            }
        });
        let is_open = matches!(call.window, CallArgumentWindow::Open { .. });
        if is_open && call.window.argument_count().is_none() {
            if !arguments.is_empty() {
                self.push(", ");
            }
            match call.tail {
                Some(tail) => self.tail(&tail.producer, depth),
                None => self.push_unknown("<more>"),
            }
        }
        self.push(")");
        self.inside.pop();
    }
}

/// What Lua works out for `+`, `-`, `*` and `/` on constants. The other operators can fail or
/// depend on the C library.
fn worked_out(expression: &OriginExpression, has_integers: bool) -> Option<OriginLiteral> {
    let float = |value: f64| OriginLiteral::Float {
        raw_hex: value_view::hex(value.to_le_bytes()),
        is_nan: value.is_nan(),
        is_inf: value.is_infinite(),
    };
    let integer = |value: i64| OriginLiteral::Integer {
        value,
        raw_hex: value_view::hex(value.to_le_bytes()),
    };
    let as_integer = |value: &OriginLiteral| match value {
        OriginLiteral::Integer { value, .. } if has_integers => Some(*value),
        _ => None,
    };
    let part = |part: &OriginExpression| match &part.kind {
        OriginExpressionKind::Literal { value, .. } => number(value).map(|_| value.clone()),
        _ => worked_out(part, has_integers),
    };
    match &expression.kind {
        OriginExpressionKind::Unary { operator, operand } if operator == "UNM" => {
            let operand = part(operand)?;
            Some(match as_integer(&operand) {
                Some(value) => integer(value.wrapping_neg()),
                None => float(-number(&operand)?),
            })
        }
        OriginExpressionKind::Binary {
            operator,
            left,
            right,
        } => {
            let (left, right) = (part(left)?, part(right)?);
            let integers = as_integer(&left).zip(as_integer(&right));
            let (x, y) = (number(&left)?, number(&right)?);
            Some(match (operator.as_str(), integers) {
                ("ADD", Some((x, y))) => integer(x.wrapping_add(y)),
                ("SUB", Some((x, y))) => integer(x.wrapping_sub(y)),
                ("MUL", Some((x, y))) => integer(x.wrapping_mul(y)),
                ("ADD", None) => float(x + y),
                ("SUB", None) => float(x - y),
                ("MUL", None) => float(x * y),
                ("DIV", _) => float(x / y),
                _ => return None,
            })
        }
        _ => None,
    }
}

/// The value of a key that is a number.
fn number(key: &OriginLiteral) -> Option<f64> {
    match key {
        OriginLiteral::Integer { .. } | OriginLiteral::Float { .. } => key.render().parse().ok(),
        _ => None,
    }
}

/// As much of a long name as a description can hold.
fn prefix(text: &str) -> &str {
    let end = text.len().min(MAX_COMPARED_EXPRESSION + 4);
    let end = (0..=end).rev().find(|&at| text.is_char_boundary(at));
    &text[..end.unwrap_or(0)]
}

/// Whether text can follow a dot in Lua source.
fn is_name(text: &str) -> bool {
    text.len() <= MAX_EXPRESSION
        && !text.starts_with(|c: char| c.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The values an expression can have when a branch chooses between them.
fn choices(expression: &OriginExpression) -> &[OriginExpression] {
    match &expression.kind {
        OriginExpressionKind::Alternatives { options } => options,
        _ => std::slice::from_ref(expression),
    }
}

/// Whether a limit is the reason why the value, or one of its choices, is unknown.
fn hidden_by_limit(expression: &OriginExpression) -> bool {
    choices(expression).iter().any(|choice| {
        matches!(choice.kind, OriginExpressionKind::Unknown { reason } if reason.is_limit())
    })
}

/// What is known about a function that has no known name.
fn unnamed_reason(call: &Call<'_>, calls: &Calls<'_>) -> Option<String> {
    use OriginExpressionKind as Kind;
    let string = |key: &ConstantValue| {
        matches!(
            key,
            ConstantValue::ShortString(_) | ConstantValue::LongString(_)
        )
    };
    let reason = match call.callee {
        CalleeResolution::Unresolved { reason } => reason,
        // `t[1]()` reads a known place, but the function in it has no name.
        CalleeResolution::LookupLabel { key, .. } if !string(key) => {
            return Some("numbered-field".to_string());
        }
        _ => return None,
    };
    let options = call.origin.map_or(&[][..], choices);
    if options.is_empty() {
        return Some(kebab(reason));
    }
    options.iter().find_map(|option| match &option.kind {
        Kind::Prototype { .. } | Kind::Global { .. } => None,
        Kind::Field {
            key: OriginLiteral::String { .. },
            ..
        } => None,
        Kind::Field { .. } => Some("numbered-field".to_string()),
        _ if value_names(option, calls).complete => None,
        Kind::Parameter { .. } => Some("parameter".to_string()),
        Kind::Upvalue { .. } => Some("upvalue".to_string()),
        Kind::CallResult { .. } => Some("call-result".to_string()),
        Kind::LoopVariable { .. } => Some("loop-variable".to_string()),
        Kind::Unknown { reason } => Some(kebab(reason)),
        _ => Some("other-value".to_string()),
    })
}

fn match_call(call: &Call<'_>, calls: &Calls<'_>, requested: &[String]) -> Option<CallNameMatch> {
    let requested = || {
        let names = requested.iter().map(String::as_str);
        names.filter(|name| name.len() <= MAX_CALL_NAME)
    };
    let any = |path: &str| requested().any(|name| names(path, name));
    let any_last = |key: &str| requested().any(|name| last_part(name) == key);
    let values = || {
        call.origin
            .map_or_else(ValueNames::none, |origin| value_names(origin, calls))
    };
    let by_value = |values: &ValueNames| {
        let is_found = values.found.iter().any(|path| any(path));
        is_found.then(|| match call.origin.is_some_and(has_choice) {
            true => CallNameMatch::OneOf,
            false => CallNameMatch::Name,
        })
    };
    match call.callee {
        CalleeResolution::ResolvedPath { segments, .. } => {
            let segments: Vec<&str> = segments.iter().map(|segment| &**segment).collect();
            if any(&dotted(&segments)) {
                return Some(CallNameMatch::Name);
            }
        }
        CalleeResolution::LookupLabel {
            key: ConstantValue::ShortString(key) | ConstantValue::LongString(key),
            ..
        } if any_last(&key.display) => {
            let values = values();
            let matched = by_value(&values);
            if matched.is_some() || !values.complete {
                return matched.or(Some(CallNameMatch::LastPart));
            }
        }
        CalleeResolution::Unresolved { .. } => {
            if let Some(matched) = by_value(&values()) {
                return Some(matched);
            }
            let options = call.origin.map_or(&[][..], choices);
            let last_part = options.iter().any(|option| match &option.kind {
                OriginExpressionKind::Field {
                    base,
                    key: OriginLiteral::String { value },
                    ..
                } => any_last(&value.display) && !value_names(base, calls).complete,
                _ => false,
            });
            if last_part {
                return Some(CallNameMatch::LastPart);
            }
        }
        _ => {}
    }
    arguments(call.window)
        .flat_map(|argument| value_names(argument, calls).found)
        .any(|path| any(&path))
        .then_some(CallNameMatch::Argument)
}

/// Which calls of a chunk to list.
#[derive(Debug, Clone, Copy, Default)]
pub struct CallFilter<'a> {
    /// Names of functions to list calls to. Every call is listed when there are none.
    ///
    /// A name such as `exec` or `sys.exec` also selects longer paths that end in it. A name
    /// longer than [`MAX_CALL_NAME`] selects nothing.
    pub requested: &'a [String],
    /// Also list the calls whose function has no known name.
    pub unnamed: bool,
    /// Leave out the calls whose arguments are all constants.
    pub computed: bool,
    /// Leave every `argument_window` empty, because the caller doesn't use it.
    pub without_arguments: bool,
}

/// List the calls of a validated Lua 5.1 or 5.4 chunk to any of `requested`, or every call when it
/// is empty. `unnamed` adds the calls whose function has no known name.
#[must_use]
pub fn list_calls(chunk: &Chunk, requested: &[String], unnamed: bool) -> CallListing {
    let filter = CallFilter {
        requested,
        unnamed,
        ..CallFilter::default()
    };
    let mut calls = Vec::new();
    let listing = visit_calls::<Infallible>(chunk, filter, |call| {
        calls.push(call);
        Ok(())
    });
    let Ok(listing) = listing;
    CallListing { calls, ..listing }
}

/// A call that can run, in a form for comparing it with those of another file.
pub(crate) struct ComparableCall {
    pub call_id: StableId,
    pub byte_offset: usize,
    /// As `luad calls` shows it.
    pub expression: String,
    /// With [`CHOICE_START`] and the other marks.
    pub marked: String,
}

/// Pass every call of a chunk that can run to `visit`, until that returns an error. `numbers` are
/// those of the functions that both files have.
pub(crate) fn visit_comparable_calls<E>(
    chunk: &Chunk,
    numbers: &HashMap<ProtoPath, usize>,
    mut visit: impl FnMut(ComparableCall) -> Result<(), E>,
) -> Result<(), E> {
    let filter = CallFilter {
        without_arguments: true,
        ..CallFilter::default()
    };
    visit_described(chunk, filter, Some(numbers), |call, marked| {
        let is_unreachable = matches!(
            call.callee,
            CalleeResolution::Unresolved {
                reason: CalleeUnresolvedReason::Unreachable
            }
        );
        if is_unreachable {
            return Ok(());
        }
        visit(ComparableCall {
            call_id: call.call_id,
            byte_offset: call.byte_offset,
            expression: call.expression,
            marked,
        })
    })?;
    Ok(())
}

/// Pass every call that `filter` selects to `visit`, one at a time, because a file can hold many
/// calls with long descriptions. The listing returned has only the counts.
pub fn visit_calls<E>(
    chunk: &Chunk,
    filter: CallFilter<'_>,
    mut visit: impl FnMut(ListedCall) -> Result<(), E>,
) -> Result<CallListing, E> {
    visit_described(chunk, filter, None, |call, _| visit(call))
}

/// `visit_calls`, which with `numbers` also passes a description of the call for comparing.
/// Without them that text is empty.
fn visit_described<E>(
    chunk: &Chunk,
    filter: CallFilter<'_>,
    numbers: Option<&HashMap<ProtoPath, usize>>,
    mut visit: impl FnMut(ListedCall, String) -> Result<(), E>,
) -> Result<CallListing, E> {
    let CallFilter {
        requested, unnamed, ..
    } = filter;
    let callees = analyze_chunk_callees(chunk);
    let origins = crate::origins::analyze_origins_with_callees(chunk);
    let origin_facts: HashMap<&StableId, &CallOriginFact> = origins
        .prototypes
        .iter()
        .flat_map(|p| &p.calls)
        .map(|call| (&call.call_id, call))
        .collect();
    let facts: Vec<_> = callees
        .prototypes
        .iter()
        .flat_map(|p| &p.calls)
        .filter_map(|fact| Some((fact, *origin_facts.get(&fact.call_id)?)))
        .collect();
    let mut shapes = Shapes::default();
    find_shapes(&chunk.dialect, &chunk.main_proto, &mut shapes);
    let calls: Calls<'_> = facts
        .iter()
        .map(|&(fact, origin)| {
            let call = Call {
                callee: &fact.resolution,
                origin: origin.callee_origin.as_ref(),
                window: &origin.argument_window,
                tail: shapes.tails.get(&fact.call_id),
                is_method: shapes.methods.contains(&fact.call_id),
            };
            (&fact.call_id, call)
        })
        .collect();

    let mut listing = CallListing::default();
    let mut text_left = MAX_LISTED_TEXT;
    for (fact, origin) in facts {
        let (call, window) = (&calls[&fact.call_id], &origin.argument_window);
        listing.call_sites += 1;
        let stopped = callees.stopped || origins.stopped;
        let limited_callee = match call.callee {
            CalleeResolution::Unresolved { reason } if reason.is_limit() => true,
            CalleeResolution::Unresolved { .. } | CalleeResolution::LookupLabel { .. } => {
                stopped || call.origin.is_some_and(hidden_by_limit)
            }
            _ => false,
        };
        let limited_arguments = match window {
            CallArgumentWindow::Open { reason, .. } if reason.is_limit() => true,
            _ => {
                (origins.stopped && has_unsettled_argument(window))
                    || arguments(window).any(hidden_by_limit)
            }
        };
        let is_limited = limited_callee || limited_arguments;
        listing.limited += usize::from(is_limited);
        let reason = unnamed_reason(call, &calls);
        let is_unnamed = reason.is_some();
        if let Some(reason) = reason {
            *listing.unnamed.entry(reason).or_default() += 1;
        }
        let matched = match_call(call, &calls, requested)
            .or((unnamed && is_unnamed).then_some(CallNameMatch::Unnamed));
        if matched.is_none() && !requested.is_empty() {
            continue;
        }
        let constant_arguments = matches!(window, CallArgumentWindow::Fixed { .. })
            && arguments(window).all(is_constant);
        if filter.computed && constant_arguments {
            continue;
        }
        let describe = |comparing| {
            let mut describer = Describer {
                calls: &calls,
                shapes: &shapes,
                has_env: crate::value_view::globals_are_an_upvalue(&chunk.dialect),
                caller: &fact.proto_path,
                out: String::new(),
                full: false,
                comparing,
                values: MAX_VALUES,
                inside: Vec::new(),
            };
            describer.call(&fact.call_id, call, 0);
            describer.out
        };
        let (argument_window, left_out) = if filter.without_arguments {
            let arguments = Vec::new();
            (CallArgumentWindow::Fixed { arguments }, false)
        } else {
            bounded_window(window, &mut text_left)
        };
        listing.limited += usize::from(left_out && !is_limited);
        let marked = numbers.map_or_else(String::new, |_| describe(numbers));
        let listed = ListedCall {
            call_id: fact.call_id.clone(),
            caller_proto: fact.proto_path.clone(),
            pc: fact.pc,
            byte_offset: byte_offset(chunk, &fact.proto_path, fact.pc),
            call_kind: fact.call_kind.clone(),
            matched,
            expression: describe(None),
            constant_arguments,
            callee: fact.resolution.clone(),
            argument_window,
        };
        visit(listed, marked)?;
    }
    Ok(listing)
}

fn byte_offset(chunk: &Chunk, path: &ProtoPath, pc: usize) -> usize {
    let children = path.0.iter().skip(1);
    let proto = children.fold(&chunk.main_proto, |proto, &child| &proto.protos[child]);
    proto.instructions[pc].source.byte_offset
}
