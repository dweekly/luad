//! Calls by name, each with a readable description of its arguments.
//!
//! No resolution rule lives here. Names come from the callee analysis and argument values
//! from the origin analysis; this module selects calls and joins the two into one line.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;

use luad_core::model::{Chunk, ConstantValue, LuaString, Prototype};
use luad_core::scalar::render_byte_string_full;
use luad_core::{ProtoPath, StableId};
use luad_dialect_lua51::opcodes::{Opcode51, RawInstruction51};
use luad_dialect_lua51::roles::{discover_roles_lua51, Lua51PhysicalRole};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::origins::{has_unsettled_argument, text_cost, unknown};
use crate::{
    analyze_chunk_callees, CallArgumentWindow, CallOriginFact, CalleeResolution, LoopKind,
    OriginExpression, OriginExpressionKind, OriginLiteral, OriginUnknownReason, SymbolicPathBasis,
};

/// Longest description in bytes. A cut description ends in `…`.
const MAX_EXPRESSION: usize = 2_000;
/// Longest name in bytes that calls can be selected by.
pub const MAX_CALL_NAME: usize = 1_000;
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

/// The lowest register an instruction can change. Most change registers from their first operand
/// upwards. `CONCAT` also joins its operands in place, and `LOADNIL` always clears its second.
fn lowest_write(word: RawInstruction51) -> Option<u8> {
    use Opcode51 as Op;
    match word.opcode? {
        Op::Jmp | Op::Eq | Op::Lt | Op::Le | Op::Test => None,
        Op::SetGlobal | Op::SetUpval | Op::SetTable | Op::SetList | Op::Close | Op::Return => None,
        Op::Concat | Op::LoadNil => Some(word.a.min(u8::try_from(word.b).unwrap_or(u8::MAX))),
        _ => Some(word.a),
    }
}

/// The first and last instruction that can continue at each position other than from the
/// one before it.
fn jump_sources(words: &[Option<RawInstruction51>]) -> Vec<Option<(usize, usize)>> {
    use Opcode51 as Op;
    let mut sources: Vec<Option<(usize, usize)>> = vec![None; words.len()];
    for (pc, word) in words.iter().enumerate() {
        let Some(word) = word else { continue };
        let target = match word.opcode {
            Some(Op::Jmp | Op::ForLoop | Op::ForPrep) => {
                usize::try_from(pc as i64 + 1 + i64::from(word.sbx)).ok()
            }
            Some(Op::Eq | Op::Lt | Op::Le | Op::Test | Op::TestSet | Op::TForLoop) => Some(pc + 2),
            Some(Op::LoadBool) if word.c != 0 => Some(pc + 2),
            _ => None,
        };
        if let Some(found) = target.and_then(|target| sources.get_mut(target)) {
            let (first, last) = found.unwrap_or((pc, pc));
            *found = Some((first.min(pc), last.max(pc)));
        }
    }
    sources
}

fn find_shapes(proto: &Prototype, shapes: &mut Shapes) {
    use Opcode51 as Op;
    let roles = discover_roles_lua51(proto).roles;
    let mut captured = HashSet::new();
    let words: Vec<Option<RawInstruction51>> = proto
        .instructions
        .iter()
        .zip(&roles)
        .map(|(instruction, role)| {
            let word = RawInstruction51::from_word(instruction);
            if matches!(role, Lua51PhysicalRole::ClosureBinding { .. })
                && word.opcode == Some(Op::Move)
            {
                captured.insert(word.b);
            }
            (*role == Lua51PhysicalRole::Instruction).then_some(word)
        })
        .collect();
    // See `call_frame::can_lose_stack_top`.
    let keeps_registers = !words
        .iter()
        .flatten()
        .any(|word| word.opcode == Some(Op::TailCall) && word.c != 0);
    let sources = jump_sources(&words);
    let mut lookups: Vec<Lookup> = Vec::new();
    for (pc, word) in words.iter().enumerate() {
        if let Some((first, last)) = sources[pc] {
            // A jump from before the lookup would arrive without it.
            lookups.retain(|lookup| lookup.pc < first);
            for lookup in &mut lookups {
                lookup.last_source = lookup.last_source.max(last);
            }
        }
        let Some(word) = *word else { continue };
        let is_call = matches!(word.opcode, Some(Op::Call | Op::TailCall));
        let id = || StableId::instruction(proto.path.clone(), pc);
        let is_method = is_call
            && keeps_registers
            && lookups
                .iter()
                .any(|lookup| lookup.register == word.a && lookup.last_source < pc);
        if is_method {
            shapes.methods.insert(id());
        }

        // Stock Lua loads an open result list only if the next instruction uses it.
        let takes_open = word.b == 0 && (is_call || word.opcode == Some(Op::SetList));
        let producer = pc.checked_sub(1).filter(|_| sources[pc].is_none());
        if let Some((at, producer)) = producer.and_then(|at| Some((at, words[at]?))) {
            let is_open = match producer.opcode {
                Some(Op::Call) => producer.c == 0,
                Some(Op::VarArg) => producer.b == 0,
                _ => false,
            };
            if takes_open && is_open && producer.a > word.a {
                let producer_id = StableId::instruction(proto.path.clone(), at);
                shapes.whole.insert(producer_id.clone());
                if is_call {
                    let tail = Tail {
                        producer: producer_id,
                        fixed: usize::from(producer.a - word.a - 1),
                    };
                    shapes.tails.insert(id(), tail);
                }
            }
        }

        if let Some(lowest) = lowest_write(word) {
            lookups.retain(|lookup| lookup.register.saturating_add(1) < lowest);
        }
        let self_registers = [u16::from(word.a), u16::from(word.a) + 1];
        if word.opcode == Some(Op::SelfOp) && !self_registers.iter().any(|r| captured.contains(r)) {
            lookups.push(Lookup {
                register: word.a,
                pc,
                last_source: pc,
            });
        }
    }
    for child in &proto.protos {
        find_shapes(child, shapes);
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
    /// Prototype the described call is in.
    caller: &'a ProtoPath,
    out: String,
    full: bool,
}

impl Describer<'_> {
    fn push(&mut self, text: &str) {
        if self.full {
            return;
        }
        if self.out.len() + text.len() > MAX_EXPRESSION {
            let room = MAX_EXPRESSION - self.out.len();
            let cut = (0..=room).rev().find(|&at| text.is_char_boundary(at));
            self.out.push_str(&text[..cut.unwrap_or(0)]);
            self.out.push('…');
            self.full = true;
        } else {
            self.out.push_str(text);
        }
    }

    fn literal(&mut self, value: &OriginLiteral) {
        match value {
            OriginLiteral::String { value } => self.quoted(value),
            other => self.push(&other.render()),
        }
    }

    /// Escapes only as much of a long string as the description can hold.
    fn quoted(&mut self, value: &LuaString) {
        // Four more bytes, so that a character cut in half lies past the end of the output.
        let end = value.raw_bytes.len().min(MAX_EXPRESSION + 4);
        self.push(&render_byte_string_full(&value.raw_bytes[..end]));
    }

    fn unknown(&mut self, reason: OriginUnknownReason) {
        self.push(&format!("<{}>", kebab(reason)));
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
            self.push(&format!("{owner}:"));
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

    fn value(&mut self, expression: &OriginExpression, depth: usize) {
        use OriginExpressionKind as Kind;
        if self.full {
            return;
        }
        match &expression.kind {
            Kind::Literal { value, .. } => self.literal(value),
            Kind::Parameter { owner, index } => self.owned(owner, &format!("param[{index}]")),
            Kind::Upvalue { owner, index, name } => match name {
                Some(name) => self.push(name),
                None => self.owned(owner, &format!("upvalue[{index}]")),
            },
            Kind::Prototype { prototype } => self.push(&format!("function {prototype}")),
            Kind::Global { name } => self.push(&name.display),
            Kind::Field { base, key, .. } => {
                self.value(base, depth);
                self.key(key);
            }
            Kind::CallResult {
                call_id,
                result_index,
            } => {
                match self.calls.get(call_id) {
                    Some(call) if depth < MAX_NESTING => {
                        self.call(call, depth + 1);
                    }
                    _ => self.push(&format!("<result of {call_id}>")),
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
                let by_one = |step: &&OriginExpression| !matches!(&step.kind, Kind::Literal { value, .. } if matches!(value.render().as_str(), "1" | "1.0"));
                if let Some(step) = over.get(2).filter(by_one) {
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
            Kind::Concat { parts } => self.list(parts, " .. ", |d, part| d.value(part, depth)),
            Kind::Table { entries } => {
                self.push("{");
                self.list(entries, ", ", |d, entry| d.value(entry, depth));
                self.push("}");
            }
            Kind::TableLiteral { fields, incomplete } => {
                self.push("{");
                self.list(fields, ", ", |d, field| {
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
                    other => other,
                });
                self.value(operand, depth);
            }
            Kind::Binary {
                operator,
                left,
                right,
            } => {
                self.push("(");
                self.value(left, depth);
                self.push(match operator.as_str() {
                    "ADD" => " + ",
                    "SUB" => " - ",
                    "MUL" => " * ",
                    "DIV" => " / ",
                    "MOD" => " % ",
                    "POW" => " ^ ",
                    other => other,
                });
                self.value(right, depth);
                self.push(")");
            }
            Kind::Alternatives { options } => {
                self.push("<");
                self.list(options, " | ", |d, option| d.value(option, depth));
                self.push(">");
            }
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

    /// All values that a call or `...` supplies at the end of a list.
    fn tail(&mut self, producer: &StableId, depth: usize) {
        match self.calls.get(producer) {
            Some(call) if depth < MAX_NESTING => self.call(call, depth + 1),
            Some(_) => self.push(&format!("<result of {producer}>")),
            None => self.push("..."),
        }
    }

    fn call(&mut self, call: &Call<'_>, depth: usize) {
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
        let is_method = call.is_method && matches!(arguments.first(), Some(Some(_)));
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
                self.push(&format!("<function {prototype}>"));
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
                        self.value(object, depth);
                        self.push(&format!(":{name}"));
                        arguments.remove(0);
                    }
                    (.., Some(origin)) => self.value(origin, depth),
                    (Some(name), ..) => self.push(&format!("<unknown>.{name}")),
                    (None, ..) => {
                        self.push("<unknown>[");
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
                        self.push(&format!("<function {prototype}>"));
                    }
                    _ => self.value(origin, depth),
                },
                None => self.push(&format!("<{}>", kebab(reason))),
            },
        }
        self.push("(");
        self.list(&arguments, ", ", |d, argument| {
            match (argument, call.window) {
                (Some(argument), _) => d.value(argument, depth),
                (None, CallArgumentWindow::Open { reason, .. }) => d.unknown(*reason),
                (None, CallArgumentWindow::Fixed { .. }) => d.push("<unknown>"),
            }
        });
        let is_open = matches!(call.window, CallArgumentWindow::Open { .. });
        if is_open && call.window.argument_count().is_none() {
            if !arguments.is_empty() {
                self.push(", ");
            }
            match call.tail {
                Some(tail) => self.tail(&tail.producer, depth),
                None => self.push("<more>"),
            }
        }
        self.push(")");
    }
}

/// As much of a long name as a description can hold.
fn prefix(text: &str) -> &str {
    let end = text.len().min(MAX_EXPRESSION + 4);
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

/// List the calls of a validated Lua 5.1 chunk to any of `requested`, or every call when it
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

/// Pass every call that `filter` selects to `visit`, one at a time, because a file can hold many
/// calls with long descriptions. The listing returned has only the counts.
pub fn visit_calls<E>(
    chunk: &Chunk,
    filter: CallFilter<'_>,
    mut visit: impl FnMut(ListedCall) -> Result<(), E>,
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
    find_shapes(&chunk.main_proto, &mut shapes);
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
        let mut describer = Describer {
            calls: &calls,
            shapes: &shapes,
            caller: &fact.proto_path,
            out: String::new(),
            full: false,
        };
        describer.call(call, 0);
        let (argument_window, left_out) = if filter.without_arguments {
            let arguments = Vec::new();
            (CallArgumentWindow::Fixed { arguments }, false)
        } else {
            bounded_window(window, &mut text_left)
        };
        listing.limited += usize::from(left_out && !is_limited);
        visit(ListedCall {
            call_id: fact.call_id.clone(),
            caller_proto: fact.proto_path.clone(),
            pc: fact.pc,
            byte_offset: byte_offset(chunk, &fact.proto_path, fact.pc),
            call_kind: fact.call_kind.clone(),
            matched,
            expression: describer.out,
            constant_arguments,
            callee: fact.resolution.clone(),
            argument_window,
        })?;
    }
    Ok(listing)
}

fn byte_offset(chunk: &Chunk, path: &ProtoPath, pc: usize) -> usize {
    let children = path.0.iter().skip(1);
    let proto = children.fold(&chunk.main_proto, |proto, &child| &proto.protos[child]);
    proto.instructions[pc].source.byte_offset
}
