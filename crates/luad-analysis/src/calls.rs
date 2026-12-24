//! Calls by name, each with a readable description of its arguments.
//!
//! No resolution rule lives here. Names come from the callee analysis and argument values
//! from the origin analysis; this module selects calls and joins the two into one line.

use std::collections::{BTreeMap, HashMap, HashSet};

use luad_core::model::{Chunk, ConstantValue, Prototype};
use luad_core::scalar::render_byte_string_full;
use luad_core::{ProtoPath, StableId};
use luad_dialect_lua51::opcodes::{Opcode51, RawInstruction51};
use luad_dialect_lua51::roles::{discover_roles_lua51, Lua51PhysicalRole};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    analyze_chunk_callees, analyze_chunk_origins, CallArgumentWindow, CallOriginFact,
    CalleeLookupKind, CalleeResolution, OriginExpression, OriginExpressionKind, OriginLiteral,
    OriginUnknownReason,
};

/// Longest description in bytes. A cut description ends in `…`.
const MAX_EXPRESSION: usize = 2_000;
/// How deeply results of other calls are described inside an argument.
const MAX_NESTING: usize = 12;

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
    tail: Option<Tail>,
    /// Whether the function was looked up on its first argument, as in `x:f()`.
    is_method: bool,
}

/// The instruction whose results fill the end of an argument list or table.
#[derive(Clone)]
enum Tail {
    Call(StableId),
    Varargs,
}

/// Find, for every call that takes "all remaining values", where those values come from,
/// and every method lookup.
///
/// Lua 5.1 always consumes an open result in the same straight run of code.
fn find_tails(
    proto: &Prototype,
    tails: &mut HashMap<StableId, Tail>,
    methods: &mut HashSet<StableId>,
) {
    let mut open = None;
    let roles = discover_roles_lua51(proto).roles;
    for (pc, instruction) in proto.instructions.iter().enumerate() {
        if roles.get(pc) != Some(&Lua51PhysicalRole::Instruction) {
            continue;
        }
        let word = RawInstruction51::from_word(instruction);
        match word.opcode {
            Some(opcode @ (Opcode51::Call | Opcode51::TailCall)) => {
                let id = StableId::instruction(proto.path.clone(), pc);
                if word.b == 0 {
                    if let Some(tail) = open.take() {
                        tails.insert(id.clone(), tail);
                    }
                }
                open = (opcode == Opcode51::Call && word.c == 0).then_some(Tail::Call(id));
            }
            Some(Opcode51::SelfOp) => {
                methods.insert(StableId::instruction(proto.path.clone(), pc));
            }
            Some(Opcode51::VarArg) if word.b == 0 => open = Some(Tail::Varargs),
            Some(Opcode51::SetList | Opcode51::Return) => open = None,
            _ => {}
        }
    }
    for child in &proto.protos {
        find_tails(child, tails, methods);
    }
}

type Calls<'a> = HashMap<&'a StableId, Call<'a>>;

fn arguments(window: &CallArgumentWindow) -> impl Iterator<Item = &OriginExpression> {
    let (CallArgumentWindow::Fixed { arguments } | CallArgumentWindow::Open { arguments, .. }) =
        window;
    arguments.iter().map(|argument| &argument.origin)
}

/// The dotted name an expression reads, such as `luci.sys.exec`.
fn value_name(expression: &OriginExpression, calls: &Calls<'_>) -> Option<String> {
    match &expression.kind {
        OriginExpressionKind::Global { name } => Some(name.display.to_string()),
        OriginExpressionKind::Field {
            base,
            key: OriginLiteral::String { value },
            ..
        } => Some(format!("{}.{}", value_name(base, calls)?, value.display)),
        // `require` returns the module it names.
        OriginExpressionKind::CallResult {
            call_id,
            result_index: 0,
        } => {
            let call = calls.get(call_id)?;
            let CalleeResolution::ResolvedPath { segments, .. } = call.callee else {
                return None;
            };
            let OriginExpressionKind::Literal {
                value: OriginLiteral::String { value },
                ..
            } = &arguments(call.window).next()?.kind
            else {
                return None;
            };
            (segments.len() == 1 && *segments[0] == *"require").then(|| value.display.to_string())
        }
        _ => None,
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
            OriginLiteral::String { value } => {
                self.push(&render_byte_string_full(&value.raw_bytes));
            }
            other => self.push(&other.render()),
        }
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
            } => match &expression.evidence[..] {
                [producer] if self.calls.contains_key(producer) => self.tail(producer, depth),
                _ => self.push("..."),
            },
            Kind::Unknown { reason } => self.unknown(*reason),
        }
    }

    /// All values an open tail supplies.
    fn tail(&mut self, call_id: &StableId, depth: usize) {
        match self.calls.get(call_id) {
            Some(call) if depth < MAX_NESTING => self.call(call, depth + 1),
            _ => self.push(&format!("<result of {call_id}>")),
        }
    }

    fn call(&mut self, call: &Call<'_>, depth: usize) {
        let mut arguments: Vec<&OriginExpression> = arguments(call.window).collect();
        match call.callee {
            CalleeResolution::ResolvedPath { segments, .. } => match &segments[..] {
                [object @ .., method]
                    if call.is_method && !object.is_empty() && !arguments.is_empty() =>
                {
                    arguments.remove(0);
                    self.push(&format!("{}:{method}", object.join(".")));
                }
                _ => self.push(&segments.join(".")),
            },
            CalleeResolution::ResolvedPrototype { prototype, .. } => {
                self.push(&format!("<function {prototype}>"));
            }
            CalleeResolution::LookupLabel { .. }
                if !call.is_method
                    && call
                        .origin
                        .is_some_and(|o| matches!(o.kind, OriginExpressionKind::Field { .. })) =>
            {
                if let Some(origin) = call.origin {
                    self.value(origin, depth);
                }
            }
            CalleeResolution::LookupLabel { key, .. } => {
                let method = call.is_method;
                if method && !arguments.is_empty() {
                    self.value(arguments.remove(0), depth);
                } else {
                    self.push("<unknown>");
                }
                match key {
                    ConstantValue::ShortString(name) | ConstantValue::LongString(name)
                        if is_name(&name.display) =>
                    {
                        self.push(if method { ":" } else { "." });
                        self.push(&name.display);
                    }
                    other => {
                        self.push("[");
                        self.push(&luad_core::scalar::render_constant_full(other));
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
        self.list(&arguments, ", ", |d, argument| d.value(argument, depth));
        if let CallArgumentWindow::Open { .. } = call.window {
            if !arguments.is_empty() {
                self.push(", ");
            }
            match &call.tail {
                Some(Tail::Call(producer)) => self.tail(producer, depth),
                Some(Tail::Varargs) => self.push("..."),
                None => self.push("<more>"),
            }
        }
        self.push(")");
    }
}

/// Whether text can follow a dot in Lua source.
fn is_name(text: &str) -> bool {
    !text.starts_with(|c: char| c.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The values a called register can hold.
fn options<'a>(call: &Call<'a>) -> &'a [OriginExpression] {
    match call.origin {
        Some(OriginExpression {
            kind: OriginExpressionKind::Alternatives { options },
            ..
        }) => options,
        Some(origin) => std::slice::from_ref(origin),
        None => &[],
    }
}

/// What is known about a function that has no known name.
fn unnamed_reason(call: &Call<'_>, calls: &Calls<'_>) -> Option<String> {
    use OriginExpressionKind as Kind;
    let CalleeResolution::Unresolved { reason } = call.callee else {
        return None;
    };
    let options = options(call);
    if options.is_empty() {
        return Some(kebab(reason));
    }
    options.iter().find_map(|option| match &option.kind {
        Kind::Prototype { .. } | Kind::Field { .. } | Kind::Global { .. } => None,
        _ if value_name(option, calls).is_some() => None,
        Kind::Parameter { .. } => Some("parameter".to_string()),
        Kind::Upvalue { .. } => Some("upvalue".to_string()),
        Kind::CallResult { .. } => Some("call-result".to_string()),
        Kind::Unknown { reason } => Some(kebab(reason)),
        _ => Some("other-value".to_string()),
    })
}

fn match_call(call: &Call<'_>, calls: &Calls<'_>, requested: &[String]) -> Option<CallNameMatch> {
    let any = |path: &str| requested.iter().any(|name| names(path, name));
    let any_last = |key: &str| requested.iter().any(|name| last_part(name) == key);
    match call.callee {
        CalleeResolution::ResolvedPath { segments, .. } if any(&segments.join(".")) => {
            return Some(CallNameMatch::Name);
        }
        CalleeResolution::LookupLabel {
            key: ConstantValue::ShortString(key) | ConstantValue::LongString(key),
            ..
        } if any_last(&key.display) => return Some(CallNameMatch::LastPart),
        CalleeResolution::Unresolved { .. } => {
            let options = options(call);
            let mut paths = options.iter().filter_map(|o| value_name(o, calls));
            if paths.any(|path| any(&path)) {
                return Some(match options {
                    [_] => CallNameMatch::Name,
                    _ => CallNameMatch::OneOf,
                });
            }
            let last_part = options.iter().any(|option| match &option.kind {
                OriginExpressionKind::Field {
                    base,
                    key: OriginLiteral::String { value },
                    ..
                } => value_name(base, calls).is_none() && any_last(&value.display),
                _ => false,
            });
            if last_part {
                return Some(CallNameMatch::LastPart);
            }
        }
        _ => {}
    }
    arguments(call.window)
        .filter_map(|argument| value_name(argument, calls))
        .any(|path| any(&path))
        .then_some(CallNameMatch::Argument)
}

/// List the calls of a validated Lua 5.1 chunk to any of `requested`, or every call when it
/// is empty. `unnamed` adds the calls whose function has no known name.
///
/// A name such as `exec` or `sys.exec` also selects longer paths that end in it.
#[must_use]
pub fn list_calls(chunk: &Chunk, requested: &[String], unnamed: bool) -> CallListing {
    let callees = analyze_chunk_callees(chunk);
    let origins = analyze_chunk_origins(chunk);
    let origins: HashMap<&StableId, &CallOriginFact> = origins
        .prototypes
        .iter()
        .flat_map(|p| &p.calls)
        .map(|call| (&call.call_id, call))
        .collect();
    let facts: Vec<_> = callees
        .prototypes
        .iter()
        .flat_map(|p| &p.calls)
        .filter_map(|fact| Some((fact, *origins.get(&fact.call_id)?)))
        .collect();
    let mut tails = HashMap::new();
    let mut methods = HashSet::new();
    find_tails(&chunk.main_proto, &mut tails, &mut methods);
    let calls: Calls<'_> = facts
        .iter()
        .map(|&(fact, origin)| {
            let callee = &fact.resolution;
            let tail = tails.get(&fact.call_id).cloned();
            let call = Call {
                callee,
                origin: origin.callee_origin.as_ref(),
                window: &origin.argument_window,
                tail,
                is_method: match callee {
                    CalleeResolution::ResolvedPath { evidence, .. } => {
                        evidence.iter().any(|id| methods.contains(id))
                    }
                    CalleeResolution::LookupLabel { lookup_kind, .. } => {
                        *lookup_kind == CalleeLookupKind::SelfOp
                    }
                    _ => false,
                },
            };
            (&fact.call_id, call)
        })
        .collect();

    let mut listing = CallListing::default();
    for (fact, origin) in facts {
        let (call, window) = (&calls[&fact.call_id], &origin.argument_window);
        listing.call_sites += 1;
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
        let mut describer = Describer {
            calls: &calls,
            caller: &fact.proto_path,
            out: String::new(),
            full: false,
        };
        describer.call(call, 0);
        listing.calls.push(ListedCall {
            call_id: fact.call_id.clone(),
            caller_proto: fact.proto_path.clone(),
            pc: fact.pc,
            byte_offset: byte_offset(chunk, &fact.proto_path, fact.pc),
            call_kind: fact.call_kind.clone(),
            matched,
            expression: describer.out,
            constant_arguments: matches!(window, CallArgumentWindow::Fixed { .. })
                && arguments(window).all(is_constant),
            callee: fact.resolution.clone(),
            argument_window: window.clone(),
        });
    }
    listing
}

fn byte_offset(chunk: &Chunk, path: &ProtoPath, pc: usize) -> usize {
    let children = path.0.iter().skip(1);
    let proto = children.fold(&chunk.main_proto, |proto, &child| &proto.protos[child]);
    proto.instructions[pc].source.byte_offset
}
