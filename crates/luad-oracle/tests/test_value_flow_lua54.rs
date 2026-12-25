//! `callees`, `callgraph` and `origins` on Lua 5.4, whose compiler and instructions differ from
//! Lua 5.1 but whose scripts mostly mean the same.

use luad_analysis::callees::{CalleeResolution, CalleeUnresolvedReason, SymbolicPathBasis};
use luad_analysis::callgraph::CallRelationResolution;
use luad_analysis::origins::{
    CallArgumentWindow, OriginExpression, OriginExpressionKind, OriginLiteral, OriginUnknownReason,
};
use luad_core::model::Chunk;
use luad_dialect_lua54::Opcode54;

fn compile(source: &str) -> Chunk {
    luad_oracle::compile_and_parse_lua54(source, false).expect("official compile")
}

/// Every call of the file in turn, with a letter for how its target was named.
fn targets(chunk: &Chunk) -> Vec<String> {
    let analysis = luad_analysis::analyze_chunk_callees(chunk);
    let calls = analysis.prototypes.iter().flat_map(|proto| &proto.calls);
    calls
        .map(|call| match &call.resolution {
            CalleeResolution::ResolvedPath {
                basis, segments, ..
            } => {
                let basis = match basis {
                    SymbolicPathBasis::GlobalLabel => "global",
                    _ => "other",
                };
                format!("{basis} {}", segments.join("."))
            }
            CalleeResolution::ResolvedPrototype { prototype, .. } => {
                format!("function {prototype}")
            }
            CalleeResolution::LookupLabel { .. } => "lookup".to_string(),
            CalleeResolution::Unresolved { reason } => format!("{reason:?}"),
        })
        .collect()
}

fn number(literal: &OriginLiteral) -> Option<f64> {
    match literal {
        OriginLiteral::Integer { value, .. } => Some(*value as f64),
        OriginLiteral::Float { raw_hex, .. } => {
            let digits = u64::from_str_radix(raw_hex, 16).expect("hex digits");
            Some(f64::from_bits(digits.swap_bytes()))
        }
        _ => None,
    }
}

fn show(value: &OriginExpression) -> String {
    match &value.kind {
        OriginExpressionKind::Literal { value, .. } => match (number(value), value) {
            (Some(number), _) => number.to_string(),
            (None, OriginLiteral::String { value }) => format!("{:?}", value.display),
            (None, OriginLiteral::Boolean { value }) => value.to_string(),
            (None, _) => "nil".to_string(),
        },
        OriginExpressionKind::Parameter { index, .. } => format!("p{index}"),
        OriginExpressionKind::Upvalue { index, .. } => format!("u{index}"),
        OriginExpressionKind::Global { name } => name.display.to_string(),
        OriginExpressionKind::Field { base, key, .. } => match (number(key), key) {
            (None, OriginLiteral::String { value }) => format!("{}.{}", show(base), value.display),
            (number, _) => format!("{}[{}]", show(base), number.unwrap_or(f64::NAN)),
        },
        OriginExpressionKind::Binary {
            operator,
            left,
            right,
        } => format!("({} {operator} {})", show(left), show(right)),
        OriginExpressionKind::Unary { operator, operand } => {
            format!("({operator} {})", show(operand))
        }
        OriginExpressionKind::Concat { parts } => {
            format!(
                "({})",
                parts.iter().map(show).collect::<Vec<_>>().join("..")
            )
        }
        OriginExpressionKind::LoopVariable {
            variable_index,
            over,
            ..
        } => {
            let over: Vec<_> = over.iter().map(show).collect();
            format!("item {variable_index} of {}", over.join(", "))
        }
        OriginExpressionKind::Table { entries } => {
            let entries: Vec<_> = entries.iter().map(show).collect();
            format!("{{{}}}", entries.join(", "))
        }
        OriginExpressionKind::TableLiteral { fields, incomplete } => {
            let mut fields: Vec<_> = fields
                .iter()
                .map(|field| {
                    let key = match &field.key {
                        OriginLiteral::String { value } => value.display.to_string(),
                        key => number(key).unwrap_or(f64::NAN).to_string(),
                    };
                    format!("{key}={}", show(&field.value))
                })
                .collect();
            fields.sort();
            let rest = if *incomplete { ", ..." } else { "" };
            format!("{{{}{rest}}}", fields.join(", "))
        }
        OriginExpressionKind::Alternatives { options } => {
            let mut options: Vec<_> = options.iter().map(show).collect();
            options.sort();
            options.join(" | ")
        }
        OriginExpressionKind::CallResult { result_index, .. } => format!("result{result_index}"),
        OriginExpressionKind::Prototype { prototype } => format!("function {prototype}"),
        OriginExpressionKind::Unknown { reason } => format!("?{reason:?}"),
    }
}

/// The arguments of every call of the file in turn.
fn arguments(chunk: &Chunk) -> Vec<Vec<String>> {
    let analysis = luad_analysis::analyze_chunk_origins(chunk);
    let calls = analysis.prototypes.iter().flat_map(|proto| &proto.calls);
    calls
        .map(|call| match &call.argument_window {
            CallArgumentWindow::Fixed { arguments }
            | CallArgumentWindow::Open { arguments, .. } => arguments
                .iter()
                .map(|argument| show(&argument.origin))
                .collect(),
        })
        .collect()
}

/// The arguments of the last call in the main function.
fn last_arguments(source: &str) -> Vec<String> {
    let chunk = compile(source);
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let last = analysis.prototypes[0].calls.len() - 1;
    arguments(&chunk).swap_remove(last)
}

#[test]
fn the_same_script_gives_the_same_answers_as_on_lua51() {
    let many_constants: String = (0..300).map(|n| format!("x = 'c{n}' ")).collect();
    let scripts = [
        "os.execute('rm ' .. name) string.format('%d', 1, 2.5, true, nil)",
        "local run = os.execute local function f(a, b) run(a.path) return b:go(a + 1, -b, #a) end \
         f({path = 'x', 2, 3}, g(1))",
        "local t = {} t.a = 1 t[2] = 'b' t[300] = x f(t) t.c = 2 f(t)",
        "local m = require 'sys.fs' m.remove('x') m.sub.go()",
        "function f(p) return g(p.a.b, p[1], p[p.k]) end f(...)",
        "local v if x then v = os.execute else v = io.popen end v('ls')",
        "for i = 1, 3 do f(i, t[i]) end for k, v in pairs(t) do print(k, v, k .. '=' .. v) end",
        "while x do local run = os.execute function f() run() end end",
        "local run = os.execute function f() run() end run = os.exit",
        "local a = 1 local function set() a = 2 end set() f(a) a = 3 f(a)",
        "local s = 'x' s:rep(3):upper() local v = a or 'none' f(v, not v, v == nil)",
        "f(function() return f(1) end) local function r(n) return r(n) end r(1)",
        "function helper(x) return x end helper(1) other.helper(2)",
        &format!("{many_constants} os.execute(cmd.line, {{key = 'late'}}) late:method('m')"),
    ];
    for source in scripts {
        let old = luad_oracle::compile_and_parse_lua51(source, false).expect("official compile");
        let new = compile(source);
        assert_eq!(targets(&new), targets(&old), "{source}");
        assert_eq!(arguments(&new), arguments(&old), "{source}");
        let relations = |chunk: &Chunk| {
            let analysis = luad_analysis::analyze_chunk_call_relations(chunk);
            let calls = analysis.prototypes.iter().flat_map(|proto| &proto.calls);
            calls
                .map(|call| match &call.resolution {
                    CallRelationResolution::Resolved { callee, basis, .. } => {
                        format!("{callee} {basis:?}")
                    }
                    CallRelationResolution::Unresolved { reason, .. } => format!("{reason:?}"),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(relations(&new), relations(&old), "{source}");
    }
}

#[test]
fn arithmetic_is_shown_as_written() {
    let source = "local function f(x) \
        g(x - 1, 3 * x, 1 + x, x + 2, 2 - x, x - 300.5, x - 2000, x // 2, x % 7) \
        g(1 << x, x << 1, x >> 1, 3 & x, x | 4, 5 ~ x, ~x) end";
    let arguments = arguments(&compile(source));
    assert_eq!(
        arguments[0],
        [
            "(p0 SUB 1)",
            "(3 MUL p0)",
            "(1 ADD p0)",
            "(p0 ADD 2)",
            "(2 SUB p0)",
            "(p0 SUB 300.5)",
            "(p0 SUB 2000)",
            "(p0 IDIV 2)",
            "(p0 MOD 7)",
        ]
    );
    assert_eq!(
        arguments[1],
        [
            "(1 SHL p0)",
            "(p0 SHL 1)",
            "(p0 SHR 1)",
            "(3 BAND p0)",
            "(p0 BOR 4)",
            "(5 BXOR p0)",
            "(BNOT p0)",
        ]
    );
}

#[test]
fn names_in_another_environment_are_not_globals() {
    // The table of globals under other names.
    for source in [
        "local env = _ENV env.os.execute('x')",
        "do local _ENV = _ENV os.execute('x') end",
        "local env = _ENV function f() env.os.execute('x') end",
    ] {
        assert_eq!(targets(&compile(source)), ["global os.execute"], "{source}");
    }
    // Another table, or any.
    for source in [
        "do local _ENV = {os = fake} os.execute('x') end",
        "function f(_ENV) os.execute('x') end",
        "function f() os.execute('x') end _ENV = {}",
    ] {
        assert_eq!(targets(&compile(source)), ["lookup"], "{source}");
        let argument = source.replace("os.execute('x')", "sink(os)");
        let argument = arguments(&compile(&argument)).swap_remove(0);
        assert_ne!(argument, ["os"], "{source}");
    }
    let source = "local old = _ENV _ENV = {} sink = print sink(old)";
    let expected = format!("?{:?}", OriginUnknownReason::MutableCapture);
    assert_eq!(last_arguments(source), [expected]);
}

#[test]
fn a_global_assigned_through_another_name_counts() {
    // Two values for `helper`, so a call of it has no single target.
    for source in [
        "function helper() end helper() _ENV.helper = x",
        "function helper() end helper() local env = _ENV env.helper = x",
        "function helper() end helper() helper = 1",
        "local k = 'helper' function helper() end _ENV[k] = x helper()",
        "local k = 'a-\\n\\1' _ENV['a-\\n\\1'] = function() end _ENV[k] = x _ENV['a-\\n\\1']()",
    ] {
        let analysis = luad_analysis::analyze_chunk_call_relations(&compile(source));
        assert!(
            matches!(
                analysis.prototypes[0].calls[0].resolution,
                CallRelationResolution::Unresolved { .. }
            ),
            "{source}"
        );
    }
    let analysis =
        luad_analysis::analyze_chunk_call_relations(&compile("function helper() end helper()"));
    assert!(matches!(
        analysis.prototypes[0].calls[0].resolution,
        CallRelationResolution::Resolved { .. }
    ));
}

#[test]
fn the_end_of_a_scope_runs_its_close_method() {
    let close = "local guard <close> = setmetatable({}, {__close = function() v = 'new' end})";
    let changed = format!("local v = 'old' do {close} end sink(v)");
    let expected = format!("?{:?}", OriginUnknownReason::MutableCapture);
    assert_eq!(last_arguments(&changed), [expected]);
    // No call comes after the closure is made and the variable set, only the close method.
    let only_closed = "local v local f = function() v = 1 end do local g <close> = x v = 'old' end";
    let expected = format!("?{:?}", OriginUnknownReason::MutableCapture);
    assert_eq!(
        last_arguments(&format!("{only_closed} sink(v)")),
        [expected]
    );
    // It can change any table.
    for source in [
        "local t do local g <close> = x t = {'old'} G = t end sink(t)",
        "local t for _ in f do t = {'old'} G = t break end sink(t)",
    ] {
        let argument = last_arguments(source).remove(0);
        assert!(!argument.contains("old"), "{source}: {argument}");
    }
    // Nothing to close, and a closure that nothing calls.
    let kept = "local v = 'old' do local a function f() v = a end end sink(v)";
    assert_eq!(last_arguments(kept), ["\"old\""]);

    let source = "local run = os.execute do local g <close> = x function f() run = g end end run()";
    let reason = format!("{:?}", CalleeUnresolvedReason::MutableCapture);
    assert_eq!(targets(&compile(source)), [reason]);
}

/// The arguments of the last call in the first nested function, changed by `change`.
fn changed(source: &str, change: impl Fn(&mut luad_core::model::Prototype)) -> Vec<String> {
    let mut chunk = compile(source);
    change(&mut chunk.main_proto.protos[0]);
    let (verdict, problems) = luad_dialect_lua54::validate_chunk_lua54(&chunk);
    assert_eq!(
        verdict,
        luad_core::Verdict::ValidForAnalysis,
        "{problems:?}"
    );
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let last = analysis.prototypes[0].calls.len() + analysis.prototypes[1].calls.len() - 1;
    arguments(&chunk).swap_remove(last)
}

#[test]
fn changed_instructions_are_described_as_lua_runs_them() {
    const K: u32 = 1 << 15;
    let register_a = |word: &mut u32, a: u32| *word = *word & !(0xff << 7) | a << 7;
    // Only a metamethod would get these operands in the other order.
    for (source, expected) in [
        ("function f(x) sink(x - 1) end", "(p0 SUB 1)"),
        ("function f(x) sink(x << 1) end", "(p0 SHL 1)"),
    ] {
        let swapped = changed(source, |proto| {
            let mut words = proto.instructions.iter_mut();
            let companion = words.find(|i| i.raw_word & 0x7f == Opcode54::Mmbini as u32);
            companion.expect("MMBINI").raw_word |= K;
        });
        assert_eq!(swapped, [expected]);
    }
    // The loop's body writes the register that counts the rounds left.
    let source = "function f() for i = 1, 10 do local a = 77 sink(i) end end";
    let counted = changed(source, |proto| {
        let load = proto.instructions.iter_mut().rev();
        let mut loads = load
            .filter(|i| i.raw_word & 0x7f == Opcode54::Loadi as u32 && i.raw_word >> 7 & 0xff == 4);
        register_a(&mut loads.next().expect("a = 77").raw_word, 1);
    });
    assert!(counted[0].contains("?Overwritten"), "{counted:?}");
    // Without a round, the loop's variable was never set.
    let source = "function f(n) for i = 5.0, n do end local a = n sink(a) end";
    let after = changed(source, |proto| {
        let mut moves = proto.instructions.iter_mut().rev();
        let last = moves.find(|i| i.raw_word & 0x7f == Opcode54::Move as u32);
        let word = &mut last.expect("the argument").raw_word;
        *word = *word & !(0xff << 16) | 4 << 16;
    });
    assert!(after[0].contains("?Overwritten"), "{after:?}");
    // No instruction can name the last of these upvalues, which is not `_ENV`.
    let source = "local other = 'wrong' function f() sink(_ENV) end";
    let expected = changed(source, |_| {});
    let many = changed(source, |proto| {
        let mut more = proto.upvalues[0].clone();
        (more.instack, more.idx) = (1, 0);
        proto.upvalues.resize(257, more);
    });
    assert_eq!(many, expected);
}

/// How many facts of a committed file match, for the same source compiled for `version`.
fn count_matches(version: &str, file: &str, query: &str) -> u64 {
    let root = luad_oracle::find_workspace_root();
    let path = root.join(format!("tests/fixtures/precompiled/{version}/{file}.luac"));
    let output = std::process::Command::new(luad_oracle::luad_binary_path())
        .args(["query", "-f", "json", "--where", query])
        .arg(path)
        .output()
        .expect("run luad");
    assert_eq!(output.status.code(), Some(0), "{version} {file}: {query}");
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    answer["data"]["count"].as_u64().expect("a count")
}

#[test]
fn queries_find_the_same_facts_as_on_lua51() {
    for (file, query, expected) in [
        ("hello", "callee.path == \"print\"", 1),
        ("tables", "callee.status == \"resolved-path\"", 1),
        ("closures", "call.target == \"proto:0/0\"", 1),
        ("closures", "origin.kind == \"literal\"", 2),
        ("tables", "origin.argument.index == 1", 1),
        ("tables", "string contains \"a\"", 6),
        ("closures", "mnemonic == \"CLOSURE\"", 3),
    ] {
        for version in ["lua51", "lua54"] {
            assert_eq!(
                count_matches(version, file, query),
                expected,
                "{version}: {query}"
            );
        }
    }
}
