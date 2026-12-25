//! `luad calls`: calls selected by name, described from bytecode and checked against source.

use std::path::Path;
use std::process::{Command, Output};

use luad_analysis::{
    list_calls, visit_calls, CallFilter, CallListing, CallNameMatch, CalleeResolution,
    CalleeUnresolvedReason, ListedCall, MAX_CALL_NAME,
};
use luad_core::diagnostic::Verdict;
use luad_core::model::{Chunk, ConstantValue};
use luad_dialect_lua51::{validate_chunk_lua51, Opcode51 as Op, RawInstruction51 as Raw};
use luad_oracle::{
    compile_and_parse_lua51, compile_and_parse_lua54, compile_source_lua51, find_workspace_root,
    luad_binary_path,
};
use serde_json::Value;

fn list(source: &str, names: &[&str]) -> CallListing {
    let chunk = compile_and_parse_lua51(source, true).expect("required official Lua 5.1.5");
    let names: Vec<String> = names.iter().map(ToString::to_string).collect();
    list_calls(&chunk, &names, false)
}

fn descriptions(listing: CallListing) -> Vec<String> {
    let calls = listing.calls.into_iter();
    calls.map(|call| call.expression).collect()
}

/// [`sinks`], for what Lua 5.4 does differently.
fn sinks_lua51(source: &str) -> Vec<String> {
    descriptions(list(source, &["sink"]))
}

/// Descriptions of the calls to `sink`, in file order. The same script compiled for Lua 5.4
/// has to give the same ones.
fn sinks(source: &str) -> Vec<String> {
    let found = sinks_lua51(source);
    let newer = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
    let newer = descriptions(list_calls(&newer, &["sink".to_string()], false));
    assert_eq!(newer, found, "Lua 5.4 differs on {source}");
    found
}

#[test]
fn operators_that_lua_54_added_are_written_as_in_lua() {
    for (argument, expected) in [
        ("x | y", "(x | y)"),
        ("x & 7", "(x & 7)"),
        ("7 & x", "(7 & x)"),
        ("x ~ y", "(x ~ y)"),
        ("~x", "~x"),
        ("x << 3", "(x << 3)"),
        ("3 << x", "(3 << x)"),
        ("x >> 3", "(x >> 3)"),
        ("3 >> x", "(3 >> x)"),
        ("x // 2", "(x // 2)"),
        ("2 // x", "(2 // x)"),
        ("x | 1 << 12", "(x | 4096)"),
    ] {
        let source = format!("sink({argument})");
        let chunk = compile_and_parse_lua54(&source, true).expect("required official Lua 5.4");
        let found = descriptions(list_calls(&chunk, &["sink".to_string()], false));
        assert_eq!(found, [format!("sink({expected})")], "{source}");
    }
}

/// Stripped files don't keep the name, but `_ENV` is always the first upvalue.
#[test]
fn the_table_of_globals_keeps_its_name_in_a_stripped_file() {
    let source = "sink(_ENV); local other = {}; function f(x) sink(x or _ENV, other) end";
    for stripped in [false, true] {
        let chunk = compile_and_parse_lua54(source, stripped).expect("required official Lua 5.4");
        let found = descriptions(list_calls(&chunk, &["sink".to_string()], false));
        assert_eq!(found[0], "sink(_ENV)");
        assert!(
            found[1].starts_with("sink(<_ENV | param[0]>, "),
            "{found:?}"
        );
    }
}

#[test]
fn arguments_are_described_in_lua_terms() {
    for (source, expected) in [
        ("sink()", "sink()"),
        (
            "sink('a\\n', 1.5, true, nil)",
            r#"sink("a\n", 1.5, true, nil)"#,
        ),
        ("sink(x.y['a b'][2])", r#"sink(x.y["a b"][2])"#),
        ("sink(-x + #y * 2, not z)", "sink((-x + (#y * 2)), not z)"),
        ("sink('rm ' .. x .. ' -f')", r#"sink("rm " .. x .. " -f")"#),
        ("sink(('ls %s'):format(x))", r#"sink(("ls %s"):format(x))"#),
        ("sink('a' .. 'b' .. x .. 'c')", r#"sink("ab" .. x .. "c")"#),
        ("sink(x:y(1))", "sink(x:y(1))"),
        ("sink(f(1), g(h(2)))", "sink(f(1), g(h(2)))"),
        ("sink(1, f())", "sink(1, f())"),
        ("local a, b = f() sink(b)", "sink(f()<result 2>)"),
        ("sink(...)", "sink(...)"),
        ("sink(1, ...)", "sink(1, ...)"),
        ("sink({x, 'b', f(1)})", r#"sink({x, "b", f(1)})"#),
        ("sink({f(1), g(2), ...})", "sink({f(1), g(2), ...})"),
        ("sink({}, {'a'})", r#"sink({}, {"a"})"#),
        ("sink({{'a'}, {'b'}})", r#"sink({{"a"}, {"b"}})"#),
        ("sink({cmd = x})", "sink({cmd = x})"),
        (
            "local s = require 'os'.execute sink(s)",
            "sink(require(\"os\").execute)",
        ),
        ("sink(function() end)", "sink(function 0/0)"),
        ("local a = 1 if x then a = 2 end sink(a)", "sink(<1 | 2>)"),
    ] {
        assert_eq!(sinks(source), [expected], "{source}");
    }
    assert_eq!(
        sinks("function f(a, b) sink(b, a.c) end"),
        ["sink(param[1], param[0].c)"]
    );
    assert_eq!(
        sinks("function f(a) return function(b) sink(a, b) end end"),
        ["sink(0/0:param[0], param[0])"]
    );
}

/// Two programs that do different things must not look the same.
#[test]
fn an_expression_keeps_the_parentheses_it_needs() {
    for source in [
        "sink((a .. b):gsub(c, d))",
        "sink(a .. b:gsub(c, d))",
        "sink((a .. b).c)",
        "sink((a .. b)(c))",
        "sink(((a .. b) + c))",
        "sink(#(a .. b))",
        "sink(#a .. b)",
        "sink((#a).b)",
        "sink(#a.b)",
        "sink(-(a .. b))",
        "sink(-(-a))",
        "sink(not not a)",
        "sink(((-a) ^ b))",
        "sink(-(a ^ b))",
        "sink((-a + b))",
        "sink(({a})[1])",
        "sink((nil).a)",
        "sink((a + (b .. c)))",
        "sink(((-2) ^ a))",
        "sink((2 ^ -a))",
        "sink((a .. b) .. c)",
        "sink(((a .. b) .. c) .. d)",
        "sink(a .. b .. c)",
    ] {
        let older = compile_and_parse_lua51(source, true).expect("required official Lua 5.1");
        let newer = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
        for chunk in [older, newer] {
            assert_eq!(expressions(&chunk).last().unwrap(), source);
        }
    }
    // Both branches give the same text, so it stands for one value.
    let joined = r#"local s if a then s = "a" .. "b" .. x else s = "ab" .. x end "#;
    let counted = "local n if a then n = #a else n = #a end ";
    let negative = "local n if a then n = -1 else n = -1 end ";
    let cases = [
        (
            joined,
            "sink(s:gsub(c, d))",
            r#"sink(("ab" .. x):gsub(c, d))"#,
        ),
        (joined, "sink(#s)", r#"sink(#("ab" .. x))"#),
        (joined, "sink(s + 1)", r#"sink((("ab" .. x) + 1))"#),
        (joined, "sink(s .. c)", r#"sink(("ab" .. x) .. c)"#),
        (joined, "sink(s)", r#"sink("ab" .. x)"#),
        (counted, "sink(n ^ b)", "sink(((#a) ^ b))"),
        (counted, "sink(n:c())", "sink((#a):c())"),
        (negative, "sink(-n)", "sink(-(-1))"),
        (negative, "sink(n ^ b)", "sink(((-1) ^ b))"),
        ("local n = -1 ", "sink(-n, b)", "sink(-(-1), b)"),
        (
            "local function f() end ",
            "sink(f.a)",
            "sink((function 0/0).a)",
        ),
    ];
    for (setup, call, expected) in cases {
        let source = format!("{setup}{call}");
        let older = compile_and_parse_lua51(&source, true).expect("required official Lua 5.1");
        let newer = compile_and_parse_lua54(&source, true).expect("required official Lua 5.4");
        for chunk in [older, newer] {
            assert_eq!(expressions(&chunk).last().unwrap(), expected, "{source}");
        }
    }
}

/// Choices inside choices have more texts than anyone can read, so a description looks at only
/// so many values.
#[test]
fn many_choices_inside_operators_are_cut_short() {
    let step = "if a then t = t - 1 end t = g(t + t, 7) ";
    let source = format!("local t = f(a) {} sink(t)", step.repeat(12));
    let start = std::time::Instant::now();
    let chunk = compile_and_parse_lua51(&source, true).expect("required official Lua 5.1");
    assert!(!expressions(&chunk).is_empty());
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
}

/// A `__newindex`, `__index` or operator of another value may change a table that it is given.
#[test]
fn tables_that_a_metamethod_was_given_are_not_described() {
    let kept = r#"sink({"a"})"#;
    let assert_unknown = |source: &str| {
        for chunk in [
            compile_and_parse_lua51(source, true).expect("required official Lua 5.1"),
            compile_and_parse_lua54(source, true).expect("required official Lua 5.4"),
        ] {
            let shown = expressions(&chunk).pop().unwrap();
            assert!(shown.starts_with("sink("), "{source}: {shown}");
            assert_ne!(shown, kept, "{source}");
        }
    };
    let assert_unknown_inside = |source: &str| {
        for shown in sinks(source) {
            assert!(!shown.contains(r#""a""#), "{source}: {shown}");
        }
    };
    let given = [
        "o.k = t",
        "o[t] = 1",
        "local x = o[t]",
        "local x = o + t",
        "local x = o .. t",
        "local x = o < t",
        "G = t",
        "local u = {} f(u) u.k = t",
        "local u = {} G = u u.k = t",
        "local u, v = {}, {} v.u = u f(v) u.k = t",
        "local u, v = {}, {} v.u = u f(v.u) u.k = t",
        "local u = {} local function g() return u end g() u.k = t",
        "local u = {k = t} o.u = u",
        "local u = f() u.k = t",
        "local u = ... u.k = t",
        "for _, u in f() do u.k = t end",
        "local u = {} u:init() u.k = t",
        "local v = {k = t} local x = o + v.k",
        "local v = {t} local x = o + v[1]",
        "local v = {k = t} o.k = v.k",
        "local u = t if b then u = b end local x = o + u",
        "local u = t u = b or u local x = o + u",
        "local u = t u = b and u local x = o[u]",
        "local x = t < 1",
        "local x = 1 >= t",
        // The metamethod finds the table by itself.
        "local function g() return t end local x = o + 1",
        "local function g() return t end local x = o.k",
        "local function g() return t end local x = global",
        "local g = {function() return t end} local x = -o",
        "local u = {t} local w = {u} o.k = w local x = #o",
    ];
    // Reading the global `sink` can run a metamethod too, so the call is also made without.
    for code in given {
        for (named, sink) in [("local o = o", "sink"), ("local o, s = o, sink", "s")] {
            assert_unknown(&format!("{named} local t = {{'a'}} {code} {sink}(t)"));
        }
    }
    // What the table goes into was there before, and may be one of several things.
    for (before, code) in [
        ("local u = o or {}", "u.k = t"),
        ("local u = {} if b then u = o end", "u.k = t"),
        ("local u if b then u = {} else u = o end", "u.k = t"),
        ("local u = {} for i = 1, 2 do u.k = 1 u = o end", "u.k = t"),
        ("local u = {} f(u)", "u.k = t"),
        ("local u = {} f(u) local v = u", "v.k = t"),
        ("local u = {} local x = o + u", "u.k = t"),
        ("local u = {} local v = b or u", "u.k = t local x = o + v"),
        ("local u = {} local v = u or b", "u.k = t local x = o + v"),
        ("local u = {} local v = b and u", "u.k = t local x = o[v]"),
        ("local u = {{}} local v = u[1]", "v.k = t local x = o + u"),
        ("local u = {{}} local v = u[1] f(u)", "v.k = t"),
        ("local u = {m = f} u:m()", "u.k = t"),
        (
            "local u = {} local g = function() return u end g()",
            "u.k = t",
        ),
        (
            "local u local g = function() return u end g()",
            "u = t local x = #o",
        ),
        (
            "",
            "do local u local g = function() return u end g(g) u = t end local x = -o",
        ),
    ] {
        assert_unknown(&format!(
            "local o, s = o, sink {before} local t = {{'a'}} {code} s(t)"
        ));
    }
    // The same for a table inside the one that is shown.
    for (setup, code) in [
        ("local u = {t}", "local x = o + t"),
        ("local u = {k = t}", "local x = o[t]"),
        ("local u = {k = t}", "o.k = t"),
        ("local v = {t} local u = {v}", "local x = o .. t"),
        ("local u = {t}", "local x = o + u[1]"),
        // Another table has it too.
        ("local u, w = {t}, {t}", "local x = o + w"),
        ("local u, w = {t}, {} local x = o + w", "w.k = t"),
        (
            "local u, w = {t}, {} for i = 1, 2 do w = {w, t} end",
            "local x = o + w",
        ),
        // In a table, its own `SELF` gives it out.
        ("local u = {t, m = f}", "local x = o + u:m()"),
    ] {
        let source = format!("local o = o local t = {{'a'}} {setup} {code} sink(u)");
        for chunk in [
            compile_and_parse_lua51(&source, true).expect("required official Lua 5.1"),
            compile_and_parse_lua54(&source, true).expect("required official Lua 5.4"),
        ] {
            let shown = expressions(&chunk).pop().unwrap();
            assert!(!shown.contains(r#""a""#), "{source}: {shown}");
        }
    }
    // The register that gets a table from inside another one had that other one.
    for from in ["u[1]", "u.k"] {
        assert_unknown_inside(&format!(
            "local v function F() local o, s, u = o, sink
            do local t = {{'a'}} u = {{t, k = t}} v = t end
            local x, y, z = 1, 2, 3 u = {from} local w = o + 1 s(u) end"
        ));
    }
    // By way of a variable of an outer function.
    for code in [
        "v = {k = t} local x = o + v.k",
        "v = t local x = o + 1",
        "v.k = t local x = o + v.k",
    ] {
        let source =
            format!("local v = {{}} function F() local t = {{'a'}} {code} sink(t) end F()");
        for found in sinks(&source) {
            assert_ne!(found, kept, "{source}");
        }
    }
    // A table without a metatable, and what looks at the table alone.
    let kept_by = [
        "local u = {} u.k = t",
        "local u = {} f() u.k = t",
        "local u = {{}, t}",
        "local u, v = {}, {} v.u = u u.k = t",
        "local x = #t",
        "local x = not t",
        "o.k = 1",
        "local x = o + 1 local y = global",
        "local u = {t} local v = u[1] local x = o + 1",
        "local u = {} u.k = t local x = o.k",
        "do local v = 1 f(function() return v end) end local x = o + 1",
    ];
    for code in kept_by {
        let source = format!("local o = o local t = {{'a'}} {code} sink(t)");
        assert_eq!(sinks(&source), [kept], "{source}");
    }
    for source in [
        // A closure had a variable in the register that the table gets.
        "local o = o do local v = 1 f(function() return v end) end local t = {'a'} local x = o + 1 sink(t)",
        "local o = o local u if b then u = {} else u = {1} end local t = {'a'} u.k = t local x = o + 1 sink(t)",
    ] {
        assert_eq!(sinks(source), [kept], "{source}");
    }
}

/// Bytecode that `luac` would not write can use a register that held a new table before.
#[test]
fn a_register_that_held_a_new_table_may_hold_another_value() {
    type Code = fn(&dyn Fn(&str) -> u32) -> Vec<u32>;
    let cases: [Code; 4] = [
        // A register copied to itself, whose table a global has.
        |k| {
            vec![
                Raw::encode_iabc(Op::NewTable, 1, 0, 0),
                Raw::encode_iabx(Op::SetGlobal, 1, k("o")),
                Raw::encode_iabc(Op::Move, 1, 1, 0),
            ]
        },
        // The test leaves `o` in R(1).
        |k| {
            vec![
                Raw::encode_iabc(Op::NewTable, 2, 0, 0),
                Raw::encode_iabx(Op::GetGlobal, 1, k("o")),
                Raw::encode_iabc(Op::TestSet, 1, 2, 0),
                Raw::encode_iasbx(Op::Jmp, 0, 0),
            ]
        },
        // `__concat` returns something that stays in R(1).
        |k| {
            vec![
                Raw::encode_iabc(Op::NewTable, 1, 0, 0),
                Raw::encode_iabx(Op::GetGlobal, 2, k("o")),
                Raw::encode_iabc(Op::Concat, 3, 1, 2),
            ]
        },
        // The function called uses R(1) for its own values.
        |k| {
            vec![
                Raw::encode_iabx(Op::GetGlobal, 0, k("f")),
                Raw::encode_iabc(Op::NewTable, 1, 0, 0),
                Raw::encode_iabc(Op::Call, 0, 1, 1),
            ]
        },
    ];
    for (case, setup) in cases.into_iter().enumerate() {
        let chunk = chunk_with(&["a", "o", "f", "sink", "k"], |k| {
            let mut code = setup(k);
            code.extend([
                Raw::encode_iabx(Op::GetGlobal, 4, k("sink")),
                Raw::encode_iabc(Op::NewTable, 5, 1, 0),
                Raw::encode_iabx(Op::LoadK, 6, k("a")),
                Raw::encode_iabc(Op::SetList, 5, 1, 1),
                Raw::encode_iabc(Op::SetTable, 1, 256 + k("k") as u16, 5),
                Raw::encode_iabc(Op::Call, 4, 2, 1),
                Raw::encode_iabc(Op::Return, 0, 1, 0),
            ]);
            code
        });
        let shown = expressions(&chunk).pop().unwrap();
        assert!(
            shown.starts_with("sink(") && !shown.contains(r#""a""#),
            "{case}: {shown}"
        );
    }
}

/// Lua 5.4 tells whole numbers apart that are the same as a float.
#[test]
fn large_whole_keys_are_not_the_same() {
    let keys = |source: &str| {
        let chunk = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
        expressions(&chunk).pop().unwrap()
    };
    assert_eq!(
        keys("sink({[9007199254740992] = 'a', [9007199254740993] = 'b'})"),
        r#"sink({[9007199254740992] = "a", [9007199254740993] = "b"})"#
    );
    assert_eq!(
        keys("sink({[9007199254740993] = 'a', [9007199254740992.0] = 'b'})"),
        r#"sink({[9007199254740993] = "a", [9007199254740992.0] = "b"})"#
    );
    assert_eq!(
        keys("sink({[2] = 'a', [2.0] = 'b'})"),
        r#"sink({[2.0] = "b"})"#
    );
}

/// A call may change any table it can reach, so only a table nobody else holds keeps its
/// contents.
#[test]
fn tables_that_a_call_could_change_are_not_described() {
    let kept = r#"sink({"a", f()})"#;
    assert_eq!(sinks("sink({'a', f()})"), [kept]);
    assert_eq!(sinks("sink({'a', (f())})"), [kept]);
    assert_eq!(sinks("local t = {'a', (f())} sink(t)"), [kept]);
    let kept = r#"sink({"a"})"#;
    assert_eq!(sinks("local t = {'a'} G.x = 1 sink(t)"), [kept]);
    // Nothing but this function's own registers holds the table.
    assert_eq!(sinks("local t = {'a'} local u = t f() sink(t)"), [kept]);
    assert_eq!(sinks("local t = {'a'} local n = t.x f() sink(t)"), [kept]);
    for source in [
        "local t = {'a'} g(t) sink(t)",
        "local t = {'a'} G = t f() sink(t)",
        "local t = {'a'} G.t = t f() sink(t)",
        "local t = {'a'} local u = {t} f() sink(t)",
        "local t = {'a'} local function g() t[1] = 'b' end g() sink(t)",
        "local t = {'a'} up = function() return t end f() sink(t)",
        "local t = {'a'} repeat f() sink(t) g(t) until x",
        "local t = {'a'} while x do f() sink(t) G = t end",
        "local t = {'a'} if x then G = t end f() sink(t)",
        "local t = {'a'} setmetatable(t, m) f() sink(t)",
        "local t = {'a'} for _, v in pairs(t) do end f() sink(t)",
        "local t = {'a'} t[1] = 'b' f() sink(t)",
        "local t = {'a'} t[x] = t f() sink(t)",
        "local t = {'a'} local o = {t} o[1][1] = 'b' sink(t)",
        "local t = {'a'} local o = {k = t} o.k[1] = 'b' sink(t)",
        "local t = {'a'} G = t G[1] = 'b' sink(t)",
        "local t = {'a'} for _ in function(s) s[1] = 'b' end, t do end sink(t)",
        "local t = {'a'} G = t for _ in g do sink(t) end",
    ] {
        let found = sinks(source);
        assert!(!found.is_empty(), "{source}");
        for found in found {
            assert!(!found.contains("\"a\""), "{source}: {found}");
        }
    }
    // Named fields follow the same rule.
    for source in [
        "local t local function g() t.k = 'b' end t = {k = 'a'} g() sink(t)",
        "local t = {k = 'a'} o[t] = true next(o).k = 'b' sink(t)",
        "local t = {k = 'a'} t[t] = true next(t).k = 'b' sink(t)",
        "local k, t, i = 1, {}, {'a'} t[k] = i local u = t[1] t.x = i u[1] = 'b' sink(t)",
        "local i local function g() i[1] = 'b' end i = {'a'} local t = {k = i} g() sink(t)",
        "local t while x do t = {k = 'a'} if g then g() end g = function() t.k = 'b' end end \
         local u = {k = 'a'} o[1] = u g() sink(u)",
    ] {
        let found = sinks(source);
        assert!(!found.is_empty(), "{source}");
        for found in found {
            assert!(!found.contains("\"a\""), "{source}: {found}");
        }
    }
    // A closure made after the call, or of another variable, changes nothing.
    for source in [
        "local t = {k = 'a'} f() sink(t) G = function() return t end",
        "local u G = function() return u end local t = {k = 'a'} f() sink(t)",
    ] {
        assert_eq!(sinks(source), [r#"sink({k = "a"})"#], "{source}");
    }
    // Lua stores the first 50 entries before it evaluates the 51st. The table is still
    // private then, but `f` can change another table it already holds.
    let rest = "1, ".repeat(49);
    let [kept] = &sinks(&format!("sink({{'a', {rest} (f())}})"))[..] else {
        panic!()
    };
    assert!(kept.starts_with(r#"sink({"a", 1"#) && kept.ends_with("f()})"));
    let source = format!("local i = {{'a'}} G = i sink({{i, {rest} (f())}})");
    let [changed] = &sinks(&source)[..] else {
        panic!()
    };
    assert!(
        changed.starts_with("sink({<unsupported-value>, 1"),
        "{changed}"
    );
}

#[test]
fn names_match_whole_parts_from_the_end() {
    let source = "
        os.execute('1') myos.execute('2') execute('3') a.os.execute('4') os.execute2('5')
        local run = os.execute run('6')
        local sys = require 'luci.sys' sys.exec('7')
        t[i].execute('8') t[i]:execute('9') t[i]('10') pcall(os.execute, '11')
        pcall(sys.exec, '12')";
    let found = |names: &[&str]| -> Vec<(CallNameMatch, String)> {
        let calls = list(source, names).calls.into_iter();
        calls
            .map(|call| {
                let digits = call.expression.chars().filter(char::is_ascii_digit);
                (call.matched.expect("a requested name"), digits.collect())
            })
            .collect()
    };
    use CallNameMatch::{Argument, LastPart, Name};
    let row = |matched, digits: &str| (matched, digits.to_string());
    assert_eq!(
        found(&["os.execute"]),
        [
            row(Name, "1"),
            row(Name, "4"),
            row(Name, "6"),
            row(LastPart, "8"),
            row(LastPart, "9"),
            row(Argument, "11"),
        ]
    );
    assert_eq!(found(&["sys.exec"]), [row(Name, "7"), row(Argument, "12")]);
    let listing = list(source, &["os.execute"]);
    assert_eq!(listing.unnamed.values().sum::<usize>(), 1, "t[i]('10')");
    assert_eq!(listing.call_sites, 13);
    let chunk = compile_and_parse_lua51(source, true).unwrap();
    let with_unnamed = list_calls(&chunk, &["os.execute".to_string()], true);
    let extra = with_unnamed.calls.iter();
    let extra: Vec<&str> = extra
        .filter(|call| call.matched == Some(CallNameMatch::Unnamed))
        .map(|call| call.expression.as_str())
        .collect();
    assert_eq!(extra, [r#"<dynamic-key>("10")"#]);
    assert_eq!(with_unnamed.calls.len(), listing.calls.len() + 1);
    let long = format!("{}.execute", "a".repeat(MAX_CALL_NAME));
    assert!(list_calls(&chunk, &[long], false).calls.is_empty());
}

/// A function without one known name is described by what it is, and counted by that.
#[test]
fn functions_without_a_name_are_described() {
    use CallNameMatch::{LastPart, OneOf, Unnamed};
    for (source, expected, reason, matched) in [
        (
            "function f(a) a(1) end",
            "param[0](1)",
            Some("parameter"),
            None,
        ),
        (
            "function f(a) return function() a(1) end end",
            "0/0:param[0](1)",
            Some("parameter"),
            None,
        ),
        ("g()(1)", "g()(1)", Some("call-result"), None),
        (
            "local r = x and os.execute or io.popen r(1)",
            "<io.popen | os.execute>(1)",
            None,
            Some(OneOf),
        ),
        (
            "local r = x and y or io.popen r(1)",
            "<io.popen | y>(1)",
            None,
            None,
        ),
        (
            "function f(a) local r = x and a or os.execute r(1) end",
            "<os.execute | param[0]>(1)",
            Some("parameter"),
            Some(OneOf),
        ),
        (
            "function f(a) local r = x and a.execute or y r(1) end",
            "<param[0].execute | y>(1)",
            None,
            Some(LastPart),
        ),
        (
            "local r = x and os or io r.execute(1)",
            "<io | os>.execute(1)",
            None,
            Some(OneOf),
        ),
        (
            "local r = x and io or nixio r.execute(1)",
            "<io | nixio>.execute(1)",
            None,
            None,
        ),
        (
            "function f(a) a.b.execute(1) end",
            "param[0].b.execute(1)",
            None,
            Some(LastPart),
        ),
    ] {
        let chunk = compile_and_parse_lua51(source, true).unwrap();
        let listing = list_calls(&chunk, &["os.execute".to_string()], true);
        let every = list_calls(&chunk, &[], false);
        let last = every.calls.last().expect("the call under test");
        assert_eq!(last.expression, expected, "{source}");
        let counted: Vec<_> = listing
            .unnamed
            .iter()
            .map(|(r, n)| (r.as_str(), *n))
            .collect();
        assert_eq!(
            counted,
            reason.map(|r| (r, 1)).into_iter().collect::<Vec<_>>(),
            "{source}"
        );
        let found: Vec<_> = listing.calls.iter().map(|call| call.matched).collect();
        let matched = matched.or(reason.map(|_| Unnamed));
        assert_eq!(
            found,
            matched.map(Some).into_iter().collect::<Vec<_>>(),
            "{source}"
        );
    }
}

/// A valid chunk with these strings as constants and this code. `code` gets each string's
/// constant number.
fn chunk_with(strings: &[&str], code: impl Fn(&dyn Fn(&str) -> u32) -> Vec<u32>) -> Chunk {
    let chunk = unchecked_chunk_with(strings, code);
    let (verdict, problems) = validate_chunk_lua51(&chunk);
    assert_eq!(verdict, Verdict::ValidForParser, "{problems:?}");
    chunk
}

fn unchecked_chunk_with(
    strings: &[&str],
    code: impl Fn(&dyn Fn(&str) -> u32) -> Vec<u32>,
) -> Chunk {
    // The nested function captures R(0), for the test that needs a closure.
    let quoted: Vec<String> = strings.iter().map(|s| format!("{s:?}")).collect();
    let source = format!(
        "local t; local u = function() t[1] = 'b' end; local v = {{{}}}; f(1, 2, 3, 4, 5)",
        quoted.join(", ")
    );
    let mut chunk = compile_and_parse_lua51(&source, true).unwrap();
    let proto = &mut chunk.main_proto;
    let constant = |name: &str| {
        let found = proto.constants.iter().position(|constant| {
            matches!(&constant.value, ConstantValue::ShortString(value) if value.as_str() == name)
        });
        found.unwrap() as u32
    };
    let template = proto.instructions[0].clone();
    let words = code(&constant).into_iter().enumerate();
    proto.instructions = words
        .map(|(pc, raw_word)| {
            let mut word = template.clone();
            word.id = luad_core::StableId::instruction(proto.path.clone(), pc);
            (word.pc, word.raw_word) = (pc, raw_word);
            word.raw_hex = template.raw_hex.clone();
            word
        })
        .collect();
    chunk
}

fn expressions(chunk: &Chunk) -> Vec<String> {
    let calls = list_calls(chunk, &[], false).calls;
    calls.into_iter().map(|call| call.expression).collect()
}

/// `x:f()` hides an argument, so it is only used when the lookup really supplied it.
#[test]
fn an_argument_is_hidden_only_when_the_method_lookup_supplied_it() {
    let strings = ["os", "execute", "id", "a b", "g"];
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    let ret = abc(Op::Return, 0, 1, 0);
    type Code<'a> = &'a dyn Fn(&dyn Fn(&str) -> u32) -> Vec<u32>;
    let lookup = |k: &dyn Fn(&str) -> u32, name| {
        [
            abx(Op::GetGlobal, 0, k("os")),
            abc(Op::SelfOp, 0, 0, 256 + k(name) as u16),
        ]
    };
    let call = abc(Op::Call, 0, 2, 1);
    let cases: [(Code<'_>, &str); 8] = [
        (
            &|k| [&lookup(k, "execute")[..], &[call, ret]].concat(),
            "os:execute()",
        ),
        // The argument is replaced.
        (
            &|k| {
                let id = abx(Op::LoadK, 1, k("id"));
                [&lookup(k, "execute")[..], &[id, call, ret]].concat()
            },
            r#"os.execute("id")"#,
        ),
        // The function is called from another register.
        (
            &|k| {
                let copied = [
                    abc(Op::Move, 2, 0, 0),
                    abx(Op::LoadK, 3, k("id")),
                    abc(Op::Call, 2, 2, 1),
                    ret,
                ];
                [&lookup(k, "execute")[..], &copied].concat()
            },
            r#"os.execute("id")"#,
        ),
        // A second lookup replaces the function.
        (
            &|k| {
                let field = abc(Op::GetTable, 0, 0, 256 + k("g") as u16);
                [&lookup(k, "execute")[..], &[field, call, ret]].concat()
            },
            "os.execute.g(os)",
        ),
        // Not a name that can follow a colon.
        (
            &|k| [&lookup(k, "a b")[..], &[call, ret]].concat(),
            r#"os["a b"](os)"#,
        ),
        // One way to the call skips the lookup.
        (
            &|k| {
                let [object, method] = lookup(k, "execute");
                let around = [abc(Op::Test, 0, 0, 0), Raw::encode_iasbx(Op::Jmp, 0, 1)];
                [&[object][..], &around, &[method, call, ret]].concat()
            },
            "<os | os.execute>(<nil | os>)",
        ),
        // The same on an object without a name.
        (
            &|k| {
                let object = abc(Op::Move, 0, 5, 0);
                let method = abc(Op::SelfOp, 0, 0, 256 + k("a b") as u16);
                vec![object, method, call, ret]
            },
            r#"(nil)["a b"](nil)"#,
        ),
        (
            &|k| {
                let object = abc(Op::Move, 0, 5, 0);
                let method = abc(Op::SelfOp, 0, 0, 256 + k("execute") as u16);
                let copied = [
                    abc(Op::Move, 2, 0, 0),
                    abx(Op::LoadK, 3, k("id")),
                    abc(Op::Call, 2, 2, 1),
                    ret,
                ];
                [&[object, method][..], &copied].concat()
            },
            r#"(nil).execute("id")"#,
        ),
    ];
    for (code, expected) in cases {
        let found = expressions(&chunk_with(&strings, code));
        assert_eq!(found, [expected]);
    }
}

#[test]
fn loop_variables_are_described_by_what_the_loop_goes_over() {
    for (source, expected) in [
        (
            "for _, v in ipairs(t) do sink(v) end",
            "sink(<item 2 of ipairs(t)>)",
        ),
        (
            "for k, v in pairs(x.y) do g() sink('rm ' .. v) end",
            r#"sink("rm " .. <item 2 of pairs(x.y)>)"#,
        ),
        (
            "for k in next, t do sink(k) end",
            "sink(<item 1 of next, t>)",
        ),
        (
            "for i = 1, #t do sink(i) end",
            "sink(<number from 1 to #t>)",
        ),
        (
            "for i = 9, x, -2 do g() sink(i) end",
            "sink(<number from 9 to x by -2>)",
        ),
        (
            "for i = 1, 2 do for j = i, 3 do g() end sink(i) end",
            "sink(<number from 1 to 2>)",
        ),
        // The outer loop changes where the inner one starts.
        (
            "local s = 1 while x do for i = s, 9 do sink(i) end s = 2 end",
            "sink(<number from <1 | 2> to 9>)",
        ),
        (
            "local v for _, w in ipairs(t) do v = w end sink(v)",
            "sink(<<item 2 of ipairs(t)> | nil>)",
        ),
        (
            "local s = 1 while x do for i = s, 9 do sink(i) end s = 2 end",
            "sink(<number from <1 | 2> to 9>)",
        ),
        // The iterator is called each time round and could change the table.
        (
            "local a = {'a'} up = a for v in f do sink(a) end",
            "sink(<unsupported-value>)",
        ),
        (
            "local x if y then x = 'a' end sink(x)",
            r#"sink(<"a" | nil>)"#,
        ),
    ] {
        assert_eq!(sinks(source), [expected], "{source}");
    }
    // Lua 5.1 puts a table called `arg` after the parameters. In 5.4 it is a global.
    assert_eq!(
        sinks_lua51("function f(...) sink(arg) end"),
        ["sink(<missing-definition>)"]
    );
    let listing = list("for _, f in ipairs(t) do f(x) end", &["os.execute"]);
    let unnamed: Vec<_> = listing.unnamed.into_iter().collect();
    assert_eq!(unnamed, [("loop-variable".to_string(), 1)]);
}

/// Only going round again sets a numeric loop's variable.
#[test]
fn a_numeric_loop_that_never_runs_leaves_its_variable_alone() {
    let chunk = chunk_with(&["x", "sink"], |k| {
        let k = |name| k(name);
        vec![
            Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
            Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
            Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
            Raw::encode_iabx(Op::LoadK, 3, k("sink")),
            Raw::encode_iasbx(Op::ForPrep, 0, 0),
            Raw::encode_iasbx(Op::ForLoop, 0, 2),
            Raw::encode_iabx(Op::GetGlobal, 4, k("sink")),
            Raw::encode_iasbx(Op::Jmp, 0, 2),
            Raw::encode_iabx(Op::GetGlobal, 4, k("x")),
            Raw::encode_iasbx(Op::Jmp, 0, 0),
            Raw::encode_iabc(Op::Move, 5, 3, 0),
            Raw::encode_iabc(Op::Call, 4, 2, 1),
            Raw::encode_iabc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(
        expressions(&chunk),
        [r#"<sink | x>(<"sink" | <number from x to x by x>>)"#]
    );
}

/// Valid bytecode can use a loop's registers in ways that the compiler never does.
#[test]
fn loops_that_a_compiler_would_not_write_are_not_misdescribed() {
    let strings = ["sink", "x", "y", "1"];
    type Code = fn(&dyn Fn(&str) -> u32) -> Vec<u32>;
    let cases: [(Code, &str); 11] = [
        // `FORPREP` leaves the start minus the step in the counter.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 3, k("x")),
                    Raw::encode_iasbx(Op::ForPrep, 1, 0),
                    Raw::encode_iabc(Op::Call, 0, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // The step taken off is not the step added, so the first value is not the start.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 0),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("y")),
                    Raw::encode_iasbx(Op::ForLoop, 0, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("sink")),
                    Raw::encode_iabc(Op::Call, 2, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // The step is "x or y" both times, but not the same one.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("y")),
                    Raw::encode_iabc(Op::Test, 0, 0, 0),
                    Raw::encode_iasbx(Op::Jmp, 0, 1),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 4),
                    Raw::encode_iabx(Op::GetGlobal, 4, k("sink")),
                    Raw::encode_iabc(Op::Move, 5, 3, 0),
                    Raw::encode_iabc(Op::Call, 4, 2, 1),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iasbx(Op::ForLoop, 0, -5),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // `FORPREP` turns a limit that is a string into a number.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::LoadK, 1, k("1")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 0),
                    Raw::encode_iasbx(Op::ForLoop, 0, -1),
                    Raw::encode_iabx(Op::GetGlobal, 3, k("sink")),
                    Raw::encode_iabc(Op::Move, 4, 1, 0),
                    Raw::encode_iabc(Op::Call, 3, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // `CONCAT` leaves what it has joined so far in its operands' registers.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::LoadK, 1, k("1")),
                    Raw::encode_iabc(Op::Concat, 2, 0, 1),
                    Raw::encode_iabx(Op::GetGlobal, 3, k("sink")),
                    Raw::encode_iabc(Op::Move, 4, 0, 0),
                    Raw::encode_iabc(Op::Call, 3, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::LoadK, 1, k("1")),
                    Raw::encode_iabc(Op::Concat, 2, 0, 1),
                    Raw::encode_iabc(Op::Call, 0, 1, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "<overwritten>()",
        ),
        // `SELF` copies the table over its key.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
                    Raw::encode_iabx(Op::GetGlobal, 4, k("x")),
                    Raw::encode_iabx(Op::LoadK, 2, k("y")),
                    Raw::encode_iabc(Op::SelfOp, 1, 4, 2),
                    Raw::encode_iabc(Op::Call, 0, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<dynamic-key>)",
        ),
        // `SELF` copies the mark that `FORPREP` left in R(1) over the step in R(2).
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("y")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 0),
                    Raw::encode_iabc(Op::SelfOp, 1, 1, 256 + k("x") as u16),
                    Raw::encode_iasbx(Op::ForLoop, 0, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("sink")),
                    Raw::encode_iabc(Op::Call, 2, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // The loop puts its variable where its limit is.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("y")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 4),
                    Raw::encode_iabx(Op::GetGlobal, 4, k("sink")),
                    Raw::encode_iabc(Op::Move, 5, 3, 0),
                    Raw::encode_iabc(Op::Call, 4, 2, 1),
                    Raw::encode_iabc(Op::Move, 1, 3, 0),
                    Raw::encode_iasbx(Op::ForLoop, 0, -5),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // And where its step is.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("y")),
                    Raw::encode_iasbx(Op::ForPrep, 0, 4),
                    Raw::encode_iabx(Op::GetGlobal, 4, k("sink")),
                    Raw::encode_iabc(Op::Move, 5, 3, 0),
                    Raw::encode_iabc(Op::Call, 4, 2, 1),
                    Raw::encode_iabc(Op::Move, 2, 3, 0),
                    Raw::encode_iasbx(Op::ForLoop, 0, -5),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(<overwritten>)",
        ),
        // The loop has ended, so its first variable is nil.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabx(Op::GetGlobal, 1, k("y")),
                    Raw::encode_iabc(Op::TForLoop, 0, 0, 1),
                    Raw::encode_iasbx(Op::Jmp, 0, -2),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("sink")),
                    Raw::encode_iabc(Op::Call, 2, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            "sink(nil)",
        ),
    ];
    for (code, expected) in cases {
        assert_eq!(expressions(&chunk_with(&strings, code)), [expected]);
    }
}

/// `CONCAT` and `FORPREP` change registers in place, also ones that a closure holds.
#[test]
fn a_captured_variable_changed_in_place_is_not_known() {
    let in_place = [
        Raw::encode_iabc(Op::Concat, 2, 0, 1),
        Raw::encode_iasbx(Op::ForPrep, 0, 0),
    ];
    for (captured, replacement) in [("a", in_place[0]), ("b", in_place[1])] {
        let source = format!(
            "local a, b, c = 1, 1, 1 local f = function() sink({captured}) end local s = x .. y"
        );
        let mut chunk = compile_and_parse_lua51(&source, true).unwrap();
        let known = expressions(&chunk);
        assert_eq!(known, ["sink(1)"], "{source}");
        let is_concat = |word: u32| word & 0x3f == Raw::encode_iabc(Op::Concat, 0, 0, 0);
        let words = &mut chunk.main_proto.instructions;
        let concat = words.iter_mut().find(|word| is_concat(word.raw_word));
        concat.unwrap().raw_word = replacement;
        assert_eq!(expressions(&chunk), ["sink(<mutable-capture>)"], "{source}");
    }
}

/// `CONCAT` leaves what it has joined so far in its operands' registers, and `LOADNIL` clears its
/// second register even when that is below its first.
#[test]
fn registers_outside_the_result_are_not_kept_after_they_change() {
    let strings = ["x", "sink", "require", "name", "key", "get"];
    type Code = fn(&dyn Fn(&str) -> u32) -> Vec<u32>;
    let cases: [(Code, &[&str]); 4] = [
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
                    Raw::encode_iabx(Op::LoadK, 1, k("x")),
                    Raw::encode_iabc(Op::LoadNil, 2, 1, 0),
                    Raw::encode_iabc(Op::Call, 0, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            &["sink(nil)"],
        ),
        // The module's name is not `name` any more.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("require")),
                    Raw::encode_iabx(Op::LoadK, 1, k("name")),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iabc(Op::Concat, 3, 1, 2),
                    Raw::encode_iabc(Op::Call, 0, 2, 2),
                    Raw::encode_iabc(Op::GetTable, 0, 0, 256 + k("get") as u16),
                    Raw::encode_iabc(Op::Call, 0, 1, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            &["require(<overwritten>)", "require(<overwritten>).get()"],
        ),
        // `__concat` may have put something else where the table was.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
                    Raw::encode_iabc(Op::NewTable, 1, 0, 0),
                    Raw::encode_iabc(Op::SetTable, 1, 256 + k("key") as u16, 256 + k("x") as u16),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iabc(Op::Concat, 3, 1, 2),
                    Raw::encode_iabc(Op::Call, 0, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            &["sink(<overwritten>)"],
        ),
        // The method is called on what `CONCAT` left, not on `x`.
        (
            |k| {
                vec![
                    Raw::encode_iabx(Op::GetGlobal, 0, k("x")),
                    Raw::encode_iabc(Op::SelfOp, 0, 0, 256 + k("get") as u16),
                    Raw::encode_iabx(Op::GetGlobal, 2, k("x")),
                    Raw::encode_iabc(Op::Concat, 3, 1, 2),
                    Raw::encode_iabc(Op::Call, 0, 2, 1),
                    Raw::encode_iabc(Op::Return, 0, 1, 0),
                ]
            },
            &["x.get(<overwritten>)"],
        ),
    ];
    for (code, expected) in cases {
        assert_eq!(expressions(&chunk_with(&strings, code)), expected);
    }
}

/// Lua 5.4 returns after a tail call, and keeps its counts in other bits than Lua 5.1.
#[test]
fn a_tail_call_of_lua54_hides_nothing() {
    let source = "local x = 'a' sink(x) return f(x, 1, 2, 3)";
    let chunk = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
    assert_eq!(expressions(&chunk), [r#"sink("a")"#, r#"f("a", 1, 2, 3)"#]);
}

/// After a generic loop ends, its variables hold what the iterator left there.
#[test]
fn loop_variables_are_unknown_after_the_loop() {
    let strings = ["pairs", "x", "sink"];
    let after = |body: &[u32], back: i32| {
        let chunk = chunk_with(&strings, |k| {
            let mut code = vec![
                Raw::encode_iabx(Op::GetGlobal, 0, k("pairs")),
                Raw::encode_iabx(Op::GetGlobal, 1, k("x")),
                Raw::encode_iabc(Op::Call, 0, 2, 4),
                Raw::encode_iasbx(Op::Jmp, 0, body.len() as i32),
            ];
            code.extend(body);
            code.extend([
                Raw::encode_iabc(Op::TForLoop, 0, 0, 2),
                Raw::encode_iasbx(Op::Jmp, 0, back),
                Raw::encode_iabx(Op::GetGlobal, 5, k("sink")),
                Raw::encode_iabc(Op::Move, 6, 4, 0),
                Raw::encode_iabc(Op::Call, 5, 2, 1),
                Raw::encode_iabc(Op::Return, 0, 1, 0),
            ]);
            code
        });
        expressions(&chunk).pop().unwrap()
    };
    assert_eq!(after(&[], -2), "sink(<overwritten>)");
    // The body is a `break`, which leaves the loop with the variables set.
    let leave = Raw::encode_iasbx(Op::Jmp, 0, 2);
    assert_eq!(after(&[leave], -3), "sink(<overwritten>)");
}

/// `CONCAT` joins its operands where they are, so a function or method there is gone.
#[test]
fn a_function_that_was_joined_over_has_no_name() {
    let strings = ["f", "a", "m"];
    let joined = Raw::encode_iabc(Op::Concat, 5, 0, 1);
    let kept = Raw::encode_iabc(Op::Concat, 5, 3, 4);
    type Lookup = fn(&dyn Fn(&str) -> u32) -> Vec<u32>;
    let called = |lookup: Lookup, concat: u32, args: u16| {
        let chunk = chunk_with(&strings, |k| {
            let mut code = lookup(k);
            code.extend([
                Raw::encode_iabx(Op::LoadK, 3, k("a")),
                Raw::encode_iabx(Op::LoadK, 4, k("a")),
                concat,
                Raw::encode_iabc(Op::Call, 0, args, 1),
                Raw::encode_iabc(Op::Return, 0, 1, 0),
            ]);
            code
        });
        expressions(&chunk).pop().unwrap()
    };
    let function: Lookup = |k| vec![Raw::encode_iabx(Op::GetGlobal, 0, k("f"))];
    assert_eq!(called(function, kept, 1), "f()");
    assert_eq!(called(function, joined, 1), "<overwritten>()");
    let method: Lookup = |k| {
        vec![
            Raw::encode_iabx(Op::GetGlobal, 0, k("a")),
            Raw::encode_iabc(Op::SelfOp, 0, 0, 256 + k("m") as u16),
        ]
    };
    assert_eq!(called(method, kept, 2), "a:m()");
    let shown = called(method, joined, 2);
    assert!(!shown.contains(":m"), "{shown}");
}

/// A C function called with `TAILCALL` can leave Lua too little stack, whatever number of results
/// the instruction asks for. The next open call or metamethod then overwrites registers in use.
#[test]
fn nothing_is_known_where_a_tail_call_can_lower_the_stack() {
    let strings = ["collectgarbage", "sink", "x", "meta", "key"];
    let listed = |results: u16, is_reached: bool| {
        let chunk = chunk_with(&strings, |k| {
            let mut code = vec![
                Raw::encode_iabx(Op::GetGlobal, 0, k("collectgarbage")),
                Raw::encode_iabc(Op::TailCall, 0, 1, results),
                Raw::encode_iabx(Op::LoadK, 2, k("x")),
                Raw::encode_iabx(Op::GetGlobal, 3, k("meta")),
                Raw::encode_iabc(Op::GetTable, 4, 3, 256 + k("key") as u16),
                Raw::encode_iabx(Op::GetGlobal, 3, k("sink")),
                Raw::encode_iabc(Op::Move, 4, 2, 0),
                Raw::encode_iabc(Op::Call, 3, 2, 1),
                Raw::encode_iabc(Op::Return, 0, 1, 0),
            ];
            if !is_reached {
                let tail_call = code.remove(1);
                code.push(tail_call);
                code.push(Raw::encode_iabc(Op::Return, 0, 1, 0));
            }
            code
        });
        expressions(&chunk)
    };
    let unknown = ["<analysis-limit>()", "<analysis-limit>(<analysis-limit>)"];
    assert_eq!(listed(1, true), unknown);
    assert_eq!(listed(2, true), unknown);
    assert_eq!(listed(1, false)[0], r#"sink("x")"#);
}

/// Arguments that could not be followed keep their place.
#[test]
fn an_open_argument_list_keeps_its_fixed_arguments() {
    let chunk = compile_and_parse_lua51("do return end sink('a', b, f())", true).unwrap();
    let last = expressions(&chunk).pop().unwrap();
    assert_eq!(
        last,
        "<unreachable>(<unreachable>, <unreachable>, <unreachable>())"
    );

    // R(2) is the second result of `f`, not all of them.
    let chunk = chunk_with(&["sink", "f", "x"], |k| {
        vec![
            Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
            Raw::encode_iabx(Op::GetGlobal, 1, k("f")),
            Raw::encode_iabc(Op::Call, 1, 1, 0),
            Raw::encode_iabx(Op::LoadK, 1, k("x")),
            Raw::encode_iabc(Op::Call, 0, 3, 1),
            Raw::encode_iabc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(
        expressions(&chunk),
        ["f()", r#"sink("x", <open-result-window>)"#]
    );

    // The same after a list has taken all of them.
    let chunk = chunk_with(&["sink", "f", "x"], |k| {
        vec![
            Raw::encode_iabc(Op::NewTable, 0, 0, 0),
            Raw::encode_iabx(Op::GetGlobal, 1, k("f")),
            Raw::encode_iabc(Op::Call, 1, 1, 0),
            Raw::encode_iabc(Op::SetList, 0, 0, 1),
            Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
            Raw::encode_iabx(Op::LoadK, 1, k("x")),
            Raw::encode_iabc(Op::Call, 0, 3, 1),
            Raw::encode_iabc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(expressions(&chunk), ["f()", r#"sink("x", <overwritten>)"#]);

    // A jump reaches the call without running the instruction before it, which `validate` refuses.
    let chunk = unchecked_chunk_with(&["sink", "f"], |k| {
        vec![
            Raw::encode_iabx(Op::GetGlobal, 0, k("sink")),
            Raw::encode_iabx(Op::GetGlobal, 1, k("f")),
            Raw::encode_iabc(Op::VarArg, 2, 0, 0),
            Raw::encode_iasbx(Op::Jmp, 0, 1),
            Raw::encode_iabc(Op::Call, 1, 1, 0),
            Raw::encode_iabc(Op::Call, 0, 0, 1),
            Raw::encode_iabc(Op::Return, 0, 1, 0),
        ]
    });
    let last = expressions(&chunk).pop().unwrap();
    assert!(!last.contains("f())") && last.contains('<'), "{last}");
}

#[test]
fn a_table_stored_by_unusual_code_is_not_private() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    // `{f()}` with another table left between the list and the results.
    let stored = chunk_with(&["a", "f", "G", "sink"], |k| {
        vec![
            abc(Op::NewTable, 0, 0, 0),
            abc(Op::NewTable, 2, 1, 0),
            abx(Op::LoadK, 3, k("a")),
            abc(Op::SetList, 2, 1, 1),
            abx(Op::GetGlobal, 3, k("f")),
            abc(Op::Call, 3, 1, 0),
            abc(Op::SetList, 0, 0, 1),
            abx(Op::SetGlobal, 0, k("G")),
            abx(Op::GetGlobal, 3, k("f")),
            abc(Op::Call, 3, 1, 1),
            abx(Op::GetGlobal, 3, k("sink")),
            abc(Op::Move, 4, 2, 0),
            abc(Op::Call, 3, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // A table put in a variable that a closure already holds.
    let captured = chunk_with(&["a", "f", "G", "sink"], |k| {
        vec![
            abc(Op::LoadNil, 0, 0, 0),
            abx(Op::Closure, 1, 0),
            abc(Op::Move, 0, 0, 0),
            abx(Op::SetGlobal, 1, k("G")),
            abc(Op::NewTable, 0, 1, 0),
            abx(Op::LoadK, 1, k("a")),
            abc(Op::SetList, 0, 1, 1),
            abx(Op::GetGlobal, 1, k("f")),
            abc(Op::Call, 1, 1, 1),
            abx(Op::GetGlobal, 1, k("sink")),
            abc(Op::Move, 2, 0, 0),
            abc(Op::Call, 1, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // `t[1] = "b"` written as a list, through a copy of the variable that holds `t`.
    let copied = chunk_with(&["a", "b", "sink"], |k| {
        vec![
            abc(Op::NewTable, 0, 1, 0),
            abc(Op::Move, 1, 0, 0),
            abx(Op::LoadK, 2, k("a")),
            abc(Op::SetList, 1, 1, 1),
            abc(Op::Move, 4, 1, 0),
            abc(Op::Move, 6, 0, 0),
            abx(Op::LoadK, 7, k("b")),
            abc(Op::SetList, 6, 1, 1),
            abx(Op::GetGlobal, 5, k("sink")),
            abc(Op::Move, 6, 4, 0),
            abc(Op::Call, 5, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // The second list write starts at the first position again.
    let rewritten = chunk_with(&["a", "b", "sink"], |k| {
        vec![
            abx(Op::GetGlobal, 0, k("sink")),
            abc(Op::NewTable, 1, 1, 0),
            abx(Op::LoadK, 2, k("a")),
            abc(Op::SetList, 1, 1, 1),
            abx(Op::LoadK, 2, k("b")),
            abc(Op::SetList, 1, 1, 1),
            abc(Op::Call, 0, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // The only list write starts at position 51.
    let late = chunk_with(&["a", "sink"], |k| {
        vec![
            abx(Op::GetGlobal, 0, k("sink")),
            abc(Op::NewTable, 1, 1, 0),
            abx(Op::LoadK, 2, k("a")),
            abc(Op::SetList, 1, 1, 2),
            abc(Op::Call, 0, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // A second register holds the list while it is written, and then adds to it.
    let held = chunk_with(&["a", "b", "sink"], |k| {
        vec![
            abc(Op::NewTable, 0, 1, 0),
            abc(Op::Move, 2, 0, 0),
            abx(Op::LoadK, 1, k("a")),
            abc(Op::SetList, 0, 1, 1),
            abc(Op::SetTable, 2, 256 + k("a") as u16, 256 + k("b") as u16),
            abx(Op::GetGlobal, 1, k("sink")),
            abc(Op::Move, 2, 0, 0),
            abc(Op::Call, 1, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // `f` is a C function that changes its argument. Lua goes on after such a tail call.
    let tail = chunk_with(&["a", "f", "sink"], |k| {
        vec![
            abc(Op::NewTable, 0, 1, 0),
            abx(Op::LoadK, 1, k("a")),
            abc(Op::SetList, 0, 1, 1),
            abc(Op::NewTable, 1, 0, 0),
            abx(Op::GetGlobal, 2, k("f")),
            abc(Op::Move, 3, 0, 0),
            abc(Op::TailCall, 2, 2, 0),
            abc(Op::SetList, 1, 0, 1),
            abx(Op::GetGlobal, 1, k("sink")),
            abc(Op::Move, 2, 0, 0),
            abc(Op::Call, 1, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(expressions(&held).pop().unwrap(), r#"sink({"a", a = "b"})"#);
    for chunk in [stored, captured, copied, rewritten, late, tail] {
        let last = expressions(&chunk).pop().unwrap();
        assert!(
            last.starts_with("sink(") && !last.contains("\"a\""),
            "{last}"
        );
    }
}

/// A table inside itself has no finite description, so the inner one is not described.
#[test]
fn a_table_that_holds_itself_is_not_described_inside() {
    assert_eq!(
        sinks("local t = {} local o = {t} t.k = o t.x = 'a' sink(t)"),
        [r#"sink({k = {<unsupported-value>}, x = "a"})"#]
    );
    assert_eq!(
        sinks("local i = {} local t = {i, 'a'} local function g() return t end i.k = 1 sink(t)"),
        // Reading the global `sink` can run a metamethod, which can call `g`.
        ["sink(<unsupported-value>)"]
    );
    assert_eq!(
        sinks("local i = {} local t = {i, x and 'v' or 'q', 'a'} i.k = 1 sink(t)"),
        [r#"sink({<unsupported-value>, <"q" | "v">, "a"})"#]
    );
    // Writing one table leaves another that nothing else refers to as it was.
    assert_eq!(
        sinks("local t = {'a', x or y} local o = {} o.k = 1 o.l = 2 sink(t, o)"),
        [r#"sink({"a", <x | y>}, {k = 1, l = 2})"#]
    );
}

/// A list with named fields, and tables inside tables, on both versions.
#[test]
fn a_table_with_every_kind_of_field_is_described() {
    for (source, expected) in [
        ("sink({'a', nil, k = x})", r#"sink({"a", nil, k = x})"#),
        ("sink({k = 1, 'a', f()})", r#"sink({"a", k = 1, <more>})"#),
        // What the call returns may replace the third entry.
        ("sink({[3] = 1, 'a', f()})", r#"sink({"a", <more>})"#),
        ("local t = {'a'} t.k = 1 sink(t)", r#"sink({"a", k = 1})"#),
        (
            "sink({opts = {{'x', v = 1}, {}}, {n = {}}})",
            r#"sink({{n = {}}, opts = {{"x", v = 1}, {}}})"#,
        ),
        // The table inside changes after it was stored.
        (
            "local u = {a = 1} local t = {k = u} u.a = 2 sink(t)",
            "sink({k = <unsupported-value>})",
        ),
        (
            "local t = {k = {a = 1}} t.k.a = 2 sink(t)",
            "sink({k = <unsupported-value>})",
        ),
        (
            "local t = {k = {a = 1}, 'a'} f() sink(t)",
            r#"sink({"a", k = <unsupported-value>})"#,
        ),
        (
            "local t = {'a', k = 1} f(t) sink(t)",
            "sink(<unsupported-value>)",
        ),
    ] {
        let older = compile_and_parse_lua51(source, true).expect("required official Lua 5.1");
        let newer = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
        for chunk in [older, newer] {
            let found = expressions(&chunk);
            assert!(
                found.iter().any(|call| call == expected),
                "{source}: {found:?}"
            );
        }
    }
    // The fifty entries of a batch come after the fields written before it.
    let entries = vec!["'a'"; 52].join(", ");
    let shown = vec![r#""a""#; 52].join(", ");
    assert_eq!(
        sinks(&format!("sink({{{entries}, k = 1}})")),
        [format!("sink({{{shown}, k = 1}})")]
    );
}

/// The same code has to look the same wherever it is and however its branches are laid out, so
/// that the calls of a decompiled file can be compared with those of the original.
#[test]
fn a_call_is_described_the_same_way_in_equivalent_code() {
    for (one, other, expected) in [
        // The second closure captures a later variable in the register of the first call.
        (
            "local c = new() c:each(1) do local z = 1 g(function() return z end) end sink(c)",
            "local c = new() c:each(1) do local z = 1 g(z) end sink(c)",
            "new():each(1)",
        ),
        (
            "local n if x then n = 'b' else n = 'a' end sink(n)",
            "local n if not x then n = 'a' else n = 'b' end sink(n)",
            r#"sink(<"a" | "b">)"#,
        ),
        (
            "local n = 'a' while x do n = f(n) end sink(n)",
            "g() local n = 'a' while x do n = f(n) end sink(n)",
            r#"sink(<"a" | f(<"a" | f(…)>)>)"#,
        ),
        (
            "sink({'a', 'b', k = 1})",
            "local t = {} t[2] = 'b' t[1] = 'a' t.k = 1 sink(t)",
            r#"sink({"a", "b", k = 1})"#,
        ),
        (
            "sink({[10] = 'x', [9] = 'y', [-1] = 'z', k = 1})",
            "local t = {k = 1} t[9] = 'y' t[-1] = 'z' t[10] = 'x' sink(t)",
            r#"sink({[-1] = "z", [9] = "y", [10] = "x", k = 1})"#,
        ),
        (
            "local s = f(...) local p = 1 while x do p = s:find('/', p) end sink(p)",
            "local s, p = f(...), 1 while x do p = s:find('/', p) end sink(p)",
            r#"sink(<1 | f(...):find("/", <1 | …:find(…)>)>)"#,
        ),
        (
            "local p = 1 while x do p = s:find('/', p) end sink(p)",
            "local p = 1 while x do local q = s:find('/', p) p = q end sink(p)",
            r#"sink(<1 | s:find("/", <1 | s:find(…)>)>)"#,
        ),
    ] {
        for source in [one, other] {
            let older = compile_and_parse_lua51(source, true).expect("required official Lua 5.1");
            let newer = compile_and_parse_lua54(source, true).expect("required official Lua 5.4");
            for chunk in [older, newer] {
                let found = expressions(&chunk);
                assert!(found.iter().any(|call| call == expected), "{found:?}");
            }
        }
    }
}

/// A closure that runs between the lookup and the call may have changed the object.
#[test]
fn a_method_call_needs_its_object_to_be_the_one_looked_up() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    // The nested function captures R(0).
    let last_call = |register: u8| {
        let chunk = chunk_with(&["x", "m"], |k| {
            let wide = u16::from(register);
            vec![
                abx(Op::Closure, 4, 0),
                abc(Op::Move, 0, 0, 0),
                abx(Op::GetGlobal, register, k("x")),
                abc(Op::SelfOp, register, wide, 256 + k("m") as u16),
                abc(Op::Move, 5, 4, 0),
                abc(Op::Call, 5, 1, 1),
                abc(Op::Call, register, 2, 1),
                abc(Op::Return, 0, 1, 0),
            ]
        });
        expressions(&chunk).pop().unwrap()
    };
    assert_eq!(last_call(2), "x:m()");
    assert!(!last_call(0).contains(":m("), "{}", last_call(0));
}

/// `0` and `-0` are the same key, so the second write replaces the first.
#[test]
fn both_zeros_are_one_key() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    let mut chunk = chunk_with(&["a", "b", "sink", "zero", "minus"], |k| {
        let key = |name| 256 + k(name) as u16;
        vec![
            abx(Op::GetGlobal, 0, k("sink")),
            abc(Op::NewTable, 1, 0, 2),
            abc(Op::SetTable, 1, key("minus"), key("a")),
            abc(Op::SetTable, 1, key("zero"), key("b")),
            abc(Op::Call, 0, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    for constant in &mut chunk.main_proto.constants {
        let zero = match &constant.value {
            ConstantValue::ShortString(name) if &*name.display == "zero" => 0.0_f64,
            ConstantValue::ShortString(name) if &*name.display == "minus" => -0.0,
            _ => continue,
        };
        constant.value = ConstantValue::Float {
            val: zero,
            raw_hex: hex::encode(zero.to_le_bytes()),
            is_nan: false,
            is_inf: false,
        };
    }
    assert_eq!(expressions(&chunk), [r#"sink({[0] = "b"})"#]);
}

/// `{k = x, f()}` leaves its results in registers, where each is one value.
#[test]
fn results_left_behind_by_a_table_are_single_values() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    let chunk = chunk_with(&["k", "f", "sink"], |k| {
        vec![
            abc(Op::NewTable, 0, 0, 1),
            abc(Op::SetTable, 0, 256 + k("k") as u16, 256 + k("k") as u16),
            abx(Op::GetGlobal, 1, k("f")),
            abc(Op::Call, 1, 1, 0),
            abc(Op::SetList, 0, 0, 1),
            abx(Op::GetGlobal, 2, k("sink")),
            abc(Op::Move, 3, 1, 0),
            abc(Op::Call, 2, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(expressions(&chunk), ["f()", "sink(<overwritten>)"]);
}

/// Without a name for its function, a call has to be in the count of those that could match.
#[test]
fn no_call_without_a_name_goes_uncounted() {
    let row = |source: &str| {
        let listing = list(source, &["os.execute"]);
        let found: Vec<_> = listing
            .calls
            .iter()
            .filter_map(|call| call.matched)
            .collect();
        let unnamed: Vec<_> = listing.unnamed.into_keys().collect();
        (found, unnamed)
    };
    let numbered = || (vec![], vec!["numbered-field".to_string()]);
    assert_eq!(row("local t = {os.execute} t[1](x)"), numbered());
    assert_eq!(
        row("local t = {os.execute} local k = 1 t[k](x)"),
        numbered()
    );
    assert_eq!(row("function f(a) a[true](x) end"), numbered());
    assert_eq!(
        row("local f = c and os.execute or print pcall(f, x)"),
        (vec![CallNameMatch::Argument], vec![])
    );
    // The branch can also choose the table.
    assert_eq!(
        row("local m = c and os or io pcall(m.execute, x)"),
        (vec![CallNameMatch::Argument], vec![])
    );
    assert_eq!(
        row("local k = 'execute' local m = c and os or io m[k](x)"),
        (vec![CallNameMatch::OneOf], vec![])
    );
    // A name too long to show still ends in the one asked for.
    let long = "a".repeat(1_995);
    for source in [
        format!("{long}.os.execute(x)"),
        format!("local k = 'execute' {long}.os[k](x)"),
        format!("local m = require '{long}' m.os.execute(x)"),
    ] {
        assert_eq!(row(&source), (vec![CallNameMatch::Name], vec![]));
    }
    // Only the global `require` is known to return the module it is given.
    assert_eq!(
        row("local r = require 'require' local m = r 'os' pcall(m.execute, x)"),
        (vec![], vec![])
    );
    // A key is escaped once.
    let key = r#"x["a\nb\""](1)"#;
    assert_eq!(
        expressions(&compile_and_parse_lua51(key, true).unwrap()),
        [r#"x["a\nb\""](1)"#]
    );
    let both = "local m = c and a.exec or b.exec m(1)";
    assert_eq!(
        expressions(&compile_and_parse_lua51(both, true).unwrap()),
        ["<a.exec | b.exec>(1)"]
    );
}

#[test]
fn constant_arguments_are_told_apart() {
    let calls = list(
        "sink() sink('a' .. 1) sink(x) sink('a', ...) sink({}) sink(f())",
        &["sink"],
    );
    let constant: Vec<bool> = calls.calls.iter().map(|c| c.constant_arguments).collect();
    assert_eq!(constant, [true, true, false, false, false, false]);
}

#[test]
fn descriptions_are_bounded() {
    let long = "x".repeat(10_000);
    let [one] = &sinks(&format!("sink('é{long}')"))[..] else {
        panic!()
    };
    assert!(one.ends_with('…') && one.len() < 2_100, "{}", one.len());
    // One string of 4 MB used by 500 calls is escaped only as far as it is shown.
    let long = "\u{e9}".repeat(2 << 20);
    let source = format!("local s = '{long}' {}", "sink(s) ".repeat(500));
    let every = sinks(&source);
    assert_eq!(every.len(), 500);
    assert!(every
        .iter()
        .all(|one| one.len() < 2_010 && one.ends_with('…')));
    // The calls listed carry their arguments too, and those hold the string only so often.
    let holds_text = |call: &ListedCall| !format!("{:?}", call.argument_window).contains("Limit");
    let listed = list(&source, &["sink"]).calls;
    assert!(holds_text(&listed[0]) && !holds_text(&listed[499]));
    // Calls that are not listed don't count.
    let last = list(&format!("{source} print(s)"), &["print"]).calls;
    assert!(holds_text(&last[0]));
    let nested = format!("sink({}x{})", "f(".repeat(100), ")".repeat(100));
    let [one] = &sinks(&nested)[..] else { panic!() };
    assert!(one.contains("f(f(f(…)))"), "{one}");
    // Each result feeds the next call twice, so a full description would have 2^40 parts.
    let doubling = "local a = x ".to_string() + &"a = f(a, a) ".repeat(40) + "sink(a)";
    let [one] = &sinks_lua51(&doubling)[..] else {
        panic!()
    };
    assert!(one.ends_with('…'), "{}", one.len());
}

fn run(args: &[&str]) -> Output {
    let mut command = Command::new(luad_binary_path());
    command.args(args).env("NO_COLOR", "1");
    command.output().expect("run luad")
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// Every command call in the vendored LuCI sources, found by reading them.
#[test]
fn a_folder_of_luci_files_lists_every_command_call_in_the_sources() {
    let corpus = find_workspace_root().join("tests/corpus/luci-23.05");
    let dir = tempfile::tempdir().unwrap();
    let mut sources = vec![corpus.clone()];
    let mut expected = 0;
    while let Some(path) = sources.pop() {
        if path.is_dir() {
            let entries = std::fs::read_dir(&path).unwrap();
            sources.extend(entries.map(|entry| entry.unwrap().path()));
        } else if path.extension().is_some_and(|e| e == "lua") {
            let source = std::fs::read_to_string(&path).unwrap();
            let calls = ["os.execute(", "io.popen(", "nixio.exec("];
            let count = |call: &&str| source.matches(*call).count();
            expected += calls.iter().map(count).sum::<usize>();
            let relative = path.strip_prefix(&corpus).unwrap();
            let bytes = compile_source_lua51(&source, true).unwrap();
            write(&dir.path().join(relative), &bytes);
        }
    }
    assert!(expected >= 14, "{expected}");
    write(&dir.path().join("etc/config"), b"config\n");
    write(&dir.path().join("plain.lua"), b"return 1\n");
    write(&dir.path().join("jit.lua"), b"\x1bLJ\x02\x02");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path(), dir.path().join("loop")).unwrap();

    let folder = dir.path().to_str().unwrap();
    let names = [
        "--to",
        "os.execute",
        "--to",
        "io.popen",
        "--to",
        "nixio.exec",
    ];
    let output = run(&[&["calls", folder, "--format", "jsonl"], &names[..]].concat());
    assert!(output.status.success());
    let schema: Value = serde_json::from_slice(&run(&["schema", "calls"]).stdout).unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let records: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    for record in &records {
        assert!(jsonschema::is_valid(&schema, record), "{record}");
    }
    let named: Vec<&Value> = records
        .iter()
        .filter(|r| r["record_type"] == "call" && r["data"]["matched"] == "name")
        .collect();
    assert_eq!(named.len(), expected);
    for call in &named {
        let path = call["context"]["input_identity"]["path"].as_str().unwrap();
        let bytes = std::fs::read(path).unwrap();
        let at = call["data"]["byte_offset"].as_u64().unwrap() as usize;
        let opcode = bytes[at] & 0x3f;
        assert!(
            opcode == 28 || opcode == 29,
            "CALL or TAILCALL, not {opcode}"
        );
    }
    let summary = &records.last().unwrap()["data"];
    assert_eq!(summary["other_files"], 3);
    assert_eq!(summary["other_files_named_lua"], 2);
    assert_eq!(summary["other_files_luajit"], 1);

    let text = String::from_utf8(run(&[&["calls", folder], &names[..]].concat()).stdout).unwrap();
    let passwd = r#"proto:0/24:pc:20 os.execute(("(echo %s; sleep 1; echo %s) | passwd %s >/dev/null 2>&1" % {<unsupported-value>.util.shellquote(param[1]), <unsupported-value>.util.shellquote(param[1]), <unsupported-value>.util.shellquote(param[0])}))"#;
    assert!(text.contains(passwd), "{text}");
    assert!(text.ends_with(
        "Skipped 3 files without compiled Lua, 2 named .lua.\n1 file is LuaJIT bytecode, which luad doesn't read.\n"
    ));

    let listed = |extra: &[&str]| {
        let output = run(&[&["calls", folder], extra].concat());
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().lines().count()
    };
    assert!((100..listed(&[])).contains(&listed(&["--computed"])));
}

#[test]
fn a_folder_reports_what_it_could_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = compile_source_lua51("os.execute(x)", true).unwrap();
    for name in ["root/a.luac", "root/b.luac", "root/sub/c.luac"] {
        write(&dir.path().join(name), &bytes);
    }
    let root = dir.path().join("root");
    let link = dir.path().join("link");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // A folder given by name is searched even when the name is a link.
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let output = run(&["calls", link.to_str().unwrap()]);
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("Listed 3 of 3 calls in 3 files."), "{text}");

        for name in ["a.luac", "sub"] {
            let closed = std::fs::Permissions::from_mode(0o000);
            std::fs::set_permissions(root.join(name), closed).unwrap();
        }
        let administrator = std::fs::File::open(root.join("a.luac")).is_ok();
        let output = run(&["calls", root.to_str().unwrap(), "--format", "jsonl"]);
        for name in ["a.luac", "sub"] {
            let open = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(root.join(name), open).unwrap();
        }
        // Permissions don't stop an administrator, so there is nothing to see.
        if administrator {
            return;
        }
        let schema = run(&["schema", "calls", "--schema-version", "2"]);
        let schema: Value = serde_json::from_slice(&schema.stdout).unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let records: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(records.iter().all(|r| jsonschema::is_valid(&schema, r)));
        let failed = records
            .iter()
            .filter(|r| r["record_type"] == "file" && !r["data"]["error"].is_null());
        assert_eq!(failed.count(), 2);
        assert_eq!(records.last().unwrap()["data"]["files_failed"], 2);
        assert_eq!(records.last().unwrap()["data"]["other_files"], 0);
    }
}

#[test]
fn unreadable_files_are_named_and_counted() {
    let dir = tempfile::tempdir().unwrap();
    let good = dir.path().join("good.luac");
    let bad = dir.path().join("bad.luac");
    let bytes = compile_source_lua51("os.execute(x)", true).unwrap();
    std::fs::write(&good, &bytes).unwrap();
    std::fs::write(&bad, &bytes[..40]).unwrap();
    let (good, bad) = (good.to_str().unwrap(), bad.to_str().unwrap());
    let both = run(&["calls", bad, good, "/nonexistent.luac"]);
    assert!(both.status.success());
    let text = String::from_utf8(both.stdout).unwrap();
    assert!(text.contains("os.execute(x)") && text.contains("2 files could not be read."));
    let errors = String::from_utf8(both.stderr).unwrap();
    assert!(errors.contains(bad) && errors.contains("/nonexistent.luac"));
    for (name, bytes, problem) in [
        ("empty.lua", &b""[..], "is empty"),
        ("plain.lua", b"return 1\n", "looks like plain text"),
        (
            "jit.lua",
            b"\x1bLJ\x02\x02",
            "is LuaJIT bytecode, which luad doesn't read",
        ),
    ] {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        let output = run(&["calls", path.to_str().unwrap()]);
        let errors = String::from_utf8(output.stderr).unwrap();
        assert!(errors.contains(&format!("{name}: {problem}")), "{errors}");
    }
    assert_eq!(run(&["calls", bad]).status.code(), Some(1));
    assert_eq!(run(&["calls", "/nonexistent.luac"]).status.code(), Some(3));
    assert_eq!(run(&["calls"]).status.code(), Some(2));
    assert_eq!(
        run(&["calls", good, "--format", "json"]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["calls", good, "--to", ""]).status.code(), Some(2));
    let vague = run(&["calls", good, "--dialect", "lua5.1-lnum"]);
    assert_eq!(vague.status.code(), Some(2));
    assert!(String::from_utf8(vague.stderr)
        .unwrap()
        .contains("Ambiguous"));
    let other = run(&["calls", good, "--dialect", "lua5.3"]);
    assert_eq!(other.status.code(), Some(4));

    let schema = run(&["schema", "calls", "--schema-version", "2"]);
    let schema: Value = serde_json::from_slice(&schema.stdout).unwrap();
    let every = run(&["calls", bad, good, "--format", "jsonl"]).stdout;
    let every = String::from_utf8(every).unwrap();
    assert_eq!(
        every.lines().count(),
        4,
        "a failed file, a call, its file, a summary"
    );
    for line in every.lines() {
        let record: Value = serde_json::from_str(line).unwrap();
        assert!(jsonschema::is_valid(&schema, &record), "{record}");
    }
}

/// A call or a loop that ends may leave what a register held before.
#[test]
fn a_write_through_a_register_left_behind_changes_the_table() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    let names = ["old", "new", "k", "f", "sink"];
    // Fields written after the call, with a copy above its registers.
    let after_call = chunk_with(&names, |k| {
        let key = |name| 256 + k(name) as u16;
        vec![
            abc(Op::NewTable, 0, 0, 1),
            abc(Op::Move, 6, 0, 0),
            abx(Op::GetGlobal, 1, k("f")),
            abc(Op::Call, 1, 1, 1),
            abc(Op::SetTable, 0, key("k"), key("old")),
            abc(Op::SetTable, 6, key("k"), key("new")),
            abx(Op::GetGlobal, 1, k("sink")),
            abc(Op::Move, 2, 0, 0),
            abc(Op::Call, 1, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // `...` may be empty, and then leaves the copy above it.
    let after_varargs = chunk_with(&names, |k| {
        let key = |name| 256 + k(name) as u16;
        vec![
            abc(Op::NewTable, 0, 0, 1),
            abc(Op::SetTable, 0, key("k"), key("old")),
            abc(Op::Move, 6, 0, 0),
            abc(Op::NewTable, 1, 0, 0),
            abc(Op::VarArg, 2, 0, 0),
            abc(Op::SetList, 1, 0, 1),
            abc(Op::SetTable, 6, key("k"), key("new")),
            abx(Op::GetGlobal, 1, k("sink")),
            abc(Op::Move, 2, 0, 0),
            abc(Op::Call, 1, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    // The loop does not run again, so its variable keeps the copy.
    let after_loop = |field: bool| {
        chunk_with(&names, |k| {
            let key = |name| 256 + k(name) as u16;
            vec![
                abc(Op::NewTable, 0, 1, 1),
                abx(Op::LoadK, 1, k("old")),
                abc(Op::SetList, 0, 1, 1),
                abx(Op::GetGlobal, 1, k("f")),
                abx(Op::GetGlobal, 2, k("f")),
                abx(Op::GetGlobal, 3, k("f")),
                Raw::encode_iasbx(Op::ForPrep, 1, 1),
                abc(Op::Move, 4, 0, 0),
                Raw::encode_iasbx(Op::ForLoop, 1, -2),
                abx(Op::LoadK, 5, k("new")),
                match field {
                    true => abc(Op::SetTable, 4, key("k"), key("new")),
                    false => abc(Op::SetList, 4, 1, 1),
                },
                abx(Op::GetGlobal, 1, k("sink")),
                abc(Op::Move, 2, 0, 0),
                abc(Op::Call, 1, 2, 1),
                abc(Op::Return, 0, 1, 0),
            ]
        })
    };
    for chunk in [
        after_call,
        after_varargs,
        after_loop(true),
        after_loop(false),
    ] {
        let found = expressions(&chunk).pop().unwrap();
        assert!(!found.contains("old"), "{found}");
        assert_ne!(found, "sink({})");
    }
}

#[test]
fn a_list_put_into_itself_is_not_described_inside() {
    let abc = Raw::encode_iabc;
    let abx = Raw::encode_iabx;
    let chunk = chunk_with(&["sink"], |k| {
        vec![
            abx(Op::GetGlobal, 0, k("sink")),
            abc(Op::NewTable, 1, 1, 0),
            abc(Op::Move, 2, 1, 0),
            abc(Op::SetList, 1, 1, 1),
            abc(Op::Call, 0, 2, 1),
            abc(Op::Return, 0, 1, 0),
        ]
    });
    assert_eq!(expressions(&chunk), ["sink({<unsupported-value>})"]);
}

/// Two values stay two when only their ends differ, past where a description is cut.
#[test]
fn long_values_that_differ_at_the_end_are_two() {
    let long = "a".repeat(2_100);
    let found = sinks(&format!(
        "local s if x then s = '{long}b' else s = '{long}c' end sink(s)"
    ));
    assert!(found[0].starts_with(r#"sink(<"aaa"#), "{}", &found[0][..20]);
}

/// A step of 1.0 makes a loop over whole numbers count in floats.
#[test]
fn a_float_step_of_a_lua54_loop_is_shown() {
    for (step, expected) in [
        (", 1", "sink(<number from 1 to 9>)"),
        (", 1.0", "sink(<number from 1 to 9 by 1.0>)"),
    ] {
        let source = format!("for i = 1, 9{step} do sink(i) end");
        let chunk = compile_and_parse_lua54(&source, true).expect("required official Lua 5.4");
        assert_eq!(expressions(&chunk), [expected]);
    }
}

#[test]
fn calls_left_out_do_not_use_up_the_text_limit() {
    let long = "a".repeat(200_000);
    let source = format!(
        "local s = '{long}' {} sink(x .. '{}')",
        "sink(s) ".repeat(100),
        "b".repeat(40)
    );
    let chunk = compile_and_parse_lua51(&source, true).unwrap();
    let last_is_known = |computed| {
        let filter = CallFilter {
            computed,
            ..CallFilter::default()
        };
        let mut last = None;
        let visit = |call| {
            last = Some(call);
            Ok::<(), ()>(())
        };
        let listing = visit_calls(&chunk, filter, visit).unwrap();
        // The other calls say that something is missing.
        assert_eq!(listing.limited > 0, !computed);
        let window = serde_json::to_string(&last.unwrap().argument_window).unwrap();
        !window.contains("analysis-limit")
    };
    assert!(last_is_known(true));
    assert!(!last_is_known(false));

    // Text output doesn't show the arguments that were left out, so it doesn't count them.
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("long.luac");
    std::fs::write(&path, compile_source_lua51(&source, true).unwrap()).unwrap();
    let warns = |format| {
        let mut command = Command::new(luad_binary_path());
        let output = command.args(["calls", "--format", format]).arg(&path);
        let stdout = String::from_utf8(output.output().unwrap().stdout).unwrap();
        stdout.contains("analysis limit") || stdout.contains("\"limited_calls\":2")
    };
    assert!(warns("jsonl"));
    assert!(!warns("text"));
}

/// A loop can lead back to the first instruction, with other values than the call brought.
#[test]
fn a_loop_at_the_start_of_a_function_brings_its_values_back() {
    let source =
        |body: &str| format!("local function run(other) local f repeat {body} until stop end");
    let callees = |body: &str| {
        let chunk = compile_and_parse_lua51(&source(body), true).unwrap();
        let mut listing = list_calls(&chunk, &[], false);
        assert_eq!(listing.calls.len(), 1, "{body}");
        let call = listing.calls.remove(0);
        (call.expression, call.callee)
    };
    let is_named = |callee: &CalleeResolution| {
        matches!(callee, CalleeResolution::ResolvedPath { segments, .. }
            if segments.iter().map(|part| &**part).eq(["os", "execute"]))
    };

    // Without `flag`, only `other` is ever called.
    let (expression, callee) =
        callees("if flag then f = os.execute end if f then f('id') end f = other");
    assert!(expression.contains("param[0]"), "{expression}");
    let is_conflict = |callee: &CalleeResolution| {
        matches!(
            callee,
            CalleeResolution::Unresolved {
                reason: CalleeUnresolvedReason::ControlFlowConflict
            }
        )
    };
    assert!(is_conflict(&callee), "{callee:?}");
    let (_, callee) = callees("other('id') other = os.execute");
    assert!(is_conflict(&callee), "{callee:?}");
    // The nil before the first pass can't be called, so one name is left.
    let (_, callee) = callees("if f then f('id') end f = os.execute");
    assert!(is_named(&callee), "{callee:?}");
}
