//! `luad diff --calls`: which calls only one of two files makes, as after decompiling one.

use std::path::Path;
use std::process::{Command, Output};

use luad_analysis::{compare_calls, CallComparison, UnmatchedCall};
use luad_core::model::{ConstantValue, Prototype};
use luad_oracle::{
    compile_and_parse_lua51, compile_and_parse_lua54, compile_source_lua51, luad_binary_path,
};
use serde_json::Value;

/// Both scripts compiled for Lua 5.1. Compiled for 5.4 they have to compare the same way.
fn compare(old: &str, new: &str) -> CallComparison {
    let compared = [compile_and_parse_lua51, compile_and_parse_lua54].map(|compile| {
        // One as a compiler for a device leaves it, the other with names for debugging.
        let old = compile(old, true).expect("required official Lua");
        let new = compile(new, false).expect("required official Lua");
        compare_calls(&old, &new)
    });
    let [lua51, lua54] = compared;
    let both = |list: fn(&CallComparison) -> Vec<String>| {
        assert_eq!(list(&lua51), list(&lua54), "Lua 5.4 differs on {old}");
    };
    both(|found| texts(&found.only_old));
    both(|found| texts(&found.only_new));
    both(|found| texts(&found.unsure_old));
    both(|found| texts(&found.unsure_new));
    both(|found| {
        found
            .fewer_places
            .iter()
            .map(|c| c.expression.clone())
            .collect()
    });
    assert!(!lua51.is_limited);
    lua51
}

fn texts(calls: &[UnmatchedCall]) -> Vec<String> {
    calls.iter().map(|call| call.expression.clone()).collect()
}

fn assert_same(old: &str, new: &str) {
    for (old, new) in [(old, new), (new, old)] {
        let found = compare(old, new);
        let differences = [&found.only_old, &found.unsure_old].map(|calls| texts(calls));
        assert_eq!(differences, [vec![], Vec::<String>::new()], "{old}\n{new}");
    }
}

#[test]
fn a_call_whose_result_was_lost_is_listed() {
    let found = compare(
        r#"function apply(macs)
            if macs and #macs > 0 then
                local list = table.concat(macs, "\n")
                if not write("/etc/macs", list) then log("failed") end
            end
        end"#,
        r#"function apply(a)
            local value
            if a and 0 < #a and not write("/etc/macs", value) then log("failed") end
        end"#,
    );
    assert_eq!(
        texts(&found.only_old),
        [
            r#"table.concat(param[0], "\n")"#,
            r#"write("/etc/macs", table.concat(param[0], "\n"))"#
        ]
    );
    assert_eq!(texts(&found.only_new), [r#"write("/etc/macs", nil)"#]);
    assert_eq!((found.old_calls, found.new_calls), (3, 2));
    assert!(found.unsure_old.is_empty() && found.fewer_places.is_empty());
}

#[test]
fn equivalent_code_has_the_same_calls() {
    for (old, new) in [
        // A branch that chooses a value, and one that chooses a call.
        (
            "local x = 'b' if q then x = 'a' end f(x, g())",
            "if q then f('a', g()) else f('b', g()) end",
        ),
        ("a.b:m(x)", "a.b.m(a.b, x)"),
        ("local s = 'x' s:rep(n)", "local s = 'x' s.rep(s, n)"),
        (
            "local m = require 'm' m.t:f()",
            "local t = require('m').t t:f()",
        ),
        ("f({a = 1, b = 2})", "local t = {} t.a = 1 t.b = 2 f(t)"),
        ("local n = 14 f(n * 8 + x)", "f(112 + x)"),
        // The first function gets another number, and the call another place.
        (
            "local function unused() end function h(p) f(p, function() g(p) end) end",
            "function h(p) f(p, function() g(p) end) end",
        ),
        ("f(x) g(y)", "g(y) f(x)"),
        // A call that can't run.
        ("do return f(x) end g(y)", "return f(x)"),
    ] {
        assert_same(old, new);
    }
}

#[test]
fn a_call_lost_for_one_choice_names_that_choice() {
    let found = compare(
        "local x = 'b' if q then x = 'a' end f(x)",
        "if q then f('a') end",
    );
    assert_eq!(texts(&found.only_old), [r#"f(<"a" | "b">)"#]);
    assert_eq!(found.only_old[0].missing_forms, [r#"f("b")"#]);
    assert!(found.only_new.is_empty());
    // With no form left, the call itself says enough.
    let found = compare("local x = 'b' if q then x = 'a' end f(x)", "f('c')");
    assert!(found.only_old[0].missing_forms.is_empty());
}

#[test]
fn a_call_left_in_fewer_places_is_listed_once() {
    let found = compare(
        "if a then log('x') elseif b then log('x') else log('x') end log('y')",
        "if a then log('x') elseif b then log('x') end log('y')",
    );
    assert!(found.only_old.is_empty());
    let [call] = &found.fewer_places[..] else {
        panic!("{:?}", found.fewer_places);
    };
    assert_eq!((call.old_places, call.new_places), (3, 2));
    assert_eq!(call.expression, r#"log("x")"#);
    // More places are what a branch written twice gives.
    let found = compare("log('x')", "if a then log('x') else log('x') end");
    assert_eq!(
        found,
        CallComparison {
            old_calls: 1,
            new_calls: 2,
            ..CallComparison::default()
        }
    );
}

#[test]
fn what_luad_cannot_tell_is_not_called_lost() {
    // What `t` holds after the branch is not known.
    let old = "f({x or 1})";
    let new = "local t = {} if x then t[1] = x else t[1] = 1 end f(t)";
    let found = compare(old, new);
    assert_eq!(texts(&found.unsure_old), ["f({<1 | x>})"]);
    assert_eq!(texts(&found.unsure_new).len(), 1);
    assert!(found.only_old.is_empty() && found.only_new.is_empty());
    // The rest of the call still tells it from others.
    let found = compare(&old.replace("f(", "g("), new);
    assert_eq!(texts(&found.only_old), ["g({<1 | x>})"]);
    // The same unknown on both sides.
    let found = compare(new, new);
    assert_eq!((found.partly_known.len(), found.unsure_old.len()), (1, 0));
}

/// The calls that only one file makes, are unsure or have an unknown part, in this order.
fn counts(old: &str, new: &str) -> [usize; 3] {
    let found = compare(old, new);
    [
        found.only_old.len() + found.only_new.len(),
        found.unsure_old.len() + found.unsure_new.len(),
        found.partly_known.len(),
    ]
}

#[test]
fn a_change_far_into_a_long_string_is_found() {
    let long = "a".repeat(2_500);
    for call in [
        "f('LONG?')",
        "t['LONG?'].f()",
        "f('LONG?' .. x)",
        "f({k = 'LONG?'})",
    ] {
        let call = call.replace("LONG", &long);
        let (old, new) = (call.replace('?', "x"), call.replace('?', "y"));
        assert_eq!(counts(&old, &old), [0, 0, 0]);
        assert_eq!(counts(&old, &new), [2, 0, 0]);
    }
    // Longer than what is compared.
    let old = format!("f('{}', 1)", "a".repeat(9_000));
    assert_eq!(counts(&old, &old.replace("1", "2")), [0, 0, 1]);
}

#[test]
fn another_function_of_the_file_is_another_value() {
    let two = "local function a(x) h(x) end local function b(x) k(x) end ";
    let old = format!("{two} a(2) on(1, a) on(2, b)");
    assert_eq!(counts(&old, &old), [0, 0, 0]);
    let new = format!("{two} b(2) on(1, a) on(2, b)");
    assert_eq!(counts(&old, &new), [2, 0, 0]);
    let new = format!("{two} a(2) on(1, b) on(2, a)");
    assert_eq!(counts(&old, &new), [4, 0, 0]);
    // The other order gives the functions other numbers.
    let new = "local function b(x) k(x) end local function a(y) h(y) end a(2) on(1, a) on(2, b)";
    assert_eq!(counts(&old, new), [0, 0, 0]);
    // A function that lost a call is still the one passed on.
    let found = compare("on(function() f(1) g(2) end)", "on(function() f(1) end)");
    assert_eq!(texts(&found.only_old), ["g(2)"]);
    assert!(found.unsure_old.is_empty());
}

#[test]
fn whole_numbers_of_other_compilers_do_not_hide_a_function() {
    // Compilers for OpenWrt store them as integers.
    fn store_integers(function: &mut Prototype) {
        for constant in &mut function.constants {
            if let ConstantValue::Float { val, .. } = constant.value {
                constant.value = ConstantValue::Integer {
                    #[allow(clippy::cast_possible_truncation)]
                    val: val as i64,
                    raw_hex: String::new(),
                };
            }
        }
        function.protos.iter_mut().for_each(store_integers);
    }
    let two = "local function a() return 1 end local function b() return 2 end";
    let compile = |source: String| compile_and_parse_lua51(&source, true).expect("official Lua");
    let mut old = compile(format!("{two} on(1, a) on(2, b)"));
    store_integers(&mut old.main_proto);
    let same = compare_calls(&old, &compile(format!("{two} on(1, a) on(2, b)")));
    assert!(same.only_old.is_empty() && same.partly_known.is_empty());
    let swapped = compare_calls(&old, &compile(format!("{two} on(1, b) on(2, a)")));
    assert_eq!((swapped.only_old.len(), swapped.only_new.len()), (2, 2));
}

#[test]
fn a_function_that_only_one_file_has_can_be_any_other() {
    // The new `used` has the constants of the old `unused`.
    let old = "local function unused(x) return x + 112 end
        local function used(x) local n = 14 return x + n * 8 end on(used)";
    let new = "local function used(x) return x + 112 end on(used)";
    let [certain, ..] = counts(old, new);
    assert_eq!(certain, 0);
    // Calls to two of them are not one call in two places.
    let old = "local function a(x) local n = 25 return x + n * 8 end
        local function b(x) local m = 30 return x + m * 10 end if q then a(1) else b(1) end";
    let new = "local function a(x) return x + 200 end local function b(x) return x + 300 end
        local g = a if not q then g = b end g(1)";
    let found = compare(old, new);
    assert!(found.fewer_places.is_empty());
    assert_eq!(found.unsure_old.len(), 1);
}

#[test]
fn a_chosen_function_is_called_like_any_other() {
    let two = "local function a(x) h(x) end local function b(x) k(x) end";
    let old = format!("{two} local g = a if q then g = b end g(1)");
    assert_eq!(
        counts(&old, &format!("{two} if q then b(1) else a(1) end")),
        [0, 0, 0]
    );
}

#[test]
fn a_call_with_an_unknown_part_in_fewer_places_is_not_certain() {
    let old = "function run(f, q, a, b, i, j) if q then f(a[i]) else f(b[j]) end end";
    let new = "function run(f, q, a, b, i, j)
        local v if q then v = a[i] else v = b[j] end f(v) end";
    let lost = "function run(f, q, a, b, i, j) if q then f(a[i]) end end";
    let table = "f({q and 1 or 2, k = {r or s}})";
    let tables = "if q then f({1, k = {r or s}}) else f({2, k = {r or s}}) end";
    assert_same(table, table);
    assert_eq!(counts(table, tables), [0, 0, 1]);
    assert_eq!(counts(tables, table), [0, 1, 1]);
    for new in [new, lost] {
        let found = compare(old, new);
        assert!(found.fewer_places.is_empty() && found.only_old.is_empty());
        assert_eq!((found.unsure_old.len(), found.partly_known.len()), (1, 1));
    }
}

#[test]
fn a_call_that_may_be_in_fewer_places_is_found_in_any_order() {
    let (chosen, plain) = ("local fn = g if q then fn = f end fn(a[i])", "f(b[j])");
    for body in [
        format!("{chosen} {plain}"),
        format!("do {plain} end {chosen}"),
    ] {
        let old = format!("function run(q, a, b, i, j) {body} end");
        let found = compare(&old, "function run(q, a, b, i, j) f(a[i]) end");
        assert_eq!(
            (found.only_old.len(), found.unsure_old.len()),
            (1, 1),
            "{old}"
        );
        assert!(found.fewer_places.is_empty());
    }
    // A condition, and a combination that never happens.
    for (old, new) in [
        (
            "if q then f(a == 1) else f(b == 2) end",
            "local v if q then v = a == 1 else v = b == 2 end f(v)",
        ),
        (
            "local x = 1 if q then x = 2 end f(x, x) f(1, 2)",
            "if q then f(2, 2) else f(1, 1) end f(1, 2)",
        ),
    ] {
        let found = compare(old, new);
        assert!(found.fewer_places.is_empty() && found.only_old.is_empty());
        assert!(!found.unsure_old.is_empty());
    }
}

#[test]
fn what_a_condition_compares_is_not_known() {
    for old in [
        "assert(type(x) == 'string')",
        "assert(x and type(x) == 'string')",
    ] {
        let found = compare(old, &old.replace("string", "number"));
        let listed: Vec<_> = found
            .partly_known
            .iter()
            .map(|c| &c.expression[..7])
            .collect();
        assert_eq!(listed, ["assert("]);
    }
}

#[test]
fn a_chosen_value_has_its_own_parentheses() {
    let old = "local s = a .. b if q then s = c .. d end ";
    let new = "if q then f((not c) .. d) else f((not a) .. b) end";
    assert_ne!(counts(&format!("{old} f(not s)"), new), [0, 0, 0]);
    for call in ["f(not s)", "f(-s)", "f(s.x)", "f(#s .. 'x')"] {
        let branch = |value: &str| call.replace('s', value);
        let new = format!(
            "if q then {} else {} end",
            branch("(c .. d)"),
            branch("(a .. b)")
        );
        assert_same(&format!("{old} {call}"), &new);
    }
}

#[test]
fn combinations_that_may_not_happen_are_not_called_lost() {
    for (old, new) in [
        (
            "local obj = a if q then obj = b end obj:run()",
            "if q then b:run() else a:run() end",
        ),
        (
            "local x = 1 if q then x = 2 end f(x, x)",
            "if q then f(2, 2) else f(1, 1) end",
        ),
        (
            "local x, y = 1, 3 if q then x = 2 y = 4 end f(x, y)",
            "if q then f(2, 4) else f(1, 3) end",
        ),
    ] {
        let found = compare(old, new);
        assert!(
            found.only_old.is_empty() && found.only_new.is_empty(),
            "{old}"
        );
        assert_eq!(found.unsure_old[0].missing_forms.len(), 2, "{old}");
        assert!(found.unsure_new.is_empty());
    }
    // A value that is nowhere in the other file is lost.
    let old = "local x, y = 1, 3 if q then x = 2 y = 4 end f(x, y)";
    let found = compare(old, "f(1, 3) f(1, 4)");
    assert_eq!(found.only_old[0].missing_forms, ["f(2, 3)", "f(2, 4)"]);
}

#[test]
fn calls_with_a_part_that_luad_cannot_tell_are_listed() {
    let old = "local t = {mode = 'ro'} t[k] = v f(t)";
    let found = compare(old, &old.replace("ro", "rw"));
    assert_eq!(found.partly_known.len(), 1);
    assert_eq!(found.partly_known[0].call_id.to_string(), "proto:0:pc:7");
}

#[test]
fn every_form_in_fewer_places_is_listed() {
    let old = "local x = 'a' if p then x = 'b' end f(x) local y = 'a' if q then y = 'c' end f(y)
        local z = 'b' if r then z = 'c' end f(z)";
    let found = compare(old, "f('a') f('b') f('c')");
    let mut forms = found
        .fewer_places
        .iter()
        .map(|call| &call.expression[..])
        .collect::<Vec<_>>();
    forms.sort_unstable();
    assert_eq!(forms, [r#"f("a")"#, r#"f("b")"#, r#"f("c")"#]);
}

#[test]
fn files_with_too_much_to_compare_are_refused() {
    // Each call has 64 forms with all of the long string.
    let long = "a".repeat(7_500);
    let choices = (0..6).map(|at| format!("local x{at} = 1 if q{at} then x{at} = 2 end "));
    let source = format!(
        "local s = '{long}' {} {}",
        choices.collect::<String>(),
        "f(s, x0, x1, x2, x3, x4, x5) ".repeat(300)
    );
    let chunk = compile_and_parse_lua51(&source, true).expect("required official Lua");
    let found = compare_calls(&chunk, &chunk);
    assert!(found.is_limited);
    assert!(found.old_calls < 300);
}

fn diff(arguments: &[&str], old: &Path, new: &Path) -> Output {
    let mut command = Command::new(luad_binary_path());
    command.args(["diff", "--calls"]).args(arguments);
    command.arg(old).arg(new).env("NO_COLOR", "1");
    command.output().expect("run luad")
}

#[test]
fn the_command_prints_text_and_json_and_refuses_what_it_cannot_compare() {
    let folder = tempfile::tempdir().expect("folder");
    let write = |name: &str, bytes: Vec<u8>| {
        let path = folder.path().join(name);
        std::fs::write(&path, bytes).expect("write");
        path
    };
    let lua51 = |source: &str| compile_source_lua51(source, true).expect("required official Lua");
    let old = write("old.luac", lua51("f(1) f(1) g(2)"));
    let new = write("new.luac", lua51("f(1) g(3)"));

    let output = diff(&[], &old, &new);
    assert_eq!(output.status.code(), Some(0));
    let text = String::from_utf8(output.stdout).expect("text");
    let (old_name, new_name) = (old.display(), new.display());
    assert_eq!(
        text,
        format!(
            "Only in {old_name}:\n\
             - proto:0:pc:8 g(2)\n\
             Only in {new_name}:\n\
             + proto:0:pc:5 g(3)\n\
             In fewer places in {new_name}:\n\
             < proto:0:pc:2 f(1) [2 places, now 1]\n\
             Compared 3 calls with 2. Only in the first file: 1. Only in the second: 1. \
             Not certain: 0. In fewer places: 1.\n\
             Only calls and what is known of their arguments were compared. \
             Other code can still differ.\n"
        )
    );

    let output = diff(&["-f", "json"], &old, &new);
    let document: Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(document["data"]["only_old"][0]["expression"], "g(2)");
    assert_eq!(document["data"]["only_old"][0]["call_id"], "proto:0:pc:8");

    assert_eq!(diff(&["-f", "jsonl"], &old, &new).status.code(), Some(2));
    assert_eq!(diff(&["--semantic"], &old, &new).status.code(), Some(2));
    let fixtures = luad_oracle::find_workspace_root().join("tests/fixtures/precompiled");
    let lua54 = fixtures.join("lua54/hello.luac");
    let lua53 = fixtures.join("lua53/hello.luac");
    assert_eq!(diff(&[], &old, &lua54).status.code(), Some(2));
    assert_eq!(diff(&[], &lua53, &new).status.code(), Some(4));
}
