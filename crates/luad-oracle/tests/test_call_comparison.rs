//! `luad diff --calls`: which calls only one of two files makes, as after decompiling one.

use std::path::Path;
use std::process::{Command, Output};

use luad_analysis::{compare_calls, CallComparison, UnmatchedCall};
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
        (
            "f({q and 1 or 2, k = {r or s}})",
            "if q then f({1, k = {r or s}}) else f({2, k = {r or s}}) end",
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
    assert_eq!((found.partly_known, found.unsure_old.len()), (1, 0));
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
