//! `luad calls`: calls selected by name, described from bytecode and checked against source.

use std::path::Path;
use std::process::{Command, Output};

use luad_analysis::{list_calls, CallListing, CallNameMatch};
use luad_oracle::{
    compile_and_parse_lua51, compile_source_lua51, find_workspace_root, luad_binary_path,
};
use serde_json::Value;

fn list(source: &str, names: &[&str]) -> CallListing {
    let chunk = compile_and_parse_lua51(source, true).expect("required official Lua 5.1.5");
    let names: Vec<String> = names.iter().map(ToString::to_string).collect();
    list_calls(&chunk, &names, false)
}

/// Descriptions of the calls to `sink`, in file order.
fn sinks(source: &str) -> Vec<String> {
    let calls = list(source, &["sink"]).calls;
    calls.into_iter().map(|call| call.expression).collect()
}

#[test]
fn arguments_are_described_in_lua_terms() {
    for (source, expected) in [
        ("sink()", "sink()"),
        (
            "sink('a\\n', 1.5, true, nil)",
            r#"sink("a\n", 1.5, true, nil)"#,
        ),
        ("sink(x.y['a b'][2])", r#"sink(x.y["a b"][2.0])"#),
        ("sink(-x + #y * 2, not z)", "sink((-x + (#y * 2.0)), not z)"),
        ("sink('rm ' .. x .. ' -f')", r#"sink("rm " .. x .. " -f")"#),
        ("sink(('ls %s'):format(x))", r#"sink("ls %s":format(x))"#),
        ("sink(x:y(1))", "sink(x:y(1.0))"),
        ("sink(f(1), g(h(2)))", "sink(f(1.0), g(h(2.0)))"),
        ("sink(1, f())", "sink(1.0, f())"),
        ("local a, b = f() sink(b)", "sink(f()<result 2>)"),
        ("sink(...)", "sink(...)"),
        ("sink(1, ...)", "sink(1.0, ...)"),
        ("sink({x, 'b', f(1)})", r#"sink({x, "b", f(1.0)})"#),
        ("sink({f(1), g(2), ...})", "sink({f(1.0), g(2.0), ...})"),
        ("sink({cmd = x})", "sink({cmd = x})"),
        (
            "local s = require 'os'.execute sink(s)",
            "sink(require(\"os\").execute)",
        ),
        ("sink(function() end)", "sink(function 0/0)"),
        (
            "local a = 1 if x then a = 2 end sink(a)",
            "sink(<1.0 | 2.0>)",
        ),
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

/// A call may change any table it can reach, so only a table nobody else holds keeps its
/// contents.
#[test]
fn tables_that_a_call_could_change_are_not_described() {
    let kept = r#"sink({"a", f()})"#;
    assert_eq!(sinks("sink({'a', f()})"), [kept]);
    assert_eq!(sinks("sink({'a', (f())})"), [kept]);
    assert_eq!(sinks("local t = {'a', (f())} sink(t)"), [kept]);
    for source in [
        "local t = {'a'} g(t) sink(t)",
        "local t = {'a'} G = t f() sink(t)",
        "local t = {'a'} G.t = t f() sink(t)",
        "local t = {'a'} local u = t f() sink(t)",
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
        "local t = {'a'} local n = t.x f() sink(t)",
    ] {
        for found in sinks(source) {
            assert!(!found.contains("\"a\""), "{source}: {found}");
        }
    }
    // Lua stores the first 50 entries before it evaluates the 51st. The table is still
    // private then, but `f` can change another table it already holds.
    let rest = "1, ".repeat(49);
    let [kept] = &sinks(&format!("sink({{'a', {rest} (f())}})"))[..] else {
        panic!()
    };
    assert!(kept.starts_with(r#"sink({"a", 1.0"#) && kept.ends_with("f()})"));
    assert_eq!(
        sinks(&format!(
            "local i = {{'a'}} G = i sink({{i, {rest} (f())}})"
        )),
        ["sink(<unsupported-value>)"]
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
}

/// A function without one known name is described by what it is, and counted by that.
#[test]
fn functions_without_a_name_are_described() {
    use CallNameMatch::{LastPart, OneOf, Unnamed};
    for (source, expected, reason, matched) in [
        (
            "function f(a) a(1) end",
            "param[0](1.0)",
            Some("parameter"),
            None,
        ),
        (
            "function f(a) return function() a(1) end end",
            "0/0:param[0](1.0)",
            Some("parameter"),
            None,
        ),
        ("g()(1)", "g()(1.0)", Some("call-result"), None),
        (
            "local r = x and os.execute or io.popen r(1)",
            "<io.popen | os.execute>(1.0)",
            None,
            Some(OneOf),
        ),
        (
            "local r = x and y or io.popen r(1)",
            "<y | io.popen>(1.0)",
            None,
            None,
        ),
        (
            "function f(a) local r = x and a or os.execute r(1) end",
            "<param[0] | os.execute>(1.0)",
            Some("parameter"),
            Some(OneOf),
        ),
        (
            "function f(a) local r = x and a.execute or y r(1) end",
            "<y | param[0].execute>(1.0)",
            None,
            Some(LastPart),
        ),
        (
            "function f(a) a.b.execute(1) end",
            "param[0].b.execute(1.0)",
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
    let nested = format!("sink({}x{})", "f(".repeat(100), ")".repeat(100));
    let [one] = &sinks(&nested)[..] else { panic!() };
    assert!(one.contains("<result of proto:0:pc:"), "{one}");
    // Each result feeds the next call twice, so a full description would have 2^40 parts.
    let doubling = "local a = x ".to_string() + &"a = f(a, a) ".repeat(40) + "sink(a)";
    let [one] = &sinks(&doubling)[..] else {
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
    assert_eq!(summary["other_files"], 2);
    assert_eq!(summary["other_files_named_lua"], 1);

    let text = String::from_utf8(run(&[&["calls", folder], &names[..]].concat()).stdout).unwrap();
    let passwd = r#"proto:0/24:pc:20 os.execute(("(echo %s; sleep 1; echo %s) | passwd %s >/dev/null 2>&1" % {<unsupported-value>.util.shellquote(param[1]), <unsupported-value>.util.shellquote(param[1]), <unsupported-value>.util.shellquote(param[0])}))"#;
    assert!(text.contains(passwd), "{text}");
    assert!(text.contains("Skipped 2 files that aren't compiled Lua, 1 of them named .lua."));

    let all = run(&["calls", folder]).stdout;
    let computed = run(&["calls", folder, "--computed"]).stdout;
    assert!(computed.len() < all.len());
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
    assert_ne!(run(&["calls", bad]).status.code(), Some(0));
    assert_eq!(run(&["calls", "/nonexistent.luac"]).status.code(), Some(3));
    assert_eq!(run(&["calls"]).status.code(), Some(2));
    assert_eq!(
        run(&["calls", good, "--format", "json"]).status.code(),
        Some(2)
    );
    assert_eq!(run(&["calls", good, "--to", ""]).status.code(), Some(2));
}
