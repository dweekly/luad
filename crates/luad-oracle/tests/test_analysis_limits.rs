//! When a limit stops Lua 5.1 analysis, every command either answers as it would without the
//! limit or says that the limit may have changed the answer.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn compile_to(path: &Path, source: &str) {
    let bytes = luad_oracle::compile_source_lua51(source, true).expect("compile");
    std::fs::write(path, bytes).expect("write chunk");
}

fn luad(args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(luad_oracle::luad_binary_path())
        .args(args)
        .output()
        .expect("run luad");
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 output");
    (output.status.code(), stdout)
}

fn records(lines: &str) -> Vec<Value> {
    lines
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON record"))
        .collect()
}

/// Runs luad on Lua 5.1 source and returns its exit code and JSON Lines output.
fn json_lines(source: &str, args: &[&str]) -> (Option<i32>, Vec<Value>) {
    let file = tempfile::NamedTempFile::new().expect("temporary file");
    compile_to(file.path(), source);
    let mut args = args.to_vec();
    args.push(file.path().to_str().expect("UTF-8 path"));
    let (code, lines) = luad(&args);
    (code, records(&lines))
}

/// Calls whose targets and arguments all depend on what the enclosing function did before.
fn program(before: &str, module: &str) -> String {
    format!(
        "{before}
        local f, q, p, s = function() end, require('{module}'), print, 5
        X = f
        return function(z)
            f(s) q.run(s) p(z) X() z:m(s)
            local either = z and f or q
            either(q)
            return f
        end"
    )
}

/// The same program below and above a limit, with the name of its module.
fn below_and_above_each_limit() -> Vec<(&'static str, [(String, String); 2])> {
    let history = |count| "local x = 1 local y ".to_string() + &"y = x x = y ".repeat(count);
    let wide = |count| {
        let names: Vec<_> = (0..180).map(|index| format!("r{index}")).collect();
        format!("local {} ", names.join(",")) + &"if r0 then end ".repeat(count)
    };
    let module = || "luci.sys".to_string();
    vec![
        (
            "history of a value",
            [1, 1_500].map(|count| (history(count), module())),
        ),
        (
            "registers times blocks",
            [1, 11_000].map(|count| (wide(count), module())),
        ),
        (
            "module name",
            [1_024, 1_025].map(|length| (String::new(), "m".repeat(length))),
        ),
        (
            "module path",
            [30, 33].map(|parts| (String::new(), vec!["m"; parts].join("."))),
        ),
    ]
}

/// What luad lists for each call in the inner function, without what moves when code is added
/// before it.
fn listed_calls(file: &str, command: &str) -> Vec<Value> {
    fn strip(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                fields.retain(|name, _| {
                    !matches!(name.as_str(), "evidence" | "constant_id" | "call_id" | "pc")
                });
                fields.values_mut().for_each(strip);
            }
            Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let (code, lines) = luad(&[command, "-f", "jsonl", file]);
    // `origins` also lists field accesses, and exits 5 when some of those may be missing.
    let may_exit_5 = command == "origins";
    assert!(
        code == Some(0) || may_exit_5 && code == Some(5),
        "{command}"
    );
    records(&lines)
        .into_iter()
        .map(|mut record| record["data"].take())
        .filter(|data| data["proto_path"] == "0/1" && !data["call_id"].is_null())
        .map(|mut data| {
            strip(&mut data);
            data
        })
        .collect()
}

/// How much a command found, and whether it said that a limit may have left something out.
fn found(file: &str, provider: &str, command: &[&str]) -> (usize, bool) {
    let mut args = command.to_vec();
    match command[0] {
        "callers" => args.extend([provider, file]),
        "export" => args.extend([file, provider]),
        _ => args.push(file),
    }
    let (code, output) = luad(&args);
    let limited = code == Some(5);
    assert!(limited || code == Some(0), "{command:?} gave {code:?}");
    if command.contains(&"json") {
        let document: Value = serde_json::from_str(&output).expect("JSON document");
        let (count, said) = match command[0] {
            "callers" => (
                &document["data"]["summary"]["caller_count"],
                &document["data"]["summary"]["degraded"],
            ),
            _ => (
                &document["data"]["count"],
                &document["data"]["is_truncated"],
            ),
        };
        assert_eq!(*said, limited, "{command:?}");
        return (count.as_u64().expect("count") as usize, limited);
    }
    let records = records(&output);
    let has_diagnostic = records.iter().any(|record| {
        record["data"]["code"]
            .as_str()
            .is_some_and(|code| code.starts_with("ANA-LIMIT-"))
            || record["record_type"] == "summary" && record["diagnostic_count"] == 1
    });
    let truncated = records.iter().any(|record| record["is_truncated"] == true);
    assert_eq!(
        (has_diagnostic, truncated),
        (limited, limited),
        "{command:?}"
    );
    let count = records
        .iter()
        .filter(|record| {
            record["data"]["relation"] == "calls"
                || record["data"]["status"] == "resolved"
                || record["record_type"] == "query_match"
        })
        .count();
    (count, limited)
}

#[test]
fn test_no_command_hides_that_a_limit_changed_its_answer() {
    let queries = [
        "call.target == \"proto:0/0\"",
        "call.reason == \"symbolic-path-only\"",
        "callee.path contains \"run\"",
        "callee.lookup.key == \"m\"",
        "callee.lookup.kind == \"self\"",
        "callee.status == \"resolved-prototype\"",
        "callee.status != \"resolved-prototype\"",
        "callee.status == \"unresolved\"",
        "callee.reason == \"control-flow-conflict\"",
        "callee.reason != \"missing-definition\"",
        "origin.kind == \"literal\"",
        "origin.kind != \"literal\"",
        "origin.argument.index == 0",
    ];
    let mut commands: Vec<Vec<&str>> = queries
        .iter()
        .flat_map(|query| {
            ["json", "jsonl"].map(|format| vec!["query", "-f", format, "--where", query])
        })
        .collect();
    let convention = ["--link-convention", "luci-module-setglobal"];
    commands.extend([
        vec!["xrefs", "-f", "jsonl"],
        vec!["xrefs", "-f", "jsonl", "--to", "proto:0/0"],
        vec!["export", "--facts", "xref"],
        [&["export", "--facts", "constant"], &convention[..]].concat(),
        [
            &["callers", "-f", "json", "--proto", "0/0"],
            &convention[..],
        ]
        .concat(),
    ]);

    let dir = tempfile::tempdir().expect("temporary directory");
    let mut changed = 0;
    for (limit, versions) in below_and_above_each_limit() {
        let files = versions.map(|(before, module)| {
            ["program", "provider"].map(|name| {
                let path =
                    dir.path()
                        .join(format!("{name}-{}-{}.luac", module.len(), before.len()));
                let source = match name {
                    "program" => program(&before, &module),
                    _ => format!("module('{module}') function run() end"),
                };
                compile_to(&path, &source);
                path.to_str().expect("UTF-8 path").to_string()
            })
        });
        let [below, above] = &files;

        for command in ["callees", "callgraph", "origins"] {
            let (below, above) = (
                listed_calls(&below[0], command),
                listed_calls(&above[0], command),
            );
            assert_eq!(below.len(), above.len(), "{limit}: {command}");
            for (below, above) in below.iter().zip(&above) {
                let above_text = above.to_string();
                assert!(!below.to_string().contains("-limit\""), "{limit}: {below}");
                if below != above {
                    changed += 1;
                    assert!(
                        above_text.contains("-limit\""),
                        "{limit}: {command} changed {below} to {above}"
                    );
                }
            }
        }
        for command in &commands {
            let (expected, limited) = found(&below[0], &below[1], command);
            assert!(!limited, "{limit}: {command:?}");
            assert!(expected > 0, "{limit}: {command:?} finds nothing");
            let (count, limited) = found(&above[0], &above[1], command);
            if count != expected {
                changed += 1;
                assert!(
                    limited,
                    "{limit}: {command:?} found {count}, not {expected}"
                );
            }
        }
    }
    // The limits do take answers away here, or the checks above would prove nothing.
    assert!(changed > 60, "{changed}");
}

#[test]
fn test_a_query_for_the_limit_itself_is_complete() {
    let source = swaps(1_500) + "return function() f(1) end";
    for (query, matches) in [
        ("call.reason == \"analysis-limit\"", 1),
        ("callee.reason == \"analysis-limit\"", 1),
    ] {
        let (code, records) = json_lines(&source, &["query", "-f", "jsonl", "--where", query]);
        assert_eq!(code, Some(0), "{query}");
        assert_eq!(records.last().expect("summary")["total_records"], matches);
    }
}

#[test]
fn test_a_query_says_that_a_limit_made_its_matches() {
    for query in [
        "origin.kind == \"unknown\"",
        "callee.status == \"unresolved\"",
    ] {
        for (count, code, matches) in [(1, 0, 0), (1_500, 5, 1)] {
            let source = "local f, v = function() end, 1 ".to_string()
                + &swaps(count)
                + " return function() f(v) end";
            let args = ["query", "-f", "jsonl", "--where", query];
            let (exit_code, records) = json_lines(&source, &args);
            assert_eq!(exit_code, Some(code), "{query}");
            let summary = records.last().expect("summary");
            assert_eq!(summary["total_records"], matches, "{query}");
        }
    }
}

#[test]
fn test_a_query_for_long_paths_is_marked_only_if_the_analysis_stopped() {
    let call = format!("require('{}')()", vec!["m"; 33].join("."));
    for query in [
        "callee.reason == \"path-limit\"",
        "call.reason == \"path-limit\"",
    ] {
        for (count, code, matches) in [(1, 0, 1), (1_500, 5, 0)] {
            let source = swaps(count) + &call;
            let args = ["query", "-f", "jsonl", "--where", query];
            let (exit_code, records) = json_lines(&source, &args);
            let summary = records.last().expect("summary");
            assert_eq!(exit_code, Some(code), "{query}");
            assert_eq!(summary["total_records"], matches, "{query}");
            assert_eq!(summary["is_truncated"], code == 5, "{query}");
        }
    }
}

#[test]
fn test_a_query_page_cut_by_its_size_and_by_a_limit_can_be_continued() {
    let source = swaps(500) + &"f(); ".repeat(2_500);
    let file = tempfile::NamedTempFile::new().expect("temporary file");
    compile_to(file.path(), &source);
    let path = file.path().to_str().expect("UTF-8 path");
    let where_target = ["--where", "call.target == \"proto:0/0\"", path];
    let page = |limit: &str, cursor: &[&str]| {
        let args = [
            &["query", "-f", "json", "--limit", limit],
            cursor,
            &where_target,
        ]
        .concat();
        let (code, output) = luad(&args);
        assert_eq!(code, Some(5));
        let mut document: Value = serde_json::from_str(&output).expect("JSON document");
        assert_eq!(document["data"]["is_truncated"], true);
        document["data"].take()
    };
    let all = page("3000", &[]);
    assert!(all["next_cursor"].is_null());
    let first = page("100", &[]);
    let next = first["next_cursor"].as_str().expect("another page");
    let rest = page("3000", &["--cursor", next]);
    assert!(rest["next_cursor"].is_null());
    let total = |pages: &[&Value]| -> u64 {
        pages
            .iter()
            .map(|page| page["count"].as_u64().expect("count"))
            .sum()
    };
    assert_eq!(total(&[&first, &rest]), total(&[&all]));
}

fn swaps(count: usize) -> String {
    "local f = function() end; local g; ".to_string() + &"g = f; f = g; ".repeat(count)
}

#[test]
fn test_a_callee_does_not_depend_on_the_other_facts_exported() {
    let source = swaps(500) + &"X = f; ".repeat(2_100) + "return function() print(1) end";
    let callees = |facts: &str| {
        let (code, records) = json_lines(&source, &["export", "--facts", facts]);
        assert_eq!(code, Some(0), "{facts}");
        records
            .into_iter()
            .filter(|record| record["record_type"] == "callee")
            .map(|record| record["data"].clone())
            .collect::<Vec<_>>()
    };
    let alone = callees("callee");
    assert_eq!(alone.len(), 1);
    assert_eq!(alone[0]["resolution"]["status"], "resolved-path");
    assert_eq!(callees("callee,call_relation"), alone);
}

#[test]
fn test_every_call_to_a_name_stored_once_has_its_target() {
    let source = swaps(1_000) + "X = f; " + &"X(); ".repeat(1_000);
    let (code, records) = json_lines(&source, &["xrefs", "-f", "jsonl", "--to", "proto:0/0"]);
    assert_eq!(code, Some(0));
    let calls = records
        .iter()
        .filter(|record| record["data"]["relation"] == "calls");
    assert_eq!(calls.count(), 1_000);

    let (_, relations) = json_lines(&source, &["callgraph", "-f", "jsonl"]);
    let shortened: Vec<_> = relations
        .iter()
        .map(|record| &record["data"]["resolution"])
        .filter(|resolution| resolution["evidence_incomplete"] == true)
        .collect();
    assert!(!shortened.is_empty() && shortened.len() < 1_000);
    for resolution in shortened {
        // The load of the name, the call and the store.
        let evidence = resolution["evidence"].as_array().expect("evidence");
        assert!(evidence.contains(&"proto:0:pc:2002".into()), "{evidence:?}");
        assert!(evidence.len() <= 4, "{evidence:?}");
    }
}

#[test]
fn test_calls_missing_from_xrefs_and_queries_are_reported() {
    let source = swaps(500) + &"f(); ".repeat(2_500);
    let (_, relations) = json_lines(&source, &["callgraph", "-f", "jsonl"]);
    let limited: Vec<_> = relations
        .iter()
        .filter(|record| record["data"]["resolution"]["reason"] == "analysis-limit")
        .map(|record| record["data"]["call_id"].as_str().expect("call ID"))
        .collect();
    assert!(
        !limited.is_empty() && limited.len() < 2_500,
        "{}",
        limited.len()
    );

    let target = "call.target == \"proto:0/0\"";
    for args in [
        &["xrefs", "-f", "jsonl", "--to", "proto:0/0"][..],
        &["query", "-f", "jsonl", "--limit", "2000", "--where", target],
    ] {
        let (code, records) = json_lines(&source, args);
        let summary = records.last().expect("summary");
        assert_eq!(code, Some(5), "{args:?}");
        assert_eq!(summary["is_truncated"], true, "{args:?}");
        assert_eq!(summary["diagnostic_count"], 1, "{args:?}");
    }
    let (code, export) = json_lines(&source, &["export", "--facts", "xref"]);
    assert_eq!(code, Some(5));
    assert!(export
        .iter()
        .any(|record| record["data"]["code"] == "ANA-LIMIT-004"));

    // Questions whose answer is complete are not marked.
    for args in [
        &["xrefs", "-f", "jsonl", "--from", limited[0]][..],
        &["xrefs", "-f", "jsonl", "--from", "proto:0:pc:1"],
        &["xrefs", "-f", "jsonl", "--to-string", "X"],
        &[
            "query",
            "-f",
            "jsonl",
            "--where",
            "call.reason == \"analysis-limit\"",
        ],
    ] {
        let expected = if args.contains(&limited[0]) { 5 } else { 0 };
        assert_eq!(json_lines(&source, args).0, Some(expected), "{args:?}");
    }
}

#[test]
fn test_every_call_keeps_its_number_of_arguments() {
    let call = format!("f({}) ", vec!["nil"; 239].join(","));
    let source = "local f ".to_string() + &call.repeat(12_000);
    let bytes = luad_oracle::compile_source_lua51(&source, true).expect("compile");
    let mut reader = luad_core::SafeReader::new(&bytes);
    let chunk = luad_dialect_lua51::decode_chunk_lua51(&mut reader).expect("chunk");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let windows: Vec<_> = analysis.prototypes[0]
        .calls
        .iter()
        .map(|call| &call.argument_window)
        .collect();
    assert_eq!(windows.len(), 12_000);
    assert!(windows
        .iter()
        .all(|window| window.argument_count() == Some(239)));
    assert!(windows
        .iter()
        .any(|window| matches!(window, luad_analysis::CallArgumentWindow::Open { .. })));

    for (index, matches) in [("238", 12_000), ("239", 0)] {
        let query = format!("origin.argument.index == {index}");
        let args = [
            "query", "-f", "jsonl", "--limit", "20000", "--where", &query,
        ];
        let (code, records) = json_lines(&source, &args);
        assert_eq!(code, Some(0));
        assert_eq!(records.last().expect("summary")["total_records"], matches);
    }
}

/// Code that the analysis of one function stops in, after `count` swaps.
fn stopping(count: usize) -> String {
    "local x = 1 local y ".to_string() + &"y = x x = y ".repeat(count)
}

#[test]
fn test_a_table_read_by_a_captured_key_is_missing_only_with_a_warning() {
    let source = |count| {
        stopping(count)
            + "local k = 'dir' return function(p) sink(p[k]) p[k].mode = 4 return p[k].opts end"
    };
    let fields = |count| {
        let (code, records) = json_lines(&source(count), &["origins", "-f", "jsonl"]);
        let fields = records
            .iter()
            .filter(|record| record["record_type"] == "parameter_field")
            .count();
        (code, fields)
    };
    assert_eq!(fields(1), (Some(0), 2));
    assert_eq!(fields(1_500), (Some(5), 0));
    let query = [
        "query",
        "-f",
        "jsonl",
        "--where",
        "origin.kind == \"field\"",
    ];
    for (count, code, matches) in [(1, 0, 1), (1_500, 5, 0)] {
        let (exit, records) = json_lines(&source(count), &query);
        assert_eq!(exit, Some(code));
        assert_eq!(records.last().expect("summary")["total_records"], matches);
    }
}

#[test]
fn test_a_store_that_never_runs_is_not_counted_after_a_limit() {
    for count in [1, 1_500] {
        let source = format!(
            "X = function() end local function a() {} do return end X = 1 end X()",
            stopping(count)
        );
        let query = [
            "query",
            "-f",
            "jsonl",
            "--where",
            "call.target == \"proto:0/0\"",
        ];
        let (code, records) = json_lines(&source, &query);
        assert_eq!(code, Some(0), "{count}");
        assert_eq!(records.last().expect("summary")["total_records"], 1);
    }
}

#[test]
fn test_a_module_name_without_a_path_is_not_a_limit() {
    for name in ["", "..."] {
        let source = format!("local m = require('{name}') m.run() m()");
        let query = [
            "query",
            "-f",
            "jsonl",
            "--where",
            "callee.lookup.key == \"run\"",
        ];
        let (code, records) = json_lines(&source, &query);
        assert_eq!(code, Some(0));
        assert_eq!(records.last().expect("summary")["total_records"], 1);
    }
}

#[test]
fn test_a_stop_in_one_function_marks_the_unknown_arguments_of_the_file() {
    let choices: String = (1..=8)
        .map(|index| format!("if a{index} then v = {index} end "))
        .collect();
    let query = [
        "query",
        "-f",
        "jsonl",
        "--where",
        "origin.kind == \"literal\"",
    ];
    // Nine possible values are too many to describe, which alone is not a limit.
    for (count, code) in [(1, 0), (1_500, 5)] {
        let source = format!(
            "local function other() {} end local v = 0 {choices} sink(v)",
            stopping(count)
        );
        assert_eq!(json_lines(&source, &query).0, Some(code));
    }
}

#[test]
fn test_functions_that_each_stay_within_a_limit_reach_the_one_for_the_file() {
    // The first functions keep their facts, and the later ones say why they have none.
    for (count, code) in [(1, 0), (14, 5)] {
        let swaps = "a, b = b, a ".repeat(1_000);
        let function = format!("local function f(p) local a, b {swaps} sink(p.x) end ");
        let source = function.repeat(count);
        let (exit, records) = json_lines(&source, &["origins", "-f", "jsonl"]);
        assert_eq!(exit, Some(code));
        let is_described = |index: usize| {
            let path = format!("0/{index}");
            records.iter().any(|record| {
                record["record_type"] == "parameter_field" && record["data"]["proto_path"] == path
            })
        };
        assert!(is_described(0));
        assert_eq!(is_described(count - 1), count == 1);
    }
}

#[test]
fn test_tables_that_share_one_large_value_are_described_until_the_limit() {
    // Forgetting the table inside `v` gives every field that holds it a copy of its own.
    let source = |tables: usize| {
        let mut source = "local v, c = p, c ".to_string();
        source += &"if c then v = p end ".repeat(400);
        source += &"v = v + v ".repeat(5);
        source += "v = v + ({}) ";
        for table in 0..tables {
            source += &format!("local t{table} = {{}} ");
            for field in 0..4 {
                source += &format!("t{table}.k{field} = v ");
            }
        }
        source += "foo() ";
        for table in 0..tables {
            // Only what following the table costs is left, not what listing it does.
            for field in 0..4 {
                source += &format!("t{table}.k{field} = 1 ");
            }
            source += &format!("sink(t{table}) ");
        }
        source
    };
    let limited = |tables| {
        let (_, records) = json_lines(&source(tables), &["origins", "-f", "jsonl"]);
        let text = serde_json::to_string(&records).expect("JSON");
        text.contains("analysis-limit")
    };
    assert!(!limited(1));
    assert!(limited(150));
}

#[test]
fn test_a_long_string_is_not_printed_for_every_use_of_it() {
    let text = "a".repeat(20_000);
    let programs = [
        ("origins", format!("local s = '{text}' "), "sink(s) "),
        ("callees", format!("local f = t['{text}'] "), "f() "),
        (
            "origins",
            "local p = ... return function(p) local x ".into(),
            "x = p.LONG ",
        ),
    ];
    for (command, before, used) in programs {
        let used = used.replace("LONG", &text);
        let after = if before.contains("return") { "end" } else { "" };
        let printed = |uses: usize| {
            let source = before.clone() + &used.repeat(uses) + after;
            let (_, records) = json_lines(&source, &[command, "-f", "jsonl"]);
            let lines = records.iter().map(ToString::to_string);
            lines.filter(|line| line.contains(&text)).count()
        };
        assert_eq!(printed(10), 10, "{command}");
        let many = printed(4_000);
        assert!((300..3_999).contains(&many), "{command}: {many}");
    }
    // A string that is itself called is not printed, so it hides no other call.
    let source = format!("local s = '{text}' {} os.execute()", "s() ".repeat(4_000));
    let (code, records) = json_lines(&source, &["callees", "-f", "jsonl"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        records[4_001]["data"]["resolution"]["segments"][1],
        "execute"
    );
}

fn count_of(records: &[Value], record_type: &str) -> usize {
    records
        .iter()
        .filter(|record| record["record_type"] == record_type)
        .count()
}

#[test]
fn test_a_table_changed_through_a_value_a_limit_hides_is_not_known() {
    // When `more` is false, `u` is `t`, and the write replaces "old".
    for count in [1, 1_500] {
        let source = format!(
            "{} local k = other return function()
                local t = {{'old'}} local u = t
                if more then u = k end
                u[1] = 'new' sink(t)
            end",
            stopping(count)
        );
        let query = [
            "query",
            "-f",
            "jsonl",
            "--where",
            "origin.kind == \"table\"",
        ];
        let (code, records) = json_lines(&source, &query);
        assert_eq!(
            records.last().expect("summary")["total_records"],
            0,
            "{count}"
        );
        let limited = count > 1000;
        assert_eq!(code, Some(if limited { 5 } else { 0 }), "{count}");

        // Here the table is one of two options, so the limit also hides the kind of the set.
        let source = format!(
            "{} local k = other return function()
                local t = {{'old'}} local u = t
                if more then k[1] = 'new' end
                sink(t)
            end",
            stopping(count)
        );
        let (code, records) = json_lines(&source, &query);
        assert_eq!(code, Some(if limited { 5 } else { 0 }), "{count}");
        let summary = records.last().expect("summary");
        assert_eq!(summary["is_truncated"], limited, "{count}");
    }
}

#[test]
fn test_only_a_hidden_table_makes_parameter_fields_incomplete() {
    let origins = ["origins", "-f", "jsonl"];
    // The captured value is too long to describe, but no field is read from it.
    let long = format!("x{}", ".x".repeat(24));
    let unrelated = format!("local v = {long} return function(p) return p.x, v end");
    let (code, records) = json_lines(&unrelated, &origins);
    assert_eq!((code, count_of(&records, "parameter_field")), (Some(0), 1));

    // Past the longest path luad describes, the table is no longer known to be the parameter's.
    for (length, code, found) in [(24, 0, 24), (28, 5, 24)] {
        let chain = format!("return function(p) return p{} end", ".x".repeat(length));
        let (exit, records) = json_lines(&chain, &origins);
        assert_eq!(
            (exit, count_of(&records, "parameter_field")),
            (Some(code), found)
        );
    }

    // An unknown table that never was the parameter's, whatever limit it reached.
    let nested = format!(
        "return function(p) local t = {{}} {} return p.ok, t[1] end",
        "t = {t} ".repeat(24)
    );
    let choices: String = (1..9).map(|n| format!("if f then t = g{n} end ")).collect();
    let choices = format!(
        "local v = {long} return function(p) local t = g0 {choices} return p.ok, t.x, v end"
    );
    for source in [nested, choices] {
        let (code, records) = json_lines(&source, &origins);
        assert_eq!((code, count_of(&records, "parameter_field")), (Some(0), 1));
    }

    // A captured key that a limit hides leaves out the fields below it. So does a long path that
    // a loop brings back to an access before it.
    let path = ".x".repeat(24);
    let key = |count| {
        let before = stopping(count);
        format!("{before} local k = 'k' return function(p) return p[k].x end")
    };
    let two_keys = |count| {
        let before = stopping(count);
        format!("{before} local k = 'k' return function(p) local r = 'r' return p[k][r].x end")
    };
    let looped = format!(
        "return function(p) local t = p
            while more do t.y = 1 if f then t = p{path} else t = p{path} end end
        end"
    );
    for source in [key(1), two_keys(1)] {
        let (code, records) = json_lines(&source, &origins);
        assert_eq!((code, count_of(&records, "parameter_field")), (Some(0), 1));
    }
    for source in [key(1_500), two_keys(1_500), looped] {
        assert_eq!(json_lines(&source, &origins).0, Some(5), "{source:.80}");
    }
}

#[test]
fn test_looking_for_copies_of_a_table_counts_towards_the_limit() {
    // Each write changes one entry in 15 lists of 100, whose entries carry a long history.
    let copied = format!(
        "return function(c) local v if c then v = 1 {} else v = 1 end
            local x = {{}} local y = x local a1 = {{x{}}} {} {} sink(c) end",
        "elseif c then v = 1 ".repeat(1_999),
        ", v".repeat(99),
        (2..16)
            .map(|n| format!("local a{n} = a1 "))
            .collect::<String>(),
        "if c then x.a = 1 return end ".repeat(80),
    );
    // Lists of 500 that differ only in the last entry.
    let zeros = "0, ".repeat(499);
    let each = |text: &dyn Fn(usize) -> String, count| (1..=count).map(text).collect::<String>();
    let writes = each(&|n| format!("x{n}.a = 1 "), 20);
    let compared = format!(
        "return function(c) local t = {{{zeros} 0}} {} local y {} {} {} sink(c) end",
        each(&|n| format!("local x{n} = {{{zeros} {n}}} "), 20),
        each(&|n| format!("y = x{n} "), 20),
        each(&|n| format!("local a{n} = t "), 170),
        format!("if c then {writes} return end ").repeat(100),
    );
    for source in [copied, compared] {
        let (code, _) = json_lines(&source, &["origins", "-f", "jsonl"]);
        assert_eq!(code, Some(5));
    }
}

#[test]
fn test_loop_variables_can_be_found_by_kind() {
    let query = [
        "query",
        "-f",
        "jsonl",
        "--where",
        "origin.kind == \"loop-variable\"",
    ];
    let source = "for i = 1, 3 do sink(i, x) end for _, v in ipairs(t) do sink(v) end";
    let (code, records) = json_lines(source, &query);
    assert_eq!(code, Some(0));
    assert_eq!(records.last().expect("summary")["total_records"], 2);
}

#[test]
fn test_describing_the_called_values_for_calls_takes_nothing_from_origins() {
    let double = "f = f + f ".repeat(8);
    let calls = "if r then return f() end ".repeat(3_000);
    let source = format!("local r, f = r, x {double} {calls} sink('x')");
    let (code, records) = json_lines(&source, &["origins", "--format", "jsonl"]);
    assert_eq!(code, Some(0));
    let mut origins = records.iter().filter(|r| r["record_type"] == "origin");
    let last = origins.next_back().expect("a call").to_string();
    assert!(last.contains(r#""display":"x""#), "{last}");
}

#[test]
fn test_calls_says_how_many_calls_a_limit_may_have_affected() {
    for (limit, programs) in below_and_above_each_limit() {
        for ((before, module), is_above) in programs.iter().zip([false, true]) {
            let source = program(before, module);
            let (code, records) = json_lines(&source, &["calls", "--format", "jsonl"]);
            assert_eq!(code, Some(0));
            let summary = records.last().expect("a summary");
            let limited = summary["data"]["limited_calls"].as_u64().expect("a count");
            assert_eq!(limited > 0, is_above, "{limit}: {limited}");
        }
    }
}

/// How many calls `calls` lists for `os.execute`, and how many a limit may have affected.
fn execute_calls(source: &str) -> (u64, u64) {
    let args = ["calls", "--format", "jsonl", "--to", "os.execute"];
    let (_, records) = json_lines(source, &args);
    let summary = &records.last().expect("a summary")["data"];
    let count = |name: &str| summary[name].as_u64().expect("a count");
    (count("calls_listed"), count("limited_calls"))
}

#[test]
fn test_calls_counts_a_call_that_only_a_limit_leaves_out() {
    let choices = |count: usize| {
        let others: String = (2..count)
            .map(|index| format!("if c{index} then f = f{index} end "))
            .collect();
        format!("local f = f1 {others} if c then f = os.execute end ")
    };
    let repeated = |count: usize| {
        let double = "f = f + f ".repeat(8);
        let calls = "if r then return f() end ".repeat(count);
        format!("local r, f = r, x {double} {calls} local k = 'execute' os[k]()")
    };
    let nested = |count: usize| format!("local s = x {} ", "s = -s ".repeat(count));

    assert_eq!(execute_calls(&(choices(8) + "f()")), (1, 0));
    assert_eq!(execute_calls(&(choices(9) + "f()")), (0, 1));
    assert_eq!(execute_calls(&(choices(8) + "pcall(f)")), (1, 0));
    assert_eq!(execute_calls(&(choices(9) + "pcall(f)")), (0, 1));
    assert_eq!(execute_calls(&repeated(100)), (1, 0));
    let (listed, limited) = execute_calls(&repeated(2_000));
    assert!(listed == 0 && limited > 0, "{listed}, {limited}");
    assert_eq!(execute_calls(&(nested(5) + "s()")), (0, 0));
    assert_eq!(execute_calls(&(nested(30) + "s()")), (0, 1));
    // `callees` follows longer names than `origins`, so this one is fully known.
    let long_name = format!("a{}()", ".b".repeat(28));
    assert_eq!(execute_calls(&long_name), (0, 0));
}
