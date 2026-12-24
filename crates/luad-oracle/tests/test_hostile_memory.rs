//! Memory must follow the size of the input, not the number of times the input refers to
//! itself.
//!
//! Each chunk here is a few tens of kilobytes and is shaped so that keeping one copy per
//! reference, per enclosing function, or per pair of blocks costs hundreds of megabytes or
//! more. The command runs under a fixed address-space limit, where an allocation past the
//! limit aborts it, so the check does not depend on sampling. Only Linux enforces the limit.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Stdio};

const SMALL_KIB: u32 = 96 * 1024;
/// For the shapes whose analysis stops at a fixed budget instead of following the input.
const BUDGET_KIB: u32 = 384 * 1024;

const OP_MOVE: u32 = 0;
const OP_LOADK: u32 = 1;
const OP_GETGLOBAL: u32 = 5;
const OP_JMP: u32 = 22;
const OP_SETGLOBAL: u32 = 7;
const OP_CALL: u32 = 28;
const OP_RETURN: u32 = 30;
const OP_CLOSURE: u32 = 36;

fn i_abx(op: u32, a: u32, bx: u32) -> u32 {
    op | (a << 6) | (bx << 14)
}

fn i_abc(op: u32, a: u32, b: u32, c: u32) -> u32 {
    op | (a << 6) | (c << 14) | (b << 23)
}

fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u64 + 1).to_le_bytes().to_vec();
    out.extend_from_slice(bytes);
    out.push(0);
    out
}

fn string_constant(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![4];
    out.extend(string(bytes));
    out
}

/// A stripped Lua 5.1 function in the little-endian 64-bit layout.
fn function(is_main: bool, code: &[u32], constants: &[Vec<u8>], children: &[Vec<u8>]) -> Vec<u8> {
    function_with_registers(2, is_main, code, constants, children)
}

fn function_with_registers(
    registers: u8,
    is_main: bool,
    code: &[u32],
    constants: &[Vec<u8>],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = vec![0; 8 + 4 + 4];
    out.extend([0, 0, if is_main { 2 } else { 0 }, registers]);
    out.extend((code.len() as u32).to_le_bytes());
    out.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    out.extend((constants.len() as u32).to_le_bytes());
    out.extend(constants.concat());
    out.extend((children.len() as u32).to_le_bytes());
    out.extend(children.concat());
    out.extend([0; 4 * 3]);
    out
}

fn chunk(main: Vec<u8>) -> Vec<u8> {
    let mut out = b"\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00".to_vec();
    out.extend(main);
    out
}

fn with_return(mut code: Vec<u32>) -> Vec<u32> {
    code.push(i_abc(OP_RETURN, 0, 1, 0));
    code
}

/// 3,000 instructions that all name one 20,000-byte constant.
fn shared_constant() -> Vec<u8> {
    let code = with_return(vec![i_abx(OP_LOADK, 0, 0); 3_000]);
    chunk(function(
        true,
        &code,
        &[string_constant(&[b'x'; 20_000])],
        &[],
    ))
}

/// 2,000 damaged instructions inside 100 nested functions.
fn nested_damage() -> Vec<u8> {
    let mut nested = function(
        false,
        &with_return(vec![i_abx(OP_LOADK, 0, 7); 2_000]),
        &[],
        &[],
    );
    for depth in (0..100).rev() {
        let code = with_return(vec![i_abx(OP_CLOSURE, 0, 0)]);
        nested = function(depth == 0, &code, &[], &[nested]);
    }
    chunk(nested)
}

/// 15,000 instructions inside 100 nested functions.
fn nested_code() -> Vec<u8> {
    let constants = [string_constant(b"x")];
    let code = with_return(vec![i_abx(OP_LOADK, 0, 0); 15_000]);
    let mut nested = function(false, &code, &constants, &[]);
    for depth in (0..100).rev() {
        let code = with_return(vec![i_abx(OP_CLOSURE, 0, 0)]);
        nested = function(depth == 0, &code, &[], &[nested]);
    }
    chunk(nested)
}

/// 20,000 basic blocks of one instruction each.
fn many_blocks() -> Vec<u8> {
    let jump_to_next = i_abx(OP_JMP, 0, 131_071);
    chunk(function(
        true,
        &with_return(vec![jump_to_next; 20_000]),
        &[],
        &[],
    ))
}

/// One value copied over itself once in each of 10,000 blocks, so its history keeps growing.
fn long_copies() -> Vec<u8> {
    let mut code = vec![i_abx(OP_GETGLOBAL, 0, 0)];
    for _ in 0..10_000 {
        code.extend([i_abc(OP_MOVE, 0, 0, 0), i_abx(OP_JMP, 0, 131_071)]);
    }
    code.push(i_abc(OP_CALL, 0, 1, 1));
    let constants = [string_constant(b"print")];
    chunk(function(true, &with_return(code), &constants, &[]))
}

/// 12,000 calls of 239 arguments each.
fn many_arguments() -> Vec<u8> {
    let code = with_return(vec![i_abc(OP_CALL, 0, 240, 1); 12_000]);
    chunk(function_with_registers(250, true, &code, &[], &[]))
}

/// 8,000 stores to one global name and 8,000 calls to it. Each call has 8,000 possible targets.
fn one_name_stored_and_called() -> Vec<u8> {
    let mut code = vec![i_abx(OP_SETGLOBAL, 0, 0); 8_000];
    for _ in 0..8_000 {
        code.extend([i_abx(OP_GETGLOBAL, 0, 0), i_abc(OP_CALL, 0, 1, 1)]);
    }
    let constants = [string_constant(b"f")];
    chunk(function(true, &with_return(code), &constants, &[]))
}

/// 12,000 calls while a closure may write 120 locals, none of them next to another.
fn calls_beside_a_writing_closure() -> Vec<u8> {
    const OP_SETUPVAL: u32 = 8;
    let writes = (0..120)
        .map(|slot| i_abc(OP_SETUPVAL, 0, slot, 0))
        .collect();
    let mut child = function(false, &with_return(writes), &[], &[]);
    let upvalue_count = 8 + 4 + 4;
    child[upvalue_count] = 120;
    let mut code = vec![i_abx(OP_CLOSURE, 0, 0)];
    code.extend((0..120).map(|slot| i_abc(OP_MOVE, 0, slot * 2 + 1, 0)));
    code.extend(vec![i_abc(OP_CALL, 241, 1, 1); 12_000]);
    chunk(function_with_registers(
        250,
        true,
        &with_return(code),
        &[],
        &[child],
    ))
}

fn run_limited(file: &Path, args: &[&str], limit_kib: u32) -> (Option<i32>, String) {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -v {limit_kib} && exec \"$@\""))
        .arg("sh")
        .arg(luad_oracle::luad_binary_path())
        .args(args)
        .arg(file)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run luad under an address-space limit");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn assert_commands(
    name: &str,
    bytes: &[u8],
    limit_kib: u32,
    expected_code: i32,
    commands: &[&[&str]],
) {
    assert!(bytes.len() < 100_000, "{name} must stay a small file");
    let dir = tempfile::tempdir().expect("temporary directory");
    let file = dir.path().join(name);
    std::fs::write(&file, bytes).expect("write chunk");
    std::thread::scope(|scope| {
        for args in commands {
            let file = &file;
            scope.spawn(move || {
                let (code, stderr) = run_limited(file, args, limit_kib);
                assert_eq!(
                    code,
                    Some(expected_code),
                    "{name}: luad {args:?} under {limit_kib} KiB: {stderr}"
                );
            });
        }
    });
}

#[test]
fn test_one_constant_used_many_times_is_not_copied_per_use() {
    assert_commands(
        "shared-constant.luac",
        &shared_constant(),
        SMALL_KIB,
        0,
        &[
            &["disasm"],
            &["disasm", "--effects"],
            &["disasm", "-f", "jsonl"],
            &["cfg", "-f", "json"],
            &["callees", "-f", "json"],
            &["origins", "-f", "json"],
            &["xrefs", "-f", "json", "--to-string", "x"],
            &["export"],
        ],
    );
}

#[test]
fn test_nested_damage_is_not_copied_per_enclosing_function() {
    assert_commands(
        "nested-damage.luac",
        &nested_damage(),
        SMALL_KIB,
        1,
        &[
            &["disasm"],
            &["disasm", "--effects"],
            &["disasm", "-f", "json"],
            &["disasm", "-f", "jsonl"],
        ],
    );
}

#[test]
fn test_nested_code_is_not_copied_per_enclosing_function() {
    assert_commands(
        "nested-code.luac",
        &nested_code(),
        SMALL_KIB,
        0,
        &[&["inspect", "-f", "json"], &["inspect", "-f", "jsonl"]],
    );
}

#[test]
fn test_block_analysis_does_not_need_memory_per_pair_of_blocks() {
    assert_commands(
        "many-blocks.luac",
        &many_blocks(),
        SMALL_KIB,
        0,
        &[
            &["cfg", "-f", "json"],
            &["callees", "-f", "json"],
            &["callgraph", "-f", "json"],
            &["origins", "-f", "json"],
            &["xrefs", "-f", "json", "--to-string", "x"],
        ],
    );
}

#[test]
fn test_growing_history_of_a_value_stops_at_a_budget() {
    let commands: [&[&str]; 3] = [
        &["callees", "-f", "json"],
        &["callgraph", "-f", "json"],
        &["origins", "-f", "json"],
    ];
    assert_commands("long-copies.luac", &long_copies(), BUDGET_KIB, 0, &commands);
    // The one call loses its target, which cross-references cannot show, so export reports it.
    assert_commands(
        "long-copies.luac",
        &long_copies(),
        BUDGET_KIB,
        5,
        &[&["export"]],
    );
}

#[test]
fn test_call_arguments_stop_at_a_budget() {
    let commands: [&[&str]; 2] = [&["callees", "-f", "json"], &["origins", "-f", "json"]];
    assert_commands(
        "many-arguments.luac",
        &many_arguments(),
        BUDGET_KIB,
        0,
        &commands,
    );
}

#[test]
fn test_stores_listed_per_call_stop_at_a_budget() {
    let commands: [&[&str]; 3] = [
        &["callgraph", "-f", "json"],
        &["xrefs", "-f", "json", "--to-string", "f"],
        &["export"],
    ];
    assert_commands(
        "one-name.luac",
        &one_name_stored_and_called(),
        BUDGET_KIB,
        0,
        &commands,
    );
}

#[test]
fn test_calls_beside_a_writing_closure_do_not_each_list_every_captured_local() {
    let commands: [&[&str]; 4] = [
        &["callees", "-f", "json"],
        &["callgraph", "-f", "json"],
        &["origins", "-f", "json"],
        &["export"],
    ];
    assert_commands(
        "writing-closure.luac",
        &calls_beside_a_writing_closure(),
        SMALL_KIB,
        0,
        &commands,
    );
}

/// Two registers copied into each other `copies` times, so both carry a long history.
fn swap_history(first: u32, copies: usize) -> Vec<u32> {
    let mut code = vec![first];
    for _ in 0..copies {
        code.extend([i_abc(OP_MOVE, 1, 0, 0), i_abc(OP_MOVE, 0, 1, 0)]);
    }
    code
}

#[test]
fn test_history_of_a_single_store_is_not_copied_per_call_without_limit() {
    // Each function has its own global, so a limit per function or per name would not hold.
    let functions: Vec<_> = (0..8u32)
        .map(|index| {
            let mut code = swap_history(i_abx(OP_CLOSURE, 0, 0), 500);
            code.push(i_abx(OP_SETGLOBAL, 0, 0));
            for _ in 0..1_000 {
                code.extend([i_abx(OP_GETGLOBAL, 0, 0), i_abc(OP_CALL, 0, 1, 1)]);
            }
            let name = string_constant(format!("f{index}").as_bytes());
            let child = function(false, &with_return(Vec::new()), &[], &[]);
            function(false, &with_return(code), &[name], &[child])
        })
        .collect();
    let main = with_return((0..8).map(|index| i_abx(OP_CLOSURE, 0, index)).collect());
    let commands: [&[&str]; 2] = [
        &["callgraph", "-f", "json"],
        &["xrefs", "-f", "json", "--to-string", "f1"],
    ];
    assert_commands(
        "one-store-each.luac",
        &chunk(function(true, &main, &[], &functions)),
        BUDGET_KIB,
        0,
        &commands,
    );
}

#[test]
fn test_history_of_a_captured_value_is_not_copied_per_closure_without_limit() {
    // A closure that captures register 0, 800 times over.
    let mut code = swap_history(i_abx(OP_GETGLOBAL, 0, 0), 800);
    for index in 0..800 {
        code.extend([i_abx(OP_CLOSURE, 1, index), i_abc(OP_MOVE, 0, 0, 0)]);
    }
    let mut child = function(false, &with_return(Vec::new()), &[], &[]);
    // The upvalue count follows the source name and the two line numbers.
    child[8 + 4 + 4] = 1;
    let commands: [&[&str]; 2] = [&["callees", "-f", "json"], &["origins", "-f", "json"]];
    assert_commands(
        "captures.luac",
        &chunk(function(
            true,
            &with_return(code),
            &[string_constant(b"print")],
            &vec![child; 800],
        )),
        BUDGET_KIB,
        0,
        &commands,
    );
}

/// Runs luad on Lua 5.1 source and returns its exit code and JSON Lines output.
fn json_lines(source: &str, args: &[&str]) -> (Option<i32>, Vec<serde_json::Value>) {
    let file = tempfile::NamedTempFile::new().expect("temporary file");
    let bytes = luad_oracle::compile_source_lua51(source, true).expect("compile");
    std::fs::write(file.path(), bytes).expect("write chunk");
    let output = Command::new(luad_oracle::luad_binary_path())
        .args(args)
        .arg(file.path())
        .output()
        .expect("run luad");
    let lines = String::from_utf8(output.stdout).expect("UTF-8 output");
    let records = lines
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON record"))
        .collect();
    (output.status.code(), records)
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
    let dir = tempfile::tempdir().expect("temporary directory");
    let file = dir.path().join("many-arguments.luac");
    std::fs::write(&file, many_arguments()).expect("write chunk");
    let output = Command::new(luad_oracle::luad_binary_path())
        .args(["query", "-f", "json", "--limit", "20000"])
        .args(["--where", "origin.argument.index == 238"])
        .arg(&file)
        .output()
        .expect("run luad");
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("query document");
    assert_eq!(document["data"]["count"], 12_000);

    let bytes = many_arguments();
    let mut reader = luad_core::SafeReader::new(&bytes);
    let chunk = luad_dialect_lua51::decode_chunk_lua51(&mut reader).expect("chunk");
    let analysis = luad_analysis::analyze_chunk_origins(&chunk);
    let windows: Vec<_> = analysis.prototypes[0]
        .calls
        .iter()
        .map(|call| &call.argument_window)
        .collect();
    assert!(windows
        .iter()
        .all(|window| window.argument_count() == Some(239)));
    assert!(windows
        .iter()
        .any(|window| matches!(window, luad_analysis::CallArgumentWindow::Open { .. })));
}
