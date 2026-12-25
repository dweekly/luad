//! Memory must follow the size of the input, not the number of times the input refers to
//! itself.
//!
//! Each chunk here is a few tens of kilobytes and is shaped so that keeping one copy per
//! reference, per enclosing function, or per pair of blocks costs hundreds of megabytes or
//! more. The command runs under a fixed address-space limit, where an allocation past the
//! limit aborts it, so the check does not depend on sampling. Only Linux enforces the limit.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Output, Stdio};

const SMALL_KIB: u32 = 96 * 1024;
/// For the shapes whose analysis stops at a fixed budget instead of following the input.
const BUDGET_KIB: u32 = 384 * 1024;

const OP_MOVE: u32 = 0;
const OP_LOADK: u32 = 1;
const OP_GETGLOBAL: u32 = 5;
const OP_CONCAT: u32 = 21;
const OP_JMP: u32 = 22;
const OP_SETGLOBAL: u32 = 7;
const OP_CALL: u32 = 28;
const OP_RETURN: u32 = 30;
const OP_TFORLOOP: u32 = 33;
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

/// 8,000 open writes to the same list, in a function of 250 registers.
fn one_open_list_written_many_times() -> Vec<u8> {
    const OP_NEWTABLE: u32 = 10;
    const OP_SETLIST: u32 = 34;
    const OP_VARARG: u32 = 37;
    const JUMP_TO_NEXT: u32 = 131_071;
    let mut code = vec![i_abc(OP_NEWTABLE, 0, 0, 0)];
    for _ in 0..8_000 {
        code.extend([
            i_abc(OP_VARARG, 1, 0, 0),
            i_abc(OP_SETLIST, 0, 0, 1),
            i_abx(OP_JMP, 0, JUMP_TO_NEXT),
        ]);
    }
    chunk(function_with_registers(
        250,
        true,
        &with_return(code),
        &[],
        &[],
    ))
}

fn run_limited(file: &Path, args: &[&str], limit_kib: u32) -> (Option<i32>, String) {
    let output = run_limited_to(Stdio::null(), file, args, limit_kib);
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run_limited_to(stdout: Stdio, file: &Path, args: &[&str], limit_kib: u32) -> Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -v {limit_kib} && exec \"$@\""))
        .arg("sh")
        .arg(luad_oracle::luad_binary_path())
        .args(args)
        .arg(file)
        .stdout(stdout)
        .stderr(Stdio::piped())
        .output()
        .expect("run luad under an address-space limit")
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

#[test]
fn test_an_open_list_written_many_times_does_not_collect_every_write() {
    let commands: [&[&str]; 2] = [&["calls"], &["origins", "-f", "json"]];
    assert_commands(
        "open-list.luac",
        &one_open_list_written_many_times(),
        BUDGET_KIB,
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

#[test]
fn test_lists_of_values_with_a_long_history_are_not_copied_per_branch() {
    let history = format!(
        "return function(c) local v if c then v = 1 {} else v = 1 end ",
        "elseif c then v = 1 ".repeat(3_999)
    );
    let entries = "v, ".repeat(50);
    let lists: String = (1..9)
        .map(|n| format!("local t{n} = {{{entries}}} "))
        .collect();
    let stores: String = (1..9).map(|n| format!("c.a = t{n} ")).collect();
    let copies: String = (1..15).map(|n| format!("local a{n} = t ")).collect();
    let programs = [
        // Each branch reads every list, so another table may hold it too.
        format!(
            "{history} {lists} {} end",
            format!("if c then {stores} return end ").repeat(100)
        ),
        // Each branch calls something, which may change every list.
        format!(
            "{history} local t = {{{entries}}} {copies} {} end",
            "if c then c() return end ".repeat(1_000)
        ),
    ];
    for source in programs {
        let bytes = luad_oracle::compile_source_lua51(&source, true).expect("compile");
        assert_commands("lists.luac", &bytes, BUDGET_KIB, 0, &[&["origins"]]);
    }
}

#[test]
fn test_what_a_loop_goes_over_is_not_copied_per_variable_without_limit() {
    // Loops with 245 variables each, over a state joined from 200 values.
    let mut code = vec![i_abx(OP_GETGLOBAL, 0, 0)];
    code.extend((1..=200).map(|register| i_abx(OP_LOADK, register, 0)));
    code.push(i_abc(OP_CONCAT, 1, 1, 200));
    for _ in 0..800 {
        // The jump goes to the next instruction.
        code.extend([i_abc(OP_TFORLOOP, 0, 0, 245), i_abx(OP_JMP, 0, 131_071)]);
    }
    let main = with_return(code);
    let commands: [&[&str]; 2] = [&["origins", "-f", "json"], &["calls"]];
    assert_commands(
        "loop-variables.luac",
        &chunk(function_with_registers(
            250,
            true,
            &main,
            &[string_constant(b"f")],
            &[],
        )),
        BUDGET_KIB,
        0,
        &commands,
    );
}

#[test]
fn test_one_loop_does_not_copy_a_long_history_into_every_variable() {
    let variables: Vec<_> = (0..180).map(|n| format!("v{n}")).collect();
    let source = format!(
        "local x, y = a, b {} {} for {} in f, x do sink(v1) end",
        "y = x x = y ".repeat(700),
        "x = x + x ".repeat(7),
        variables.join(", ")
    );
    let bytes = luad_oracle::compile_source_lua51(&source, true).expect("compile");
    let commands: [&[&str]; 2] = [&["origins", "-f", "json"], &["calls"]];
    assert_commands("one-loop.luac", &bytes, SMALL_KIB, 0, &commands);
}

/// Search `files`, the first of which is the target. The summary must count `expected` files
/// as `status`, such as `files_analyzed`.
fn assert_callers(files: impl Iterator<Item = Vec<u8>>, status: &str, expected: usize) {
    let folder = tempfile::tempdir().expect("folder");
    let mut paths = Vec::new();
    for (n, bytes) in files.enumerate() {
        let path = folder.path().join(format!("{n}.luac"));
        std::fs::write(&path, bytes).expect("write file");
        paths.push(path);
    }
    let mut args = vec!["callers", "--proto", "0", "-f", "json"];
    args.extend(["--link-convention", "luci-module-trusted-init"]);
    let last = paths.pop().expect("a file");
    args.extend(paths.iter().map(|path| path.to_str().expect("UTF-8")));
    let output = run_limited_to(Stdio::piped(), &last, &args, SMALL_KIB);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let answer: serde_json::Value = serde_json::from_slice(&output.stdout).expect(&stderr);
    assert_eq!(answer["data"]["summary"][status], expected, "{stderr}");
}

#[test]
fn test_callers_holds_one_parsed_file_at_a_time() {
    // Each file takes about 13 MB once parsed.
    let file = |n: usize| {
        let nils = vec![vec![0]; 100_000 + n];
        chunk(function(true, &with_return(vec![]), &nils, &[]))
    };
    assert_callers((0..16).map(file), "files_analyzed", 16);
}

#[test]
fn test_callers_does_not_keep_files_it_cannot_search() {
    let target = chunk(function(true, &with_return(vec![]), &[], &[]));
    let text = std::iter::repeat_n(vec![b'-'; 1_000_000], 120);
    assert_callers(std::iter::once(target).chain(text), "files_failed", 120);
}
