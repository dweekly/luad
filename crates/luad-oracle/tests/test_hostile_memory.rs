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

const ADDRESS_SPACE_KIB: u32 = 96 * 1024;

const OP_LOADK: u32 = 1;
const OP_JMP: u32 = 22;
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
    let mut out = vec![0; 8 + 4 + 4];
    out.extend([0, 0, if is_main { 2 } else { 0 }, 2]);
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

fn run_limited(file: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -v {ADDRESS_SPACE_KIB} && exec \"$@\""))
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

fn assert_commands(name: &str, bytes: &[u8], expected_code: i32, commands: &[&[&str]]) {
    assert!(bytes.len() < 100_000, "{name} must stay a small file");
    let dir = tempfile::tempdir().expect("temporary directory");
    let file = dir.path().join(name);
    std::fs::write(&file, bytes).expect("write chunk");
    std::thread::scope(|scope| {
        for args in commands {
            let file = &file;
            scope.spawn(move || {
                let (code, stderr) = run_limited(file, args);
                assert_eq!(
                    code,
                    Some(expected_code),
                    "{name}: luad {args:?} under {ADDRESS_SPACE_KIB} KiB: {stderr}"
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
        0,
        &[&["inspect", "-f", "json"], &["inspect", "-f", "jsonl"]],
    );
}

#[test]
fn test_block_analysis_does_not_need_memory_per_pair_of_blocks() {
    assert_commands(
        "many-blocks.luac",
        &many_blocks(),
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
