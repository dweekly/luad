//! Memory must follow the size of the input, not the number of times the input refers to
//! itself.
//!
//! Each chunk here is a few tens of kilobytes and is shaped so that one copy per use costs
//! hundreds of megabytes. The command runs under a fixed address-space limit, where an
//! allocation past the limit aborts it, so the check does not depend on sampling. Only
//! Linux enforces the limit.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Stdio};

const ADDRESS_SPACE_KIB: u32 = 96 * 1024;

const OP_RETURN0: u32 = 71;

fn varint(value: usize) -> Vec<u8> {
    vec![
        (value >> 14) as u8,
        (value >> 7 & 127) as u8,
        (value & 127) as u8 | 128,
    ]
}

/// A string of over 40 bytes, which has its own constant tag.
fn long_string() -> Vec<u8> {
    let mut out = varint(60_001);
    out.extend([b'x'; 60_000]);
    out
}

fn function(
    code: &[u32],
    constants: &[Vec<u8>],
    upvalues: usize,
    children: &[Vec<u8>],
    upvalue_names: &[Vec<u8>],
) -> Vec<u8> {
    // Source, first and last line, parameters, vararg flag, registers.
    let mut out = vec![0x80, 0x80, 0x80, 0, 0, 2];
    out.extend(varint(code.len()));
    out.extend(code.iter().flat_map(|word| word.to_le_bytes()));
    out.extend(varint(constants.len()));
    out.extend(constants.concat());
    out.extend(varint(upvalues));
    out.extend(vec![[0u8; 3]; upvalues].concat());
    out.extend(varint(children.len()));
    out.extend(children.concat());
    // Line deltas, absolute lines, local variables.
    out.extend([0x80; 3]);
    out.extend(varint(upvalue_names.len()));
    out.extend(upvalue_names.concat());
    out
}

fn chunk(main: Vec<u8>) -> Vec<u8> {
    let mut out = b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x08".to_vec();
    out.extend(0x5678_i64.to_le_bytes());
    out.extend(370.5_f64.to_le_bytes());
    out.push(1);
    out.extend(main);
    out
}

/// 20,000 Lua 5.4 closures of one child that captures 255 values.
fn repeated_closure() -> Vec<u8> {
    const OP_CLOSURE: u32 = 79;
    let child = function(&[OP_RETURN0], &[], 255, &[], &[]);
    let mut code = vec![OP_CLOSURE; 20_000];
    code.push(OP_RETURN0);
    chunk(function(&code, &[], 1, &[child], &[]))
}

/// The same instructions 4,000 times over, in a function whose first constant and first
/// upvalue name are each `long_string`, if asked for.
fn repeated(instructions: &[u32], constant: bool, upvalue_name: bool) -> Vec<u8> {
    const LONG_STRING_TAG: u8 = 0x14;
    let mut code = instructions.repeat(4_000);
    code.push(OP_RETURN0);
    let constants = [[vec![LONG_STRING_TAG], long_string()].concat()];
    let names = [long_string()];
    chunk(function(
        &code,
        &constants[..usize::from(constant)],
        1,
        &[],
        &names[..usize::from(upvalue_name)],
    ))
}

fn run_limited(file: &Path, args: &[&str]) -> (Option<i32>, String) {
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit -v {ADDRESS_SPACE_KIB} && exec \"$@\""))
        .arg("sh")
        .arg(luad_oracle::luad_binary_path())
        .arg(args[0])
        .arg(file)
        .args(&args[1..])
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
fn test_a_file_that_repeats_closures_with_many_captures_is_refused() {
    let commands: [&[&str]; 6] = [
        &["validate"],
        &["disasm", "--effects"],
        &["explain", "proto:0:pc:0"],
        &["cfg", "-f", "json"],
        &["xrefs", "-f", "json", "--to-string", "x"],
        &["export"],
    ];
    assert_commands("repeated-closure.luac", &repeated_closure(), 5, &commands);
}

#[test]
fn test_a_long_string_is_not_copied_for_every_use() {
    const TO_NEXT: u32 = 56 | 0xff_ffff << 7;
    const K: u32 = 1 << 15;
    let commands: [&[&str]; 8] = [
        &["validate"],
        &["disasm"],
        &["disasm", "--effects"],
        &["inspect", "-f", "json"],
        &["explain", "proto:0:pc:0"],
        &["cfg", "-f", "json"],
        &["xrefs", "-f", "json"],
        &["query", "--where", "effect.write.register == 0"],
    ];
    for (name, instructions, constant, upvalue_name) in [
        ("loadk.luac", &[3_u32][..], true, false),
        ("getupval.luac", &[9], false, true),
        ("gettabup.luac", &[11], true, false),
        ("getfield.luac", &[14], true, false),
        ("setfield.luac", &[18 | K], true, false),
        ("eqk.luac", &[60, TO_NEXT], true, false),
    ] {
        let bytes = repeated(instructions, constant, upvalue_name);
        assert_commands(name, &bytes, 0, &commands);
    }
}
