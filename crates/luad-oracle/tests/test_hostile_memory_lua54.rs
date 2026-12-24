//! Memory must follow the size of the input, not the number of times the input refers to
//! itself.
//!
//! The chunk here is a few tens of kilobytes and is shaped so that listing every capture
//! of every closure costs hundreds of megabytes. The command runs under a fixed address-space limit, where an allocation past the
//! limit aborts it, so the check does not depend on sampling. Only Linux enforces the limit.
#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::{Command, Stdio};

const ADDRESS_SPACE_KIB: u32 = 96 * 1024;

/// 20,000 Lua 5.4 closures of one child that captures 255 values.
fn repeated_closure() -> Vec<u8> {
    fn varint(value: usize) -> Vec<u8> {
        vec![
            (value >> 14) as u8,
            (value >> 7 & 127) as u8,
            (value & 127) as u8 | 128,
        ]
    }
    fn function(code: &[u32], upvalues: usize, children: &[Vec<u8>]) -> Vec<u8> {
        // Source, first and last line, parameters, vararg flag, registers.
        let mut out = vec![0x80, 0x80, 0x80, 0, 1, 2];
        out.extend(varint(code.len()));
        out.extend(code.iter().flat_map(|word| word.to_le_bytes()));
        out.extend(varint(0));
        out.extend(varint(upvalues));
        out.extend(vec![[0u8; 3]; upvalues].concat());
        out.extend(varint(children.len()));
        out.extend(children.concat());
        // Line deltas, absolute lines, local variables, upvalue names.
        out.extend([0x80; 4]);
        out
    }
    const OP_RETURN0: u32 = 71;
    const OP_CLOSURE: u32 = 79;
    let child = function(&[OP_RETURN0], 255, &[]);
    let mut code = vec![OP_CLOSURE; 20_000];
    code.push(OP_RETURN0);
    let mut out = b"\x1bLua\x54\x00\x19\x93\r\n\x1a\n\x04\x08\x08".to_vec();
    out.extend(0x5678_i64.to_le_bytes());
    out.extend(370.5_f64.to_le_bytes());
    out.push(1);
    out.extend(function(&code, 1, &[child]));
    out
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
