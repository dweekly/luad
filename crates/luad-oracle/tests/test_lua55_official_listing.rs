//! The Lua 5.5 instruction listing and validator, checked against official `luac` 5.5.

use std::collections::BTreeSet;
use std::process::Command;

use luad_oracle::{luad_binary_path, require_luac54, require_luac55};

/// Exercises immediate, constant, table-size, loop, vararg, and jump operands.
const PROGRAM: &str = r#"
global print, setmetatable
local a, b, c = 1, -2, 3.5
local t = {1, 2, 3, x = a, y = b, z = "s"}
local big = {[1] = 1, a = 1, b = 1, c = 1, d = 1, e = 1, f = 1, g = 1, h = 1}
local s = (a << 3) | (5 << b) | (a >> 2) | (a & 7) ~ (b | 9)
local u = a + 1 - b * 2 / 3 % 4 // 5 ^ 6 .. "x"
if a == 1 or b ~= "k" or c < 10 or c > 2.0 or 4 <= a or not t then t.x = nil end
for i = 1, 10, 2 do t[i] = i; if i == a then goto done end end
for k, v in setmetatable, t do t[k] = v end
::done::
local function f(p, ...n) local x <close> = p; t:method(p, n[1], ...); return f(...) end
while a > -100 do a = a - 100; b = a == b end
return f, s, u, big, function() a = b; return a, #t, -a, ~a end
"#;

/// `(mnemonic, operands)` for every instruction, in listing order.
fn rows(listing: &str, columns_before_mnemonic: usize) -> Vec<(String, String)> {
    let known_line = |fields: &[&str]| {
        fields.len() > columns_before_mnemonic
            && fields[0].parse::<usize>().is_ok()
            && fields[columns_before_mnemonic]
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            && fields[columns_before_mnemonic].starts_with(|c: char| c.is_ascii_uppercase())
    };
    listing
        .lines()
        .filter_map(|line| {
            let code = line.split(';').next().unwrap_or_default();
            let fields: Vec<&str> = code.split_whitespace().collect();
            known_line(&fields).then(|| {
                (
                    fields[columns_before_mnemonic].to_string(),
                    fields[columns_before_mnemonic + 1..].join(" "),
                )
            })
        })
        .collect()
}

#[test]
fn listing_operands_match_official_luac() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("program.lua");
    let chunk = dir.path().join("program.luac");
    std::fs::write(&source, PROGRAM).unwrap();
    let official = Command::new(require_luac55())
        .args(["-l", "-o"])
        .args([&chunk, &source])
        .output()
        .unwrap();
    assert!(
        official.status.success(),
        "{}",
        String::from_utf8_lossy(&official.stderr)
    );
    let ours = Command::new(luad_binary_path())
        .arg("disasm")
        .arg(&chunk)
        .output()
        .unwrap();
    assert!(ours.status.success());

    let official = rows(&String::from_utf8_lossy(&official.stdout), 2);
    let ours = rows(&String::from_utf8_lossy(&ours.stdout), 1);
    assert_eq!(ours, official);

    let seen: BTreeSet<&str> = official.iter().map(|(name, _)| name.as_str()).collect();
    for required in ["SHLI", "SHRI", "NEWTABLE", "SETLIST", "LOADI", "EQI", "JMP"] {
        assert!(seen.contains(required), "{required} not exercised");
    }
}

/// Compile `source` with `luac` and require `luad validate` to accept the result.
fn assert_official_output_is_valid(luac: &std::path::Path, source_text: &str) {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.lua");
    let chunk = dir.path().join("source.luac");
    std::fs::write(&source, source_text).unwrap();
    let compiled = Command::new(luac)
        .arg("-o")
        .args([&chunk, &source])
        .status()
        .unwrap();
    assert!(compiled.success());
    let output = Command::new(luad_binary_path())
        .arg("validate")
        .arg(&chunk)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{source_text}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn final_return_past_the_last_register_is_valid() {
    // `RETURN A 1` returns nothing, so the compiler may emit A equal to the stack size.
    for luac in [require_luac54(), require_luac55()] {
        assert_official_output_is_valid(&luac, "local a, b, c");
    }
}

#[test]
fn generic_for_results_that_fill_the_stack_are_valid() {
    // The iterator's results overwrite the call frame, so the widest register is the
    // last result once there are more than three of them.
    for vars in ["a", "a, b", "a, b, c", "a, b, c, d", "a, b, c, d, e, f"] {
        for luac in [require_luac54(), require_luac55()] {
            assert_official_output_is_valid(&luac, &format!("for {vars} in f do end"));
        }
    }
}

#[test]
fn jump_targets_match_official_luac() {
    let source = "for i = 1, 9 do f(i) end for k in g() do if k then f(k) end end";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("loops.lua");
    std::fs::write(&path, source).unwrap();
    let official = Command::new(require_luac55())
        .args(["-p", "-l"])
        .arg(&path)
        .output()
        .unwrap();
    // The listing counts from one: `; to 12` and `; exit to 12` name our PC 11.
    let targets: Vec<(String, usize)> = String::from_utf8_lossy(&official.stdout)
        .lines()
        .filter_map(|line| {
            let (code, target) = line.split_once("to ")?;
            let mnemonic = code.split_whitespace().nth(2)?;
            Some((
                mnemonic.to_string(),
                target.trim().parse::<usize>().ok()? - 1,
            ))
        })
        .collect();
    let bytes = luad_oracle::compile_source_lua55(source, true).unwrap();
    let mut reader = luad_core::reader::SafeReader::new(&bytes);
    let chunk = luad_dialect_lua55::decode_chunk_lua55(&mut reader).unwrap();
    let ours: Vec<(String, usize)> = luad_dialect_lua55::lift_proto_lua55(&chunk.main_proto)
        .into_iter()
        .filter_map(|instruction| Some((instruction.mnemonic, instruction.jump_target?)))
        .collect();
    assert_eq!(ours, targets);
    for required in ["FORPREP", "FORLOOP", "TFORPREP", "TFORLOOP", "JMP"] {
        assert!(ours.iter().any(|(name, _)| name == required), "{required}");
    }
}
