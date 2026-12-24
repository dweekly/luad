//! Compiled Lua behind a `#!` line reads like the same chunk without it.

use std::process::{Command, Output};

use luad_oracle::luad_binary_path;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

const LINE: &[u8] = b"#!/usr/bin/env lua\n";
const LNUM32: &str = "authority/lua51-openwrt-lnum32/authority_lnum32.luac";

fn fixture(path: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read(format!("{root}tests/fixtures/{path}")).expect("read fixture")
}

fn with_line(line: &[u8], chunk: &[u8]) -> Vec<u8> {
    [line, chunk].concat()
}

fn saved(bytes: &[u8]) -> NamedTempFile {
    let file = NamedTempFile::new().expect("temporary chunk");
    std::fs::write(file.path(), bytes).expect("write chunk");
    file
}

fn run(args: &[&str], file: &NamedTempFile) -> Output {
    Command::new(luad_binary_path())
        .args(args)
        .arg(file.path())
        .output()
        .expect("run luad")
}

fn json(output: &Output) -> Value {
    assert_eq!(output.status.code(), Some(0));
    serde_json::from_slice(&output.stdout).expect("JSON")
}

/// Subtract `shift` from every byte offset so two documents can be compared.
fn shift_offsets(value: &mut Value, shift: u64) -> usize {
    match value {
        Value::Object(map) => {
            let mut changed = 0;
            for (key, nested) in map {
                if key == "byte_offset" {
                    let offset = nested.as_u64().expect("offset");
                    *nested = (offset.checked_sub(shift).expect("offset past the line")).into();
                    changed += 1;
                } else {
                    changed += shift_offsets(nested, shift);
                }
            }
            changed
        }
        Value::Array(items) => items.iter_mut().map(|v| shift_offsets(v, shift)).sum(),
        _ => 0,
    }
}

#[test]
fn script_line_changes_only_offsets_and_file_identity() {
    for path in [
        LNUM32,
        "precompiled/lua51/closures.luac",
        "precompiled/lua52/closures.luac",
        "precompiled/lua53/closures.luac",
        "precompiled/lua54/closures.luac",
        "precompiled/lua55/closures.luac",
    ] {
        let plain = fixture(path);
        let script = with_line(LINE, &plain);
        let (plain_file, script_file) = (saved(&plain), saved(&script));

        let expected = json(&run(&["inspect", "-f", "json"], &plain_file));
        let mut actual = json(&run(&["inspect", "-f", "json"], &script_file));

        // Identity describes the whole file, not the part after the line.
        let digest = hex::encode(Sha256::digest(&script));
        for identity in [&actual["input_identity"], &actual["data"]] {
            assert_eq!(identity["sha256"], digest.as_str(), "{path}");
            assert_eq!(identity["byte_length"], script.len(), "{path}");
        }
        assert!(
            actual["interpretation"]["detection_evidence"]
                .as_str()
                .unwrap()
                .contains("skipped a 19-byte leading script line"),
            "{path}"
        );

        // The bytes at a reported offset are the instruction word itself.
        let first = &actual["data"]["main_proto"]["instructions"][0];
        let offset = first["source"]["byte_offset"].as_u64().unwrap() as usize;
        assert_eq!(
            first["raw_hex"],
            hex::encode(&script[offset..offset + 4]).as_str(),
            "{path}"
        );

        assert!(shift_offsets(&mut actual, LINE.len() as u64) > 10, "{path}");
        assert_eq!(
            actual["data"]["main_proto"], expected["data"]["main_proto"],
            "{path}"
        );
        assert_eq!(
            actual["data"]["header"], expected["data"]["header"],
            "{path}"
        );
    }
}

#[test]
fn every_reading_command_accepts_a_script_line() {
    let plain = saved(&fixture(LNUM32));
    let script = saved(&with_line(LINE, &fixture(LNUM32)));
    for args in [
        &["disasm"][..],
        &["validate", "--strict"],
        &["callees"],
        &["cfg"],
        &["callgraph"],
        &["origins"],
        &["xrefs"],
    ] {
        let (expected, actual) = (run(args, &plain), run(args, &script));
        assert_eq!(actual.status.code(), Some(0), "{args:?}");
        assert_eq!(actual.stdout, expected.stdout, "{args:?}");
    }
    let path = |file: &NamedTempFile| file.path().to_str().unwrap().to_string();
    for (before, after) in [
        (&["query"][..], &[][..]),
        (&["explain"], &["proto:0:pc:0"]),
        (&["diff"], &[&path(&plain)]),
        (&["callers", "--proto", "proto:0/0"], &[]),
    ] {
        let of = |file| {
            let file = path(file);
            let args: Vec<_> = before.iter().copied().chain([file.as_str()]).collect();
            Command::new(luad_binary_path())
                .args(args.into_iter().chain(after.iter().copied()))
                .output()
                .expect("run luad")
        };
        // These print the file's own identity, so compare only that both runs answer.
        assert_eq!(of(&plain).status.code(), Some(0), "{before:?}");
        assert_eq!(of(&script).status.code(), Some(0), "{before:?}");
        assert!(!of(&script).stdout.is_empty(), "{before:?}");
    }
    let output = run(&["export"], &script);
    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8(output.stdout)
        .unwrap()
        .contains("\"files_succeeded\":1"));
}

#[test]
fn other_leading_text_is_still_refused() {
    let chunk = fixture(LNUM32);
    for (name, bytes) in [
        ("no newline", with_line(b"#!/usr/bin/env lua", &chunk)),
        ("not a comment", with_line(b"!/usr/bin/env lua\n", &chunk)),
        ("two lines", with_line(b"#!/usr/bin/env lua\n\n", &chunk)),
        ("leading space", with_line(b" #!/usr/bin/env lua\n", &chunk)),
        ("source script", with_line(LINE, b"print('hello')\n")),
        ("line only", LINE.to_vec()),
    ] {
        let output = run(&["inspect"], &saved(&bytes));
        assert_eq!(output.status.code(), Some(4), "{name}");
        assert!(output.stdout.is_empty(), "{name}");
    }
}

#[test]
fn export_tells_a_script_from_a_damaged_chunk_behind_a_line() {
    let code = |bytes: &[u8]| {
        let output = run(&["export"], &saved(bytes));
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .find(|record| record["record_type"] == "diagnostic")
            .expect("diagnostic")["data"]["code"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(code(&with_line(LINE, b"print(1)\n")), "PARSE-SOURCE-001");
    let truncated = &fixture(LNUM32)[..40];
    assert_eq!(code(&with_line(LINE, truncated)), "PARSE-001");
}
