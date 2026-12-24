//! Commands must not report success for a chunk that failed validation.
//!
//! The inputs are committed OpenWrt LNUM32 and Lua 5.4 chunks whose opcode numbers are
//! changed behind an untouched header, as vendor firmware does. The unmodified chunk is
//! the control for every assertion.

use std::process::{Command, Output};

use luad_core::diagnostic::Severity;
use luad_core::limits::{ParseMode, ResourceLimits};
use luad_core::model::Prototype;
use luad_core::reader::SafeReader;
use luad_core::Dialect;
use luad_oracle::luad_binary_path;
use serde_json::Value;
use tempfile::NamedTempFile;

const LNUM32: &str = "tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac";
const LUA54: &str = "tests/fixtures/precompiled/lua54/hello.luac";
const OP_RETURN: u32 = 30;
const OP_CLOSE: u32 = 35;

fn fixture(path: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read(format!("{root}{path}")).expect("read committed fixture")
}

fn collect_words(proto: &Prototype, words: &mut Vec<(usize, u32)>) {
    for instruction in &proto.instructions {
        words.push((instruction.source.byte_offset, instruction.raw_word));
    }
    for child in &proto.protos {
        collect_words(child, words);
    }
}

/// Rewrite each Lua 5.1 opcode number, leaving operands and every other byte alone.
fn renumber(bytes: &[u8], map: impl Fn(u32) -> u32) -> Vec<u8> {
    let dialect = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32,
    };
    let mut reader =
        SafeReader::with_options(bytes, 0, ResourceLimits::default(), ParseMode::Strict);
    let chunk = dialect.decode_chunk(&mut reader).expect("decode control");
    let mut words = Vec::new();
    collect_words(&chunk.main_proto, &mut words);
    assert!(words.len() > 10, "fixture must contain real code");
    let mut out = bytes.to_vec();
    for (offset, word) in words {
        let changed = (word & !0x3f) | map(word & 0x3f);
        out[offset..offset + 4].copy_from_slice(&changed.to_le_bytes());
    }
    assert_ne!(out, bytes, "the renumbering must change the chunk");
    assert_eq!(out[..12], bytes[..12], "the header must stay ordinary");
    out
}

fn swap_return_and_close(opcode: u32) -> u32 {
    match opcode {
        OP_RETURN => OP_CLOSE,
        OP_CLOSE => OP_RETURN,
        other => other,
    }
}

fn rotate_all(opcode: u32) -> u32 {
    (opcode + 7) % 38
}

fn invalid_lua54() -> Vec<u8> {
    let mut bytes = fixture(LUA54);
    // Instruction 0 of the main function, as in test_analysis_eligibility.rs.
    bytes[64] = 0x7e;
    bytes
}

fn saved(bytes: &[u8]) -> NamedTempFile {
    let file = NamedTempFile::new().expect("temporary chunk");
    std::fs::write(file.path(), bytes).expect("write chunk");
    file
}

fn run(args: &[&str]) -> Output {
    Command::new(luad_binary_path())
        .args(args)
        .output()
        .expect("run luad")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("UTF-8")
}

fn invalid_inputs() -> Vec<(&'static str, Vec<u8>, &'static str)> {
    let lnum32 = fixture(LNUM32);
    vec![
        (
            "RETURN and CLOSE swapped",
            renumber(&lnum32, swap_return_and_close),
            "lua5.1-lnum32",
        ),
        (
            "every opcode renumbered",
            renumber(&lnum32, rotate_all),
            "lua5.1-lnum32",
        ),
        ("bad Lua 5.4 opcode", invalid_lua54(), "lua5.4"),
    ]
}

#[test]
fn single_file_commands_print_output_but_fail_on_invalid_chunks() {
    for (name, bytes, profile) in invalid_inputs() {
        let file = saved(&bytes);
        let path = file.path().to_str().unwrap();
        let commands: [&[&str]; 8] = [
            &["inspect", path],
            &["inspect", path, "-f", "json"],
            &["inspect", path, "-f", "jsonl"],
            &["disasm", path],
            &["disasm", path, "-f", "json"],
            &["disasm", path, "-f", "jsonl"],
            &["explain", path, "proto:0:pc:0"],
            &["explain", path, "proto:0:pc:0", "-f", "json"],
        ];
        for args in commands {
            let output = run(args);
            let stderr = text(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{name}: {args:?}: {stderr}");
            assert!(!output.stdout.is_empty(), "{name}: {args:?} kept no output");
            assert_eq!(stderr.lines().count(), 1, "{name}: {args:?}: {stderr}");
            assert!(
                stderr.contains(&format!("chunk failed validation as '{profile}'")),
                "{name}: {args:?}: {stderr}"
            );
        }
        assert_eq!(run(&["validate", path]).status.code(), Some(1), "{name}");
    }
}

#[test]
fn invalid_disassembly_carries_the_warning_in_its_own_output() {
    for (name, bytes, profile) in invalid_inputs() {
        let file = saved(&bytes);
        let path = file.path().to_str().unwrap();

        let listing = text(&run(&["disasm", path]).stdout);
        let first = listing.lines().next().unwrap();
        assert!(
            first.starts_with(&format!(
                "; WARNING: this chunk failed validation as '{profile}'"
            )),
            "{name}: {first}"
        );

        let disasm: Value =
            serde_json::from_slice(&run(&["disasm", path, "-f", "json"]).stdout).unwrap();
        let inspect: Value =
            serde_json::from_slice(&run(&["inspect", path, "-f", "json"]).stdout).unwrap();
        assert_eq!(inspect["data"]["verdict"], "invalid", "{name}");
        let errors: Vec<_> = inspect["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["severity"] == "error")
            .collect();
        assert!(!errors.is_empty(), "{name}");
        let reported = disasm["diagnostics"].as_array().unwrap();
        for error in errors {
            assert!(reported.contains(error), "{name}: disasm lost {error}");
        }
    }
}

#[test]
fn valid_chunks_keep_clean_output_and_exit_zero() {
    for path in [LNUM32, LUA54] {
        let file = saved(&fixture(path));
        let path = file.path().to_str().unwrap();
        for args in [
            &["inspect", path][..],
            &["disasm", path],
            &["disasm", path, "-f", "json"],
            &["explain", path, "proto:0:pc:0"],
            &["validate", path, "--strict"],
            &["export", path],
        ] {
            let output = run(args);
            assert_eq!(output.status.code(), Some(0), "{args:?}");
            assert!(!text(&output.stdout).contains("WARNING"), "{args:?}");
        }
    }
}

fn export(args: &[&str]) -> (Output, Vec<Value>) {
    let mut all = vec!["export"];
    all.extend_from_slice(args);
    let output = run(&all);
    let records = text(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSONL record"))
        .collect();
    (output, records)
}

fn of_type<'a>(records: &'a [Value], kind: &str) -> Vec<&'a Value> {
    records
        .iter()
        .filter(|record| record["record_type"] == kind)
        .collect()
}

#[test]
fn export_fails_invalid_files_and_emits_no_interpreted_facts() {
    for (name, bytes, _) in invalid_inputs() {
        let bad = saved(&bytes);
        let bad = bad.path().to_str().unwrap();

        let (output, records) = export(&[bad]);
        assert_eq!(output.status.code(), Some(1), "{name}");
        let ends = of_type(&records, "file_end");
        assert_eq!(ends.len(), 1);
        assert_eq!(ends[0]["status"], "failed", "{name}");
        assert_eq!(ends[0]["emitted_fact_count"], 0, "{name}");
        assert_eq!(
            ends[0]["diagnostic_count"].as_u64().unwrap() as usize,
            of_type(&records, "diagnostic").len(),
            "{name}"
        );
        assert!(records.iter().all(|record| matches!(
            record["record_type"].as_str().unwrap(),
            "export_start" | "file_start" | "diagnostic" | "file_end" | "export_end"
        )));

        // A good file beside it still succeeds, and --strict turns the failure into exit 1.
        let good = saved(&fixture(LNUM32));
        let good = good.path().to_str().unwrap();
        let (output, records) = export(&[bad, good]);
        assert_eq!(output.status.code(), Some(0), "{name}");
        let end = of_type(&records, "export_end")[0];
        assert_eq!(end["files_failed"], 1, "{name}");
        assert_eq!(end["files_succeeded"], 1, "{name}");
        assert!(!of_type(&records, "instruction").is_empty());
        let (output, _) = export(&[bad, good, "--strict"]);
        assert_eq!(output.status.code(), Some(1), "{name}");
    }
}

fn facts(path: &str, family: &str) -> Vec<Value> {
    let (output, records) = export(&[path, "--facts", family]);
    assert_eq!(output.status.code(), Some(0), "{family}");
    assert_eq!(of_type(&records, "file_end")[0]["status"], "succeeded");
    of_type(&records, family)
        .into_iter()
        .map(|record| {
            let mut data = record["data"].clone();
            // A prototype's source digest covers its instruction bytes, which differ.
            data.as_object_mut().expect("fact object").remove("source");
            data
        })
        .collect()
}

#[test]
fn stored_facts_still_export_from_renumbered_code() {
    let control = fixture(LNUM32);
    let good = saved(&control);
    let bad = saved(&renumber(&control, rotate_all));
    for family in ["prototype", "constant"] {
        let expected = facts(good.path().to_str().unwrap(), family);
        assert!(!expected.is_empty(), "{family}");
        assert_eq!(facts(bad.path().to_str().unwrap(), family), expected);
    }
}

#[test]
fn lua51_upvalue_facts_are_withheld_from_renumbered_code() {
    // Lua 5.1 captures are read from the words after each CLOSURE, not from stored fields.
    let control = fixture(LNUM32);
    let good = saved(&control);
    let good = good.path().to_str().unwrap();
    assert!(facts(good, "upvalue")
        .iter()
        .any(|fact| fact["instack"] == 1));

    let bad = saved(&renumber(&control, rotate_all));
    let bad = bad.path().to_str().unwrap();
    for selection in ["upvalue", "prototype,constant,upvalue"] {
        let (output, records) = export(&[bad, "--facts", selection]);
        assert_eq!(output.status.code(), Some(1), "{selection}");
        assert_eq!(of_type(&records, "file_end")[0]["status"], "failed");
        for family in ["prototype", "constant", "upvalue"] {
            assert!(
                of_type(&records, family).is_empty(),
                "{selection}: {family}"
            );
        }
        let message = text(&output.stderr);
        assert!(
            message.contains("--facts prototype,constant\n"),
            "{message}"
        );
    }

    // Lua 5.4 stores captures, so the same selection still works there.
    let lua54 = saved(&invalid_lua54());
    assert!(!facts(lua54.path().to_str().unwrap(), "upvalue").is_empty());
}

#[test]
fn missing_final_return_is_the_only_defect_in_a_two_word_function() {
    // The shape of the two Archer files that passed validation: a function whose only
    // instruction after renumbering still has in-range operands.
    let mut bytes = Vec::from(&b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04"[..]);
    bytes.extend_from_slice(&[0; 12]); // no source name, line 0, last line 0
    bytes.extend_from_slice(&[0, 0, 0, 2]); // upvalues, parameters, vararg, stack
    bytes.extend_from_slice(&2_u32.to_le_bytes());
    let words = bytes.len();
    bytes.extend_from_slice(&OP_RETURN.to_le_bytes());
    bytes.extend_from_slice(&((1 << 23) | OP_RETURN).to_le_bytes());
    bytes.extend_from_slice(&[0; 20]); // constants, functions, lines, locals, upvalue names

    let errors = |bytes: &[u8]| {
        let dialect = luad_dialect_lua51::Lua51Dialect {
            profile: luad_dialect_lua51::Lua51Profile::Lnum32,
        };
        let mut reader = SafeReader::new(bytes);
        let chunk = dialect.decode_chunk(&mut reader).expect("decode");
        chunk
            .diagnostics
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| (d.code.to_string(), d.source.unwrap().byte_offset))
            .collect::<Vec<_>>()
    };
    assert_eq!(errors(&bytes), []);
    bytes[words + 4] = (bytes[words + 4] & !0x3f) | OP_CLOSE as u8;
    assert_eq!(errors(&bytes), [("L51-RETURN-001".to_string(), words + 4)]);
}

#[test]
fn out_of_range_upvalue_is_invalid_input_not_a_resource_limit() {
    const OP_GETUPVAL: u32 = 4;
    let bytes = renumber(
        &fixture(LNUM32),
        |op| if op == 1 { OP_GETUPVAL } else { op },
    );
    let file = saved(&bytes);
    let output = run(&["validate", file.path().to_str().unwrap(), "-f", "json"]);
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d["code"] == "L51-UPVAL-001"));
    assert_eq!(output.status.code(), Some(1));
}
