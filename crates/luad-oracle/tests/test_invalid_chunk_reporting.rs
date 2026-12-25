//! Commands must not report success for a chunk that failed validation.
//!
//! The inputs are committed OpenWrt LNUM32 and Lua 5.4 chunks whose opcode numbers are
//! changed behind an untouched header, as vendor firmware does. The unmodified chunk is
//! the control for every assertion.

use std::process::{Command, Output};

use luad_core::diagnostic::{Severity, Verdict};
use luad_core::limits::{ParseMode, ResourceLimits};
use luad_core::model::{ConstantValue, LuaString, Prototype};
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
        profile: if bytes[11] == 4 {
            luad_dialect_lua51::Lua51Profile::Lnum32
        } else {
            luad_dialect_lua51::Lua51Profile::Stock
        },
    };
    let mut reader =
        SafeReader::with_options(bytes, 0, ResourceLimits::default(), ParseMode::Strict);
    let chunk = dialect.decode_chunk(&mut reader).expect("decode control");
    let mut words = Vec::new();
    collect_words(&chunk.main_proto, &mut words);
    assert!(words.len() > 3, "fixture must contain real code");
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
        let exported: Vec<_> = of_type(&records, "diagnostic")
            .into_iter()
            .map(|record| record["data"].clone())
            .collect();
        assert_eq!(ends[0]["diagnostic_count"], exported.len(), "{name}");
        let inspected = run(&["inspect", bad, "--format", "json"]);
        let inspected: Value = serde_json::from_slice(&inspected.stdout).expect("JSON");
        assert_eq!(Value::from(exported.clone()), inspected["diagnostics"]);
        assert!(
            exported
                .iter()
                .any(|diagnostic| diagnostic["severity"] == "error"),
            "{name}: the reason for the failure must be exported"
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
            // Offsets and stored bytes stay in the comparison: renumbering leaves both alone.
            record["data"].clone()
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

/// An LNUM32 function with no constants or debug data, holding `words` and `children`.
fn function(words: &[u32], children: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = vec![0; 12]; // no source name, line 0, last line 0
    bytes.extend_from_slice(&[0, 0, 0, 2]); // upvalues, parameters, vararg, stack
    bytes.extend_from_slice(&(words.len() as u32).to_le_bytes());
    for word in words {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&0_u32.to_le_bytes()); // constants
    bytes.extend_from_slice(&(children.len() as u32).to_le_bytes());
    for child in children {
        bytes.extend_from_slice(child);
    }
    bytes.extend_from_slice(&[0; 12]); // lines, locals, upvalue names
    bytes
}

fn lnum32_chunk(function: Vec<u8>) -> Vec<u8> {
    let mut bytes = Vec::from(&b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04"[..]);
    bytes.extend(function);
    bytes
}

fn errors(bytes: &[u8]) -> Vec<(String, Option<usize>)> {
    let dialect = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32,
    };
    let mut reader = SafeReader::new(bytes);
    let chunk = dialect.decode_chunk(&mut reader).expect("decode");
    chunk
        .diagnostics
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| {
            (
                d.code.to_string(),
                d.source.map(|source| source.byte_offset),
            )
        })
        .collect()
}

const FIRST_WORD: usize = 12 + 12 + 4 + 4;

#[test]
fn missing_final_return_is_the_only_defect_in_a_two_word_function() {
    // The shape of the two Archer files that passed validation: a function whose only
    // instruction after renumbering still has in-range operands.
    let word = |opcode| (1 << 23) | opcode;
    let last = |opcode| lnum32_chunk(function(&[word(OP_RETURN), word(opcode)], &[]));
    assert_eq!(errors(&last(OP_RETURN)), []);
    assert_eq!(
        errors(&last(OP_CLOSE)),
        [("L51-RETURN-001".to_string(), Some(FIRST_WORD + 4))]
    );
}

/// `luad validate --strict` and `luad inspect` exit codes, and all stderr.
fn outcome(bytes: &[u8]) -> (Option<i32>, Option<i32>, String) {
    let file = saved(bytes);
    let path = file.path().to_str().unwrap();
    let validate = run(&["validate", path, "--strict"]);
    let inspect = run(&["inspect", path]);
    (
        validate.status.code(),
        inspect.status.code(),
        text(&inspect.stderr),
    )
}

/// The same word with the opcode number an Archer compiler writes.
fn archer(word: u32) -> u32 {
    let encoded = luad_dialect_lua51::TPLINK_STANDARD_OPCODES
        .iter()
        .position(|standard| u32::from(*standard) == word & 0x3f)
        .unwrap();
    (word & !0x3f) | encoded as u32
}

/// `function`, with `constants` as its stored constant list.
fn function_with_constants(words: &[u32], count: u32, constants: &[u8]) -> Vec<u8> {
    let mut bytes = function(words, &[]);
    let at = bytes.len() - 20;
    bytes[at..at + 4].copy_from_slice(&count.to_le_bytes());
    bytes.splice(at + 4..at + 4, constants.iter().copied());
    bytes
}

const END: u32 = (1 << 23) | OP_RETURN;
/// Where a chunk from `lnum32_chunk` stores its main function's stack size.
const STACK_SIZE: usize = 12 + 12 + 3;

fn decode(bytes: &[u8], archer: bool) -> luad_core::model::Chunk {
    let profile = if archer {
        luad_dialect_lua51::Lua51Profile::Lnum32Tplink
    } else {
        luad_dialect_lua51::Lua51Profile::Lnum32
    };
    luad_dialect_lua51::Lua51Dialect { profile }
        .decode_chunk(&mut SafeReader::new(bytes))
        .expect("decode")
}

fn error_codes(bytes: &[u8], archer: bool) -> Vec<String> {
    decode(bytes, archer)
        .diagnostics
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| d.code.to_string())
        .collect()
}

#[test]
fn a_skip_past_the_end_is_invalid_in_both_numberings() {
    let skip = 2 | (1 << 14); // LOADBOOL R0 false, skip next
    let jump = 22 | (131_071 << 14); // JMP to the next word
    for number in [std::convert::identity, archer] {
        let words = |words: &[u32]| {
            let words: Vec<u32> = words.iter().map(|word| number(*word)).collect();
            lnum32_chunk(function(&words, &[]))
        };
        let (validate, inspect, message) = outcome(&words(&[skip, END]));
        assert_eq!((validate, inspect), (Some(1), Some(1)), "{message}");
        assert!(!message.contains("read as"), "{message}");
        let (validate, _, message) = outcome(&words(&[skip, END, END]));
        assert_eq!(validate, Some(0), "{message}");
        // EQ, LT, LE, TEST, TESTSET, TFORLOOP with one result
        for conditional in [23, 24, 25, 26, 27, 33 | (1 << 14)] {
            let codes = |list: &[u32]| {
                let mut bytes = words(list);
                bytes[STACK_SIZE] = 4; // the TFORLOOP uses R0 to R3
                error_codes(&bytes, number(END) != END)
            };
            assert_eq!(
                codes(&[conditional, END]),
                ["L51-JMP-001", "L51-JMP-003"],
                "{conditional}"
            );
            let copy = 0; // MOVE R0 R0
            assert_eq!(
                codes(&[conditional, copy, END]),
                ["L51-JMP-003"],
                "{conditional}"
            );
            assert!(codes(&[conditional, jump, END]).is_empty(), "{conditional}");
        }
        let (validate, inspect, message) = outcome(&words(&[26, 0, END]));
        assert_eq!((validate, inspect), (Some(1), Some(1)), "{message}");
        let test = outcome(&words(&[26, jump, END]));
        assert_eq!(test.0, Some(0), "{}", test.2);
    }
    assert_eq!(
        errors(&lnum32_chunk(function(&[skip, END], &[]))),
        [("L51-JMP-001".to_string(), Some(FIRST_WORD))]
    );
}

#[test]
fn unread_header_values_are_refused() {
    for end in [END, archer(END)] {
        let good = lnum32_chunk(function(&[end], &[]));
        assert_eq!(outcome(&good).0, Some(0));
        for (offset, value) in [(7, 8), (5, 0xff), (5, 1)] {
            let mut bytes = good.clone();
            bytes[offset] = value;
            let (validate, inspect, message) = outcome(&bytes);
            assert_eq!((validate, inspect), (Some(4), Some(4)), "{message}");
            assert!(message.contains(&format!("offset {offset}")), "{message}");
        }
    }
}

#[test]
fn malformed_constants_are_reported() {
    let codes = |constant: &[u8]| {
        let load = 1; // LOADK R0 K0
        let bytes = lnum32_chunk(function_with_constants(&[load, END], 1, constant));
        let dialect = luad_dialect_lua51::Lua51Dialect {
            profile: luad_dialect_lua51::Lua51Profile::Lnum32,
        };
        match dialect.decode_chunk(&mut SafeReader::new(&bytes)) {
            Ok(chunk) => chunk
                .diagnostics
                .iter()
                .map(|d| (d.code.to_string(), d.severity))
                .collect(),
            Err(error) => vec![(error.code.to_string(), error.severity)],
        }
    };
    let found = |code: &str, severity| vec![(code.to_string(), severity)];
    assert_eq!(codes(b"\x04\x02\0\0\0A\0"), []);
    assert_eq!(codes(b"\x01\x01"), []);
    assert_eq!(
        codes(b"\x04\0\0\0\0"),
        found("L51-CONST-007", Severity::Error)
    );
    // Lua loads these two, so luad reads them the same way and warns.
    assert_eq!(
        codes(b"\x04\x02\0\0\0AB"),
        found("L51-STR-002", Severity::Warning)
    );
    assert_eq!(
        codes(b"\x01\x02"),
        found("L51-CONST-009", Severity::Warning)
    );
    for number in [std::convert::identity, archer] {
        let chunk = |constant: &[u8]| {
            lnum32_chunk(function_with_constants(
                &[number(1), number(END)],
                1,
                constant,
            ))
        };
        let boolean = ConstantValue::Boolean(true);
        let string = ConstantValue::ShortString(LuaString {
            raw_bytes: b"A".to_vec().into(),
            display: "A".into(),
            is_utf8: true,
        });
        for (odd, value) in [(&b"\x01\x02"[..], boolean), (b"\x04\x02\0\0\0AB", string)] {
            let main = decode(&chunk(odd), number(END) != END).main_proto;
            assert_eq!(main.constants[0].value, value);
            assert_eq!(main.constants[0].source.raw_hex, hex::encode(odd));
            let file = saved(&chunk(odd));
            let (output, records) = export(&[file.path().to_str().unwrap()]);
            assert_eq!(output.status.code(), Some(0));
            let rows = of_type(&records, "constant");
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["data"]["value"], serde_json::json!(value));
            assert_eq!(rows[0]["data"]["source"]["raw_hex"], hex::encode(odd));
            let (strict, inspect, message) = outcome(&chunk(odd));
            assert_eq!((strict, inspect), (Some(1), Some(0)), "{message}");
        }
    }
}

#[test]
fn a_line_table_of_another_length_is_invalid_and_never_read_as_deltas() {
    let with_lines = |count: usize| {
        let mut bytes = function(&[0, 0, END], &[]);
        let at = bytes.len() - 12;
        bytes[at..at + 4].copy_from_slice(&(count as u32).to_le_bytes());
        bytes.splice(
            at + 4..at + 4,
            std::iter::repeat_n([0x80, 0x80, 0x80, 0], count).flatten(),
        );
        lnum32_chunk(bytes)
    };
    for count in [0, 3] {
        assert!(error_codes(&with_lines(count), false).is_empty(), "{count}");
    }
    for count in [1, 2, 4] {
        let bytes = with_lines(count);
        assert_eq!(error_codes(&bytes, false), ["L51-LINE-001"], "{count}");
        assert_eq!(outcome(&bytes).0, Some(1), "{count}");
        let main = decode(&bytes, false).main_proto;
        let listing = luad_dialect_lua51::disassemble_proto_lua51(&main);
        let lines: Vec<_> = listing.instructions.iter().map(|i| i.line).collect();
        let expected: Vec<_> = (0..3).map(|pc| (pc < count).then_some(0x80_8080)).collect();
        assert_eq!(lines, expected, "{count}");
    }
}

#[test]
fn a_full_diagnostic_list_keeps_its_only_error() {
    // Valid Archer code with 9,999 odd booleans: as standard Lua it lacks a RETURN.
    let odd = b"\x01\x02".repeat(9_999);
    let bytes = lnum32_chunk(function_with_constants(&[archer(END)], 9_999, &odd));
    let chunk = decode(&bytes, false);
    assert_eq!(chunk.verdict, Verdict::Invalid);
    assert_eq!(chunk.diagnostics.len(), 10_000);
    assert_eq!(error_codes(&bytes, false), ["L51-RETURN-001"]);
    assert_eq!(chunk.diagnostics[0].code, "L51-PROFILE-001");
    let hint = &chunk.diagnostics[0].message;
    assert!(hint.contains("One other diagnostic was left out"), "{hint}");
}

#[test]
fn a_validation_that_ran_out_of_room_says_nothing_about_numbering() {
    let good = saved(&lnum32_chunk(function(&[END], &[])));
    let odd = b"\x01\x02".repeat(10_000);
    let full = saved(&lnum32_chunk(function_with_constants(&[END], 10_000, &odd)));
    let paths = [&good, &full].map(|file| file.path().to_str().unwrap());
    let (output, _) = export(&paths);
    assert_eq!(output.status.code(), Some(5));
    let message = text(&output.stderr);
    assert!(!message.contains("no known opcode numbering"), "{message}");
    assert!(
        message.contains("(it stopped at its diagnostic limit)"),
        "{message}"
    );
}

#[test]
fn an_unfinished_check_of_the_other_numbering_is_not_a_failed_one() {
    // As Archer code, 9,999 odd booleans and a stack warning fill the list too early.
    let odd = b"\x01\x02".repeat(9_999);
    let mut child = function_with_constants(&[archer(END)], 9_999, &odd);
    child[15] = 251;
    let bytes = lnum32_chunk(function(&[archer(END)], &[child]));
    let chunk = decode(&bytes, false);
    assert_eq!(chunk.verdict, Verdict::Invalid);
    assert_eq!(chunk.diagnostics[0].code, "L51-PROFILE-001");
    assert_eq!(chunk.diagnostics[0].suggested_action, None);
    let hint = &chunk.diagnostics[0].message;
    assert!(hint.contains("stopped at the diagnostic limit"), "{hint}");
    let good = saved(&lnum32_chunk(function(&[END], &[])));
    let full = saved(&bytes);
    let (output, _) = export(&[&good, &full].map(|file| file.path().to_str().unwrap()));
    let message = text(&output.stderr);
    assert!(!message.contains("no known opcode numbering"), "{message}");
    assert!(!message.contains("--dialect"), "{message}");

    // It still counts as a file with this header.
    let bad = saved(&lnum32_chunk(function(&[63], &[])));
    let paths = [&good, &bad, &full].map(|file| file.path().to_str().unwrap());
    let message = text(&export(&paths).0.stderr);
    assert!(message.contains("1 of 3 files"), "{message}");
}

#[test]
fn a_terminator_at_the_last_offset_does_not_overflow() {
    let mut bytes = lnum32_chunk(function(&[END], &[]));
    bytes[STACK_SIZE - 3] = 1; // one upvalue, named "x"
    let at = bytes.len() - 4;
    bytes.truncate(at);
    bytes.extend(b"\x01\0\0\0\x02\0\0\0x\0");
    let mut reader = SafeReader::with_options(
        &bytes,
        usize::MAX - (bytes.len() - 1),
        ResourceLimits::default(),
        ParseMode::Strict,
    );
    let dialect = luad_dialect_lua51::Lua51Dialect {
        profile: luad_dialect_lua51::Lua51Profile::Lnum32,
    };
    dialect.decode_chunk(&mut reader).expect("decode");
}

#[test]
fn a_huge_string_length_is_an_error_without_a_string_limit() {
    let mut bytes = Vec::from(&b"\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00"[..]);
    bytes.extend([0xff; 8]);
    let limits = ResourceLimits {
        max_string_bytes: usize::MAX,
        ..Default::default()
    };
    let mut reader = SafeReader::with_options(&bytes, 0, limits, ParseMode::Strict);
    let error = luad_dialect_lua51::decode_chunk_lua51(&mut reader).unwrap_err();
    assert_eq!(error.code, "CORE-OVERFLOW-001");
}

#[test]
fn a_global_must_be_named_by_a_string() {
    for opcode in [5, 7] {
        // GETGLOBAL, SETGLOBAL
        for number in [std::convert::identity, archer] {
            let chunk = |constant: &[u8]| {
                let words = [number(opcode), number(END)];
                lnum32_chunk(function_with_constants(&words, 1, constant))
            };
            let named = outcome(&chunk(b"\x04\x02\0\0\0f\0"));
            assert_eq!(named.0, Some(0), "{}", named.2);
            let number = outcome(&chunk(b"\x09\x2a\0\0\0"));
            assert_eq!((number.0, number.1), (Some(1), Some(1)), "{}", number.2);
        }
    }
}

#[test]
fn trailing_setlist_operand_is_not_a_final_return() {
    const SETLIST_FROM_NEXT_WORD: u32 = (1 << 23) | 34; // A = 0, B = 1, C = 0
    const BATCH: u32 = 542; // the low six bits are RETURN's number
    assert_eq!(BATCH & 0x3f, OP_RETURN);
    assert_eq!(
        errors(&lnum32_chunk(function(
            &[SETLIST_FROM_NEXT_WORD, BATCH],
            &[]
        ))),
        [("L51-RETURN-001".to_string(), Some(FIRST_WORD + 4))]
    );
    let end = (1 << 23) | OP_RETURN;
    let complete = function(&[SETLIST_FROM_NEXT_WORD, BATCH, end], &[]);
    assert_eq!(errors(&lnum32_chunk(complete)), []);
}

#[test]
fn nested_empty_functions_do_not_multiply_the_output() {
    let depth = 16;
    let mut nested = function(&[], &[]);
    for _ in 1..depth {
        nested = function(&[], &[nested]);
    }
    let bytes = lnum32_chunk(nested);
    let found = errors(&bytes);
    assert_eq!(found.len(), depth);
    assert!(found.iter().all(|(code, _)| code == "L51-RETURN-001"));

    let file = saved(&bytes);
    let output = run(&[
        "validate",
        file.path().to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(1));
    // Each nested function's bytes used to be repeated by every function around it.
    let repeated = hex::encode(&bytes[bytes.len() / 2..bytes.len() / 2 + 64]);
    assert!(!text(&output.stdout).contains(&repeated));
}

#[test]
fn nested_line_and_stack_diagnostics_do_not_multiply_the_output() {
    let depth = 16;
    let layer = |children: &[Vec<u8>]| {
        let mut bytes = function(&[END], children);
        bytes[15] = 251; // L51-STACK-001
        let at = bytes.len() - 12;
        bytes[at] = 2; // two lines for one instruction, L51-LINE-001
        bytes.splice(at + 4..at + 4, [1, 0, 0, 0, 1, 0, 0, 0]);
        bytes
    };
    let mut nested = layer(&[]);
    for _ in 1..depth {
        nested = layer(&[nested]);
    }
    let chunk = decode(&lnum32_chunk(nested), false);
    for code in ["L51-LINE-001", "L51-STACK-001"] {
        let found = chunk.diagnostics.iter().filter(|d| d.code == code);
        assert_eq!(found.count(), depth, "{code}");
    }
    for diagnostic in &chunk.diagnostics {
        assert!(diagnostic.source.as_ref().unwrap().byte_length <= 4);
    }
}

#[test]
fn many_errors_below_the_limit_are_not_a_resource_limit() {
    // More than half of the 10,000-diagnostic ceiling, so counting them twice exceeds it.
    let invalid = vec![0x3f_u32; 5_001];
    let lua51 = lnum32_chunk(function(&invalid, &[]));
    let lua54 = {
        let original = fixture(LUA54);
        // hello.luac: the main function's code starts at byte 64 with a one-byte count before it.
        let count = usize::from(original[63] & 0x7f);
        assert_eq!(original[63] & 0x80, 0x80, "one-byte count");
        let mut bytes = original[..63].to_vec();
        bytes.extend_from_slice(&[(5_001 >> 7) as u8, (5_001 & 0x7f) as u8 | 0x80]);
        bytes.extend(std::iter::repeat_n([0x7f, 0, 0, 0], 5_001).flatten());
        bytes.extend_from_slice(&original[64 + 4 * count..]);
        bytes
    };
    for (name, bytes) in [("lua5.1", lua51), ("lua5.4", lua54)] {
        let file = saved(&bytes);
        let path = file.path().to_str().unwrap();
        for args in [
            &["inspect", path][..],
            &["validate", path],
            &["cfg", path],
            &["export", path],
        ] {
            let output = run(args);
            assert_eq!(output.status.code(), Some(1), "{name} {args:?}");
            assert!(!text(&output.stdout).contains("CORE-LIMIT-003"), "{name}");
        }
    }
}

#[test]
fn disasm_counts_problems_past_the_listing_limit_exactly() {
    let file = saved(&lnum32_chunk(function(&vec![0x3f_u32; 12_000], &[])));
    let output = run(&["disasm", file.path().to_str().unwrap(), "-f", "jsonl"]);
    let summary: serde_json::Value =
        serde_json::from_str(text(&output.stdout).lines().last().unwrap()).unwrap();
    assert_eq!(summary["total_records"], 12_000);
    // Validation stops at 10,000 problems; the listing adds one for each instruction.
    assert_eq!(summary["diagnostic_count"], 10_000 + 12_000);
}

#[test]
fn link_records_are_withheld_from_invalid_chunks() {
    let control = luad_oracle::compile_source_lua51(r#"luci.sys.exec("uname -a")"#, false)
        .expect("compile caller");
    let good = saved(&control);
    let bad = saved(&renumber(&control, swap_return_and_close));
    let link = |path: &str| {
        export(&[
            path,
            "--facts",
            "constant",
            "--link-convention",
            "luci-module-setglobal",
        ])
    };
    let (output, records) = link(good.path().to_str().unwrap());
    assert_eq!(output.status.code(), Some(0));
    assert!(!of_type(&records, "cross_chunk_link").is_empty());

    let (output, records) = link(bad.path().to_str().unwrap());
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(of_type(&records, "file_end")[0]["status"], "failed");
    assert!(of_type(&records, "cross_chunk_link").is_empty());
    assert!(text(&output.stderr).contains("without --link-convention"));
}

#[test]
fn a_constant_that_does_not_exist_fails_validation_and_disassembly() {
    let mut bytes = fixture(LUA54);
    let control = saved(&bytes);
    bytes[71] = 0xff; // GETTABUP's constant index, in a function with three constants
    let bad = saved(&bytes);
    for command in ["validate", "disasm"] {
        for format in ["text", "json"] {
            let status = |file: &tempfile::NamedTempFile| {
                let path = file.path().to_str().unwrap();
                run(&[command, path, "--format", format]).status.code()
            };
            assert_eq!(status(&control), Some(0), "{command} {format}");
            assert_eq!(status(&bad), Some(1), "{command} {format}");
        }
    }
    let output = run(&["validate", bad.path().to_str().unwrap()]);
    assert!(text(&output.stdout).contains("L54-VAL-CONST-001"));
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
