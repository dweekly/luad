//! TP-Link Archer opcode profile.
//!
//! The positive input is a committed OpenWrt LNUM32 chunk whose opcode numbers are
//! rewritten with TP-Link's published order. It is luad's own fixture, not a vendor file.
//! The untouched chunk is the control: apart from the stored words, both must give the
//! same facts.

use std::collections::BTreeSet;
use std::process::{Command, Output};

use luad_core::diagnostic::Verdict;
use luad_core::limits::{ParseMode, ResourceLimits};
use luad_core::model::{Chunk, Prototype};
use luad_core::reader::SafeReader;
use luad_core::Dialect;
use luad_dialect_lua51::{
    disassemble_proto_lua51, discover_roles_lua51, lift_proto_lua51, validate_chunk_lua51,
    Lua51Dialect, Lua51PhysicalRole, Lua51Profile, Opcode51, RawInstruction51,
};
use luad_oracle::luad_binary_path;
use serde_json::Value;
use tempfile::NamedTempFile;

const FIXTURES: [&str; 3] = [
    "tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac",
    "tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32_stripped.luac",
    "tests/fixtures/firmware_tree/dispatcher.lua",
];
const PROFILE: &str = "lua5.1-lnum32-tplink";

/// `enum OpCode` in TP-Link's `lopcodes.h`, in source order.
const PUBLISHED_ORDER: [&str; 38] = [
    "GETTABLE",
    "GETGLOBAL",
    "SETGLOBAL",
    "SETUPVAL",
    "SETTABLE",
    "NEWTABLE",
    "SELF",
    "LOADNIL",
    "LOADK",
    "LOADBOOL",
    "GETUPVAL",
    "LT",
    "LE",
    "EQ",
    "DIV",
    "MUL",
    "SUB",
    "ADD",
    "MOD",
    "POW",
    "UNM",
    "NOT",
    "LEN",
    "CONCAT",
    "JMP",
    "TEST",
    "TESTSET",
    "MOVE",
    "FORLOOP",
    "FORPREP",
    "TFORLOOP",
    "SETLIST",
    "CLOSE",
    "CLOSURE",
    "CALL",
    "RETURN",
    "TAILCALL",
    "VARARG",
];

fn fixture(path: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");
    std::fs::read(format!("{root}{path}")).expect("read committed fixture")
}

fn decode(bytes: &[u8], profile: Lua51Profile) -> Chunk {
    let mut reader =
        SafeReader::with_options(bytes, 0, ResourceLimits::default(), ParseMode::Strict);
    Lua51Dialect { profile }
        .decode_chunk(&mut reader)
        .expect("decode chunk")
}

/// The number TP-Link's compiler writes for a standard opcode number.
fn archer_number(standard: u32) -> u32 {
    let name = Opcode51::from_u8(standard as u8)
        .expect("known opcode")
        .name();
    let position = PUBLISHED_ORDER.iter().position(|entry| *entry == name);
    position.expect("published opcode") as u32
}

/// Rewrite opcode numbers, leaving SETLIST batch words, operands and all else alone.
fn renumber(bytes: &[u8], map: impl Fn(u32) -> u32 + Copy) -> Vec<u8> {
    fn visit(proto: &Prototype, out: &mut [u8], map: impl Fn(u32) -> u32 + Copy) {
        let roles = discover_roles_lua51(proto);
        for (pc, word) in proto.instructions.iter().enumerate() {
            if matches!(roles.get(pc), Lua51PhysicalRole::SetlistExtra { .. }) {
                continue;
            }
            let changed = (word.raw_word & !0x3f) | map(word.raw_word & 0x3f);
            let offset = word.source.byte_offset;
            out[offset..offset + 4].copy_from_slice(&changed.to_le_bytes());
        }
        for child in &proto.protos {
            visit(child, out, map);
        }
    }
    let mut out = bytes.to_vec();
    visit(
        &decode(bytes, Lua51Profile::Lnum32).main_proto,
        &mut out,
        map,
    );
    assert_ne!(out, bytes, "the renumbering must change the chunk");
    assert_eq!(out[..12], bytes[..12], "the header must stay ordinary");
    out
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

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8")
}

#[test]
fn profile_matches_the_published_opcode_order() {
    let mut seen = BTreeSet::new();
    for (encoded, name) in PUBLISHED_ORDER.iter().enumerate() {
        let standard = Lua51Profile::Lnum32Tplink
            .standard_opcode(encoded as u8)
            .expect("every published number is mapped");
        assert_eq!(Opcode51::from_u8(standard).unwrap().name(), *name);
        assert!(seen.insert(standard), "{name} is mapped twice");
        assert_eq!(Lua51Profile::Lnum32.standard_opcode(encoded as u8), None);
    }
    assert_eq!(seen.len(), 38);
    assert_eq!(Lua51Profile::Lnum32Tplink.standard_opcode(38), None);
}

fn assert_same_meaning(archer: &Prototype, control: &Prototype) {
    let (left, right) = (
        disassemble_proto_lua51(archer),
        disassemble_proto_lua51(control),
    );
    assert_eq!(left.instructions.len(), right.instructions.len());
    for (a, b) in left.instructions.iter().zip(&right.instructions) {
        assert_eq!(a.mnemonic, b.mnemonic);
        assert_eq!(a.role, b.role);
        assert_eq!(a.operands, b.operands);
        assert_eq!(a.jump_target, b.jump_target);
        assert_eq!(a.comment, b.comment);
        assert_eq!(a.source.byte_offset, b.source.byte_offset);
        if a.role == "setlist_extra" {
            assert_eq!(a.raw_word, b.raw_word);
        } else {
            assert_eq!(u32::from(a.opcode_num), a.raw_word & 0x3f);
            assert_eq!(
                u32::from(a.opcode_num),
                archer_number(u32::from(b.opcode_num)),
                "the encoded number is reported as stored"
            );
        }
    }
    let mut lifted = lift_proto_lua51(archer);
    let expected = lift_proto_lua51(control);
    assert_eq!(lifted.len(), expected.len());
    for (a, b) in lifted.iter_mut().zip(&expected) {
        // Only the stored bytes may differ.
        a.raw_word = b.raw_word;
        a.raw_hex.clone_from(&b.raw_hex);
        a.source = b.source.clone();
    }
    assert_eq!(lifted, expected);
    assert_eq!(
        archer.upvalues,
        control
            .upvalues
            .iter()
            .cloned()
            .zip(&archer.upvalues)
            .map(|(mut expected, actual)| {
                // Capture descriptors are instruction words, so only their stored bytes differ.
                expected.source = actual.source.clone();
                expected
            })
            .collect::<Vec<_>>()
    );
    assert_eq!(archer.protos.len(), control.protos.len());
    for (a, b) in archer.protos.iter().zip(&control.protos) {
        assert_same_meaning(a, b);
    }
}

#[test]
fn renumbered_chunk_reads_like_its_standard_control() {
    for path in FIXTURES {
        let standard = fixture(path);
        let archer = renumber(&standard, archer_number);
        let control = decode(&standard, Lua51Profile::Lnum32);
        let chunk = decode(&archer, Lua51Profile::Lnum32Tplink);
        assert_eq!(chunk.verdict, Verdict::ValidForParser, "{path}");
        assert_eq!(chunk.diagnostics, control.diagnostics, "{path}");
        assert_same_meaning(&chunk.main_proto, &control.main_proto);

        let interpretation = chunk.interpretation.as_ref().unwrap();
        assert_eq!(interpretation.profile, PROFILE);
        assert_eq!(interpretation.base_dialect, "lua5.1");
        let hash = interpretation.profile_version_or_hash.as_ref().unwrap();
        assert!(
            hash.starts_with("sha256:"),
            "the mapping is identified: {hash}"
        );

        let digests = |chunk: &Chunk| {
            luad_analysis::analyze_chunk_prototype_identities(chunk)
                .expect("identities")
                .prototypes
        };
        assert_eq!(digests(&chunk), digests(&control), "{path}");
    }
}

#[test]
fn setlist_batch_word_is_not_treated_as_an_opcode() {
    let standard = decode(&fixture(FIXTURES[0]), Lua51Profile::Lnum32);
    // The batch number's low bits are Archer's CLOSURE and standard Lua's TFORLOOP.
    let batch = archer_number(Opcode51::Closure as u32);
    let setlist = RawInstruction51::encode_iabc(Opcode51::SetList, 0, 1, 0);
    let end = RawInstruction51::encode_iabc(Opcode51::Return, 0, 1, 0);
    let mut chunk = standard;
    chunk.main_proto.protos.clear();
    chunk.main_proto.line_info.clear();
    let template = chunk.main_proto.instructions[0].clone();
    let archer = |word: u32| (word & !0x3f) | archer_number(word & 0x3f);
    chunk.main_proto.instructions = [archer(setlist), batch, archer(end)]
        .into_iter()
        .enumerate()
        .map(|(pc, raw_word)| {
            let mut word = template.clone();
            word.pc = pc;
            word.raw_word = raw_word;
            word.standard_opcode =
                Lua51Profile::Lnum32Tplink.standard_opcode((raw_word & 0x3f) as u8);
            word
        })
        .collect();
    let disassembly = disassemble_proto_lua51(&chunk.main_proto);
    let mnemonics: Vec<_> = disassembly
        .instructions
        .iter()
        .map(|instruction| instruction.mnemonic.as_str())
        .collect();
    assert_eq!(mnemonics, ["SETLIST", "setlist_extra", "RETURN"]);
    assert_eq!(disassembly.instructions[1].raw_word, batch);
    let (verdict, diagnostics) = validate_chunk_lua51(&chunk);
    assert_eq!(verdict, Verdict::ValidForParser, "{diagnostics:?}");
}

/// Drop what must differ: stored bytes, encoded numbers and the file's own identity.
fn normalize(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for key in [
                "raw_word",
                "raw_hex",
                "opcode_num",
                "standard_opcode",
                "path",
                "sha256",
                "interpretation",
                "analysis_configuration",
            ] {
                map.remove(key);
            }
            map.values_mut().for_each(normalize);
        }
        Value::Array(items) => items.iter_mut().for_each(normalize),
        _ => {}
    }
}

fn export(file: &NamedTempFile, dialect: &str) -> Vec<Value> {
    let path = file.path().to_str().unwrap();
    let output = run(&["export", path, "--dialect", dialect]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn export_gives_the_same_facts_as_the_standard_control() {
    for path in FIXTURES {
        let standard = fixture(path);
        let archer = export(&saved(&renumber(&standard, archer_number)), PROFILE);
        let control = export(&saved(&standard), "lua5.1-lnum32");
        let families: BTreeSet<_> = archer
            .iter()
            .filter_map(|row| row["record_type"].as_str())
            .collect();
        for family in ["callee", "origin", "xref", "prototype_identity"] {
            assert!(families.contains(family), "{path} must emit {family}");
        }
        let normalized = |mut rows: Vec<Value>| {
            rows.iter_mut().for_each(normalize);
            rows
        };
        assert_eq!(normalized(archer), normalized(control), "{path}");
    }
}

#[test]
fn renumbered_chunk_is_never_read_under_the_profile_without_asking() {
    let file = saved(&renumber(&fixture(FIXTURES[0]), archer_number));
    let path = file.path().to_str().unwrap();
    for args in [
        &["inspect", path][..],
        &["disasm", path],
        &["callees", path],
        &["callgraph", path],
        &["origins", path],
        &["xrefs", path],
        &["query", path],
        &["cfg", path],
        &["callers", "--proto", "proto:0", path],
        &["diff", path, path],
        &["explain", path, "proto:0:pc:0"],
        &["export", path],
    ] {
        let command = args[0];
        let output = run(args);
        assert_eq!(output.status.code(), Some(1), "{command}");
        let message = stderr(&output);
        assert_eq!(
            message
                .matches("Try --dialect lua5.1-lnum32-tplink")
                .count(),
            1,
            "{command}: {message}"
        );

        let output = run(&[args, &["--dialect", PROFILE]].concat());
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        assert!(
            !stderr(&output).contains("--dialect"),
            "{}",
            stderr(&output)
        );
    }
    let output = run(&["validate", path, "--format", "json"]);
    assert_eq!(output.status.code(), Some(1));
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document.to_string().contains("L51-PROFILE-001"));
}

#[test]
fn hint_needs_a_chunk_that_is_valid_under_the_profile() {
    let standard = fixture(FIXTURES[0]);
    let rotated = saved(&renumber(&standard, |opcode| (opcode + 7) % 38));
    let output = run(&["inspect", rotated.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        !stderr(&output).contains("--dialect"),
        "{}",
        stderr(&output)
    );

    let output = run(&["inspect", saved(&standard).path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(stderr(&output), "");
}

#[test]
fn standard_chunk_fails_under_the_profile() {
    for path in FIXTURES {
        let file = saved(&fixture(path));
        let output = run(&[
            "validate",
            file.path().to_str().unwrap(),
            "--dialect",
            PROFILE,
        ]);
        assert_eq!(output.status.code(), Some(1), "{path}");
    }
}
