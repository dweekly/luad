//! TP-Link Archer opcode profile.
//!
//! The positive input is a committed OpenWrt LNUM32 chunk whose opcode numbers are
//! rewritten with TP-Link's published order. It is luad's own fixture, not a vendor file.
//! The untouched chunk is the control: apart from the stored words, both must give the
//! same facts.

use std::collections::BTreeSet;
use std::process::{Command, Output};

use luad_core::diagnostic::Verdict;
use luad_core::dialect::SelectionMode;
use luad_core::limits::{ParseMode, ResourceLimits};
use luad_core::model::{Chunk, ConstantValue, Prototype};
use luad_core::reader::SafeReader;
use luad_core::Dialect;
use luad_dialect_lua51::{
    disassemble_proto_lua51, discover_roles_lua51, lift_proto_lua51, validate_chunk_lua51,
    Lua51Dialect, Lua51PhysicalRole, Lua51Profile, Opcode51, RawInstruction51,
};
use luad_oracle::luad_binary_path;
use serde_json::Value;
use sha2::{Digest, Sha256};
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

/// SHA-256 of the standard number for each encoded number, from the published order.
fn published_map_sha256() -> String {
    let standard = |name: &str| {
        (0..38_u8)
            .find(|number| Opcode51::from_u8(*number).unwrap().name() == name)
            .expect("standard opcode")
    };
    let map: Vec<u8> = PUBLISHED_ORDER.iter().map(|name| standard(name)).collect();
    hex::encode(Sha256::digest(map))
}

/// A standard LNUM32 chunk that uses all 38 opcodes, with a SETLIST batch word.
fn every_opcode() -> Vec<u8> {
    use Opcode51::*;
    let abc = RawInstruction51::encode_iabc;
    let abx = RawInstruction51::encode_iabx;
    let asbx = RawInstruction51::encode_iasbx;
    let k = |index: u16| 0x100 | index;
    let main = [
        abc(VarArg, 0, 2, 0),
        abx(GetGlobal, 0, 0),
        abx(SetGlobal, 0, 0),
        abx(LoadK, 1, 1),
        abc(Move, 2, 1, 0),
        abc(LoadBool, 2, 1, 0),
        abc(LoadNil, 2, 3, 0),
        abc(NewTable, 4, 0, 0),
        abc(SetTable, 4, k(0), k(1)),
        abc(GetTable, 5, 4, k(0)),
        abc(SelfOp, 5, 4, k(0)),
        abc(Call, 5, 2, 2),
        abc(Add, 5, 1, k(1)),
        abc(Sub, 5, 1, k(1)),
        abc(Mul, 5, 1, k(1)),
        abc(Div, 5, 1, k(1)),
        abc(Mod, 5, 1, k(1)),
        abc(Pow, 5, 1, k(1)),
        abc(Unm, 5, 1, 0),
        abc(Not, 5, 1, 0),
        abc(Len, 5, 4, 0),
        abc(Concat, 5, 1, 2),
        abc(Eq, 0, 1, k(1)),
        asbx(Jmp, 0, 0),
        abc(Lt, 0, 1, k(1)),
        asbx(Jmp, 0, 0),
        abc(Le, 0, 1, k(1)),
        asbx(Jmp, 0, 0),
        abc(Test, 1, 0, 0),
        asbx(Jmp, 0, 0),
        abc(TestSet, 2, 1, 0),
        asbx(Jmp, 0, 0),
        abx(LoadK, 5, 1),
        abx(LoadK, 6, 1),
        abx(LoadK, 7, 1),
        asbx(ForPrep, 5, 0),
        asbx(ForLoop, 5, -1),
        abc(TForLoop, 5, 0, 1),
        asbx(Jmp, 0, -2),
        abx(LoadK, 5, 1),
        abc(SetList, 4, 1, 0),
        // The batch number's low bits are Archer's CLOSURE and standard Lua's TFORLOOP.
        33,
        abx(Closure, 5, 0),
        abc(Move, 0, 1, 0),
        abc(Close, 5, 0, 0),
        abc(TailCall, 5, 1, 0),
        abc(Return, 5, 0, 0),
        abc(Return, 0, 1, 0),
    ];
    let child = [
        abc(GetUpval, 0, 0, 0),
        abc(SetUpval, 0, 0, 0),
        abc(Return, 0, 1, 0),
    ];
    let constants = b"\x04\x02\0\0\0f\0\x09\x02\0\0\0";
    let function = |words: &[u32], shape: [u8; 4], constants: (u32, &[u8]), child: &[u8]| {
        let mut bytes = vec![0; 12]; // no source name, line 0, last line 0
        bytes.extend(shape); // upvalues, parameters, vararg, stack
        bytes.extend((words.len() as u32).to_le_bytes());
        words
            .iter()
            .for_each(|word| bytes.extend(word.to_le_bytes()));
        bytes.extend(constants.0.to_le_bytes());
        bytes.extend(constants.1);
        bytes.extend(u32::from(!child.is_empty()).to_le_bytes());
        bytes.extend(child);
        bytes.extend([0; 12]); // lines, locals, upvalue names
        bytes
    };
    let child = function(&child, [1, 0, 0, 2], (0, &[]), &[]);
    let mut bytes = b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04".to_vec();
    bytes.extend(function(&main, [0, 0, 2, 10], (2, constants), &child));
    bytes
}

/// The committed chunks, and the one that uses every opcode.
fn standard_chunks() -> Vec<(&'static str, Vec<u8>)> {
    let committed = FIXTURES.map(|path| (path, fixture(path)));
    committed
        .into_iter()
        .chain([("every opcode", every_opcode())])
        .collect()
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
        // Only the stored bytes may differ, and they must be the ones at the same offset.
        assert_eq!(a.source.byte_offset, b.source.byte_offset);
        assert_eq!(a.source.byte_length, b.source.byte_length);
        assert_eq!(a.source.raw_hex, hex::encode(a.raw_word.to_le_bytes()));
        assert_eq!(a.raw_hex, a.source.raw_hex);
        a.raw_word = b.raw_word;
        a.raw_hex.clone_from(&b.raw_hex);
        a.source = b.source.clone();
    }
    assert_eq!(lifted, expected);
    assert_eq!(archer.upvalues.len(), control.upvalues.len());
    assert_eq!(
        archer.upvalues,
        control
            .upvalues
            .iter()
            .cloned()
            .zip(&archer.upvalues)
            .map(|(mut expected, actual)| {
                // Capture descriptors are instruction words, so only their stored bytes differ.
                assert_eq!(expected.source.byte_offset, actual.source.byte_offset);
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
fn the_built_chunk_uses_every_opcode() {
    fn collect(proto: &Prototype, seen: &mut BTreeSet<String>) {
        let disassembly = disassemble_proto_lua51(proto);
        seen.extend(disassembly.instructions.into_iter().map(|i| i.mnemonic));
        proto.protos.iter().for_each(|child| collect(child, seen));
    }
    let chunk = decode(&every_opcode(), Lua51Profile::Lnum32);
    assert_eq!(
        chunk.verdict,
        Verdict::ValidForParser,
        "{:?}",
        chunk.diagnostics
    );
    let mut seen = BTreeSet::new();
    collect(&chunk.main_proto, &mut seen);
    let names = PUBLISHED_ORDER
        .into_iter()
        .chain(["setlist_extra", "MOVE (binding descriptor)"]);
    assert_eq!(seen, names.map(str::to_string).collect());
}

#[test]
fn renumbered_chunk_reads_like_its_standard_control() {
    for (path, standard) in standard_chunks() {
        let archer = renumber(&standard, archer_number);
        let control = decode(&standard, Lua51Profile::Lnum32);
        let chunk = decode(&archer, Lua51Profile::Lnum32Tplink);
        assert_eq!(chunk.verdict, Verdict::ValidForParser, "{path}");
        assert_eq!(chunk.diagnostics, control.diagnostics, "{path}");
        assert_same_meaning(&chunk.main_proto, &control.main_proto);

        let interpretation = chunk.interpretation.as_ref().unwrap();
        assert_eq!(interpretation.profile, PROFILE);
        assert_eq!(interpretation.base_dialect, "lua5.1");
        assert_eq!(interpretation.selection_mode, SelectionMode::Explicit);
        assert_eq!(
            interpretation.profile_version_or_hash.as_deref(),
            Some(format!("sha256:{}", published_map_sha256()).as_str())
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
    chunk.main_proto.abs_line_info.clear();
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
    for (path, standard) in standard_chunks() {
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

/// Every command that reads a chunk, with `path` as its input.
fn reading_commands(path: &str) -> Vec<Vec<&str>> {
    vec![
        vec!["inspect", path],
        vec!["disasm", path],
        vec!["validate", path],
        vec!["callees", path],
        vec!["callgraph", path],
        vec!["origins", path],
        vec!["xrefs", path],
        vec!["query", path],
        vec!["cfg", path],
        vec!["callers", "--proto", "proto:0", path],
        vec!["diff", path, path],
        vec!["explain", path, "proto:0:pc:0"],
        vec!["export", path],
    ]
}

fn with_dialect<'a>(args: &[&'a str], dialect: &'a str) -> Vec<&'a str> {
    [args, &["--dialect", dialect]].concat()
}

#[test]
fn every_command_infers_the_only_profile_that_fits() {
    let file = saved(&renumber(&fixture(FIXTURES[0]), archer_number));
    for args in reading_commands(file.path().to_str().unwrap()) {
        let inferred = run(&args);
        let message = stderr(&inferred);
        assert_eq!(inferred.status.code(), Some(0), "{args:?}: {message}");
        assert!(
            message.contains("read as 'lua5.1-lnum32-tplink'"),
            "{args:?}: {message}"
        );

        let explicit = run(&with_dialect(&args, PROFILE));
        assert_eq!(explicit.status.code(), Some(0), "{args:?}");
        assert!(!stderr(&explicit).contains("read as"), "{args:?}");
        {
            // How the profile was chosen is the only difference.
            let facts = |output: &Output| {
                if args[0] == "export" {
                    let text = String::from_utf8(output.stdout.clone()).unwrap();
                    let rows = text.lines().map(|line| {
                        let mut row: Value = serde_json::from_str(line).unwrap();
                        // Keep the stored words; drop only what describes the choice.
                        for key in ["interpretation", "analysis_configuration"] {
                            row.as_object_mut().unwrap().remove(key);
                        }
                        if let Some(context) = row["context"].as_object_mut() {
                            context.remove("interpretation");
                        }
                        row.to_string()
                    });
                    return rows.collect::<Vec<_>>().join("\n");
                }
                if let Ok(document) = serde_json::from_slice::<Value>(&output.stdout) {
                    return document["data"].to_string();
                }
                let text = String::from_utf8(output.stdout.clone()).unwrap();
                let lines = text
                    .lines()
                    .filter(|line| !line.starts_with("Selection Mode:"));
                lines.collect::<Vec<_>>().join("\n")
            };
            assert_eq!(facts(&inferred), facts(&explicit), "{args:?}");
        }
    }
}

#[test]
fn output_records_how_the_profile_was_chosen() {
    let standard = fixture(FIXTURES[0]);
    let archer = saved(&renumber(&standard, archer_number));
    let standard = saved(&standard);
    let interpretation = |file: &NamedTempFile, extra: &[&str]| {
        let path = file.path().to_str().unwrap();
        let output = run(&[&["inspect", path, "--format", "json"], extra].concat());
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        document["interpretation"].clone()
    };
    let inferred = interpretation(&archer, &[]);
    assert_eq!(inferred["profile"], PROFILE);
    assert_eq!(inferred["selection_mode"], "inferred");
    let evidence = inferred["detection_evidence"].as_str().unwrap();
    assert!(
        evidence.contains("'lua5.1-lnum32' has the same header but fails"),
        "{evidence}"
    );
    assert_eq!(
        interpretation(&archer, &["--dialect", PROFILE])["selection_mode"],
        "explicit"
    );
    let detected = interpretation(&standard, &[]);
    assert_eq!(detected["profile"], "lua5.1-lnum32");
    assert_eq!(detected["selection_mode"], "detected");
}

#[test]
fn every_exported_record_says_the_profile_was_inferred() {
    let archer = saved(&renumber(&fixture(FIXTURES[0]), archer_number));
    let output = run(&["export", archer.path().to_str().unwrap()]);
    let text = String::from_utf8(output.stdout).unwrap();
    let mut checked = BTreeSet::new();
    for line in text.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let kind = row["record_type"].as_str().unwrap().to_string();
        if ["export_start", "file_end", "export_end"].contains(&kind.as_str()) {
            continue;
        }
        let holder = if kind == "file_start" {
            &row
        } else {
            &row["context"]
        };
        let interpretation = &holder["interpretation"];
        assert_eq!(interpretation["selection_mode"], "inferred", "{line}");
        let evidence = interpretation["detection_evidence"].as_str().unwrap();
        assert!(evidence.contains("same header but fails"), "{line}");
        checked.insert(kind);
    }
    for kind in ["file_start", "instruction", "callee", "prototype_identity"] {
        assert!(checked.contains(kind), "{checked:?}");
    }
}

/// Write a decoded 64-bit chunk as the LNUM32 chunk a 32-bit compiler would, without lines
/// or names.
fn as_lnum32(chunk: &Chunk) -> Vec<u8> {
    fn write(proto: &Prototype, out: &mut Vec<u8>) {
        out.extend([0; 12]); // no source name, line 0, last line 0
        let nups = proto.upvalues.len() as u8;
        out.extend([nups, proto.numparams, proto.is_vararg, proto.maxstacksize]);
        out.extend((proto.instructions.len() as u32).to_le_bytes());
        for word in &proto.instructions {
            out.extend(word.raw_word.to_le_bytes());
        }
        out.extend((proto.constants.len() as u32).to_le_bytes());
        for constant in &proto.constants {
            let ConstantValue::ShortString(value) = &constant.value else {
                panic!("the sources use only short strings");
            };
            out.push(4);
            out.extend((value.raw_bytes.len() as u32 + 1).to_le_bytes());
            out.extend(&*value.raw_bytes);
            out.push(0);
        }
        out.extend((proto.protos.len() as u32).to_le_bytes());
        proto.protos.iter().for_each(|child| write(child, out));
        out.extend([0; 12]); // lines, locals, upvalue names
    }
    let mut out = b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04".to_vec();
    write(&chunk.main_proto, &mut out);
    out
}

#[test]
fn modules_link_as_in_the_standard_control() {
    let sources = [
        "module('luci.sys')\nfunction exec(cmd) return cmd end",
        "luci.sys.exec('uname -a')",
    ];
    let standard = sources.map(|source| {
        let bytes = luad_oracle::compile_source_lua51(source, true).expect("compile");
        as_lnum32(&decode(&bytes, Lua51Profile::Stock))
    });
    let links = |files: [Vec<u8>; 2], profile: &str, mode: &str| {
        let files = files.map(|bytes| saved(&bytes));
        let [module, caller] = [&files[0], &files[1]].map(|file| file.path().to_str().unwrap());
        let convention = "luci-module-setglobal";
        let output = run(&["export", "--link-convention", convention, module, caller]);
        assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
        let text = String::from_utf8(output.stdout).unwrap();
        let rows: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|row: &Value| row["record_type"] == "cross_chunk_link")
            .collect();
        assert_eq!(rows.len(), 1, "{text}");
        let chosen = &rows[0]["context"]["interpretation"];
        assert_eq!(chosen["profile"], profile);
        assert_eq!(chosen["selection_mode"], mode);
        let link = rows[0]["data"].clone();
        assert_eq!(link["status"], "resolved");
        assert_eq!(link["target_artifact"]["path"], module);
        assert_eq!(link["caller_path"], caller);
        [
            "call_id",
            "call_pc",
            "label_segments",
            "target_proto",
            "evidence",
        ]
        .map(|key| link[key].clone())
    };
    let archer = standard
        .clone()
        .map(|bytes| renumber(&bytes, archer_number));
    let expected = links(standard, "lua5.1-lnum32", "detected");
    assert_eq!(expected[2], serde_json::json!(["luci", "sys", "exec"]));
    assert_eq!(links(archer, PROFILE, "inferred"), expected);
}

#[test]
fn an_explicit_dialect_is_never_replaced() {
    let file = saved(&renumber(&fixture(FIXTURES[0]), archer_number));
    for args in reading_commands(file.path().to_str().unwrap()) {
        let output = run(&with_dialect(&args, "lua5.1-lnum32"));
        let message = format!(
            "{}{}",
            stderr(&output),
            String::from_utf8_lossy(&output.stdout)
        );
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            message.contains("Try --dialect lua5.1-lnum32-tplink"),
            "{args:?}: {message}"
        );
    }
}

#[test]
fn profiles_that_share_a_header_disagree_about_return() {
    // Inference relies on this: a function can't end in RETURN under both numberings.
    let standard = Opcode51::Return as u8;
    assert_eq!(Lua51Profile::Lnum32.standard_opcode(standard), None);
    assert_ne!(
        Lua51Profile::Lnum32Tplink.standard_opcode(standard),
        Some(standard)
    );
}

#[test]
fn semantic_diff_reads_archer_words_with_archer_numbers() {
    let standard = every_opcode();
    let mut changed = standard.clone();
    let main = decode(&standard, Lua51Profile::Lnum32).main_proto;
    // ADD becomes SUB in one place.
    let add = main
        .instructions
        .iter()
        .find(|word| word.raw_word & 0x3f == Opcode51::Add as u32)
        .unwrap();
    changed[add.source.byte_offset] ^= Opcode51::Add as u8 ^ Opcode51::Sub as u8;
    let diff = |old: &[u8], new: &[u8]| {
        let (old, new) = (saved(old), saved(new));
        let paths = [&old, &new].map(|file| file.path().to_str().unwrap().to_string());
        let output = run(&["diff", &paths[0], &paths[1], "--semantic", "-f", "json"]);
        serde_json::from_slice::<Value>(&output.stdout).unwrap()["data"]["proto_diffs"].take()
    };
    let archer = |bytes: &[u8]| renumber(bytes, archer_number);
    let report = diff(&archer(&standard), &archer(&changed));
    assert_eq!(report.as_array().unwrap().len(), 1, "{report}");
    assert_eq!(report[0]["path"], "0");
    let changes = report[0]["instruction_diffs"].as_array().unwrap();
    assert_eq!(changes.len(), 1, "{report}");
    assert_eq!(changes[0]["pc"], add.pc);
    for (side, name, word) in [
        ("old", "ADD ", "physical_word=0x00c04151"),
        ("new", "SUB ", "physical_word=0x00c04150"),
    ] {
        let text = changes[0][side].as_str().unwrap();
        assert!(text.starts_with(name) && text.contains(word), "{text}");
    }
}

#[test]
fn hint_stays_within_the_diagnostic_limit() {
    // 9,999 bad SETGLOBALs and a missing RETURN, or valid Archer LOADNILs and RETURN.
    let mut words = vec![7_u32; 9_999];
    words.push(0x0080_0023);
    let mut bytes = b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04".to_vec();
    bytes.extend([0; 12]);
    bytes.extend([0, 0, 0, 2]);
    bytes.extend((words.len() as u32).to_le_bytes());
    words
        .iter()
        .for_each(|word| bytes.extend(word.to_le_bytes()));
    bytes.extend([0; 20]);
    let chunk = decode(&bytes, Lua51Profile::Lnum32);
    assert_eq!(chunk.diagnostics.len(), 10_000);
    assert_eq!(chunk.diagnostics[0].code, "L51-PROFILE-001");
    // The hint took one error's place, so the count must read as a minimum.
    let file = saved(&bytes);
    let output = run(&["inspect", file.path().to_str().unwrap(), "-f", "json"]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("fails validation with at least 9999 errors"),
        "{text}"
    );
}

#[test]
fn damaged_chunk_is_not_inferred() {
    let mut bytes = renumber(&fixture(FIXTURES[0]), archer_number);
    let main = decode(&bytes, Lua51Profile::Lnum32Tplink).main_proto;
    let last = main.instructions.last().unwrap().source.byte_offset;
    bytes[last] = (bytes[last] & 0xc0) | archer_number(Opcode51::Close as u32) as u8;
    let output = run(&[
        "inspect",
        saved(&bytes).path().to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(1));
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["interpretation"]["profile"], "lua5.1-lnum32");
    assert_eq!(document["interpretation"]["selection_mode"], "detected");
}

#[test]
fn export_resolves_each_file_and_warns_when_some_fit_nothing() {
    let standard = fixture(FIXTURES[0]);
    let archer = saved(&renumber(&standard, archer_number));
    let unknown = saved(&renumber(&standard, |opcode| (opcode + 7) % 38));
    let standard = saved(&standard);
    let path = |file: &NamedTempFile| file.path().to_str().unwrap().to_string();
    let (archer, unknown, standard) = (path(&archer), path(&unknown), path(&standard));

    let output = run(&["export", &archer, &standard, &unknown]);
    let profiles: Vec<_> = String::from_utf8(output.stdout.clone())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|row| row["record_type"] == "file_start")
        .map(|row| {
            row["interpretation"]["profile"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(profiles, [PROFILE, "lua5.1-lnum32", "lua5.1-lnum32"]);
    let message = stderr(&output);
    assert!(
        message.contains("2 exported, 0 skipped, 1 failed"),
        "{message}"
    );
    assert!(
        message.contains("1 files read as 'lua5.1-lnum32-tplink'"),
        "{message}"
    );
    assert!(message.contains("1 of 3 files"), "{message}");
    assert!(message.contains("may be misread"), "{message}");

    assert!(
        message.ends_with("2 exported, 0 skipped, 1 failed\n"),
        "{message}"
    );

    let message = stderr(&run(&["export", &archer, &standard]));
    assert!(!message.contains("may be misread"), "{message}");

    // A file that fails the named profile may well fit another.
    for dialect in ["lua5.1-lnum32", PROFILE] {
        let output = run(&["export", &archer, &standard, "--dialect", dialect]);
        let message = stderr(&output);
        assert!(message.ends_with("1 exported, 0 skipped, 1 failed\n"));
        assert!(!message.contains("fit no known"), "{message}");
    }
}

#[test]
fn a_numbering_that_fits_no_profile_still_fails() {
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
