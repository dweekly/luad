//! Reads and writes of Lua 5.4 instructions, checked against `lvm.c`.

use luad_analysis::xrefs::{XrefIndex, XrefRelation};
use luad_core::ir::{EffectTarget, SemanticInstruction, TypedOperand};
use luad_core::model::InstructionWord;
use luad_core::provenance::Confidence;
use luad_dialect_lua54::{lift_proto_lua54, Opcode54, RawInstruction54};
use luad_oracle::{compile_and_parse_lua54, parse_luac_dump};

/// Render targets one register at a time, so how a range is split does not matter.
fn show(targets: &[EffectTarget]) -> String {
    let mut out = Vec::new();
    for target in targets {
        match target {
            EffectTarget::Register { index } => out.push(format!("R{index}")),
            EffectTarget::RegisterRange { start, end } => {
                out.extend((*start..=*end).map(|r| format!("R{r}")));
            }
            EffectTarget::RegisterRangeToTop { start } => out.push(format!("R{start}-top")),
            EffectTarget::Upvalue { index, .. } => out.push(format!("U{index}")),
            EffectTarget::Constant { index } => out.push(format!("K{index}")),
            other => out.push(format!("{other:?}")),
        }
    }
    out.sort();
    out.join(" ")
}

fn lifted(source: &str) -> Vec<SemanticInstruction> {
    let chunk = compile_and_parse_lua54(source, false).expect("official Lua 5.4 compile");
    lift_proto_lua54(&chunk.main_proto)
}

#[test]
fn instruction_reads_and_writes_follow_the_virtual_machine() {
    // (source, mnemonic, reads, writes). Locals occupy registers in declaration order.
    let cases = [
        ("return g", "GETTABUP", "K0 U0", "R0"),
        ("local a; g = a", "SETTABUP", "K0 R0 U0", ""),
        ("g = 'v'", "SETTABUP", "K0 K1 U0", ""),
        ("local a, b; a.x = b", "SETFIELD", "K0 R0 R1", ""),
        ("local a, b; a[b] = 'v'", "SETTABLE", "K0 R0 R1", ""),
        ("local a, b; return a << b", "SHL", "R0 R1", "R2"),
        ("local a; return 1 << a", "SHLI", "R0", "R1"),
        ("local a, b; return a + b", "MMBIN", "R0 R1", "R2"),
        ("local a; return a + 1", "MMBINI", "R0", "R1"),
        ("local a; return a * 7", "MMBINK", "K0 R0", "R1"),
        ("local a, b; if a == b then a = 1 end", "EQ", "R0 R1", ""),
        ("local a, b; if a < b then a = 1 end", "LT", "R0 R1", ""),
        ("local a, b; if a <= b then a = 1 end", "LE", "R0 R1", ""),
        ("local a; if a == 'x' then a = 1 end", "EQK", "K0 R0", ""),
        ("local a; if a then a = 1 end", "TEST", "R0", ""),
        ("local a, b; local c = a or b", "TESTSET", "R0", "R2"),
        ("local a, b; return a(b)", "TAILCALL", "R2 R3", ""),
        ("for i = 1, 2 do end", "FORPREP", "R0 R1 R2", "R0 R1 R2 R3"),
        ("for i = 1, 2 do end", "FORLOOP", "R0 R1 R2", "R0 R1 R3"),
        // The call is built in A+4..=A+6, so those change however many results there are.
        ("for a in f do end", "TFORCALL", "R0 R1 R2", "R4 R5 R6"),
        ("for a, b in f do end", "TFORCALL", "R0 R1 R2", "R4 R5 R6"),
        (
            "for a, b, c in f do end",
            "TFORCALL",
            "R0 R1 R2",
            "R4 R5 R6",
        ),
        (
            "for a, b, c, d in f do end",
            "TFORCALL",
            "R0 R1 R2",
            "R4 R5 R6 R7",
        ),
        ("for a, b, c in f do end", "TFORLOOP", "R4", "R2"),
        ("return {1, 2}", "SETLIST", "R0 R1 R2", ""),
        ("return {f()}", "SETLIST", "R0 R1-top", ""),
        ("local a, b = ...", "VARARG", "", "R0 R1"),
        ("return ...", "VARARG", "", "R0-top"),
    ];
    for (source, mnemonic, reads, writes) in cases {
        let instructions = lifted(source);
        let inst = instructions
            .iter()
            .find(|i| i.mnemonic == mnemonic)
            .unwrap_or_else(|| panic!("{source}: no {mnemonic}"));
        assert_eq!(show(&inst.reads), reads, "{source}: {mnemonic} reads");
        assert_eq!(show(&inst.writes), writes, "{source}: {mnemonic} writes");
    }
}

#[test]
fn global_names_are_found_by_string_cross_references() {
    let source = "target_global = other_global(1); local t = target_global";
    let chunk = compile_and_parse_lua54(source, false).expect("official Lua 5.4 compile");
    let index = XrefIndex::build(&chunk);
    let instructions = lift_proto_lua54(&chunk.main_proto);
    for (name, users) in [
        ("target_global", ["SETTABUP", "GETTABUP"].as_slice()),
        ("other_global", ["GETTABUP"].as_slice()),
    ] {
        let constant = chunk
            .main_proto
            .constants
            .iter()
            .find(|c| format!("{:?}", c.value).contains(name))
            .unwrap_or_else(|| panic!("constant {name}"));
        let found: Vec<String> = index
            .query_to(&constant.id)
            .iter()
            .filter(|r| r.relation == XrefRelation::Reads)
            .map(|r| {
                instructions
                    .iter()
                    .find(|i| i.id == r.source)
                    .unwrap_or_else(|| panic!("{} is not an instruction", r.source))
                    .mnemonic
                    .clone()
            })
            .collect();
        assert_eq!(found, users, "{name}");
    }
}

#[test]
fn loop_targets_match_the_official_listing() {
    let source = "for i = 1, 9 do f(i) end for k, v in g() do if k then f(v) end end";
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), source).unwrap();
    let output = std::process::Command::new(luad_oracle::require_luac54())
        .args(["-p", "-l", "-l"])
        .arg(file.path())
        .output()
        .unwrap();
    let dump = parse_luac_dump(&String::from_utf8_lossy(&output.stdout)).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let instructions = lifted(source);
    assert_eq!(instructions.len(), dump.functions[0].instructions.len());
    for (ours, official) in instructions.iter().zip(&dump.functions[0].instructions) {
        if let Some(target) = official.jump_target {
            assert_eq!(ours.jump_target, Some(target), "pc {}", ours.pc);
            seen.insert(ours.mnemonic.clone());
        }
    }
    for required in ["FORPREP", "FORLOOP", "TFORPREP", "TFORLOOP", "JMP"] {
        assert!(seen.contains(required), "{required} not exercised");
    }
}

#[test]
fn a_metamethod_instruction_needs_its_arithmetic_instruction() {
    let mut chunk = compile_and_parse_lua54("local a, b; return a + b", false).unwrap();
    let pc = lift_proto_lua54(&chunk.main_proto)
        .iter()
        .position(|i| i.mnemonic == "MMBIN")
        .unwrap();
    chunk.main_proto.instructions[pc - 1].raw_word =
        RawInstruction54::encode_iabc(Opcode54::Move, 1, 0, 0, 0);
    let lifted = lift_proto_lua54(&chunk.main_proto);
    assert_eq!(show(&lifted[pc].writes), "");
    assert_eq!(lifted[pc].companion_pc, None);
    assert_eq!(lifted[pc].confidence, Confidence::Unverified);
}

#[test]
fn damaged_operands_are_not_given_values() {
    let mut chunk = compile_and_parse_lua54("print()", false).unwrap();
    let mut lift = |words: &[u32]| {
        let template = chunk.main_proto.instructions[0].clone();
        chunk.main_proto.instructions = words
            .iter()
            .map(|word| {
                let mut inst = template.clone();
                inst.raw_word = *word;
                inst
            })
            .collect();
        lift_proto_lua54(&chunk.main_proto).remove(0)
    };
    let abc = RawInstruction54::encode_iabc;
    let ret = abc(Opcode54::Return0, 0, 0, 0, 0);
    let past_the_table = [
        [abc(Opcode54::Gettabup, 0, 0, 7, 0), ret],
        [
            RawInstruction54::encode_iabx(Opcode54::Loadkx, 0, 0),
            RawInstruction54::encode_iax(Opcode54::Extraarg, 7),
        ],
    ];
    for words in past_the_table {
        let inst = lift(&words);
        assert_eq!(inst.confidence, Confidence::Unverified);
        assert!(inst
            .explanation
            .contains("names constant 7, which does not exist"));
        let has_value = |o: &TypedOperand| matches!(o, TypedOperand::Constant { .. });
        assert!(!inst.operands.iter().any(has_value));
    }
    let faulty = [
        abc(Opcode54::Newtable, 0, 1, 44, 1),
        abc(Opcode54::Newtable, 0, 255, 0, 0),
        abc(Opcode54::Mmbin, 0, 0, 255, 0),
        abc(Opcode54::Getupval, 0, 7, 0, 0),
        RawInstruction54::encode_iabx(Opcode54::Forloop, 0, 9),
        RawInstruction54::encode_iabx(Opcode54::Forprep, 0, 9),
    ];
    for word in faulty {
        let inst = lift(&[word, RawInstruction54::encode_iax(Opcode54::Extraarg, 0)]);
        let missing_extension = lift(&[word, ret]);
        for inst in [inst, missing_extension] {
            let facts = format!("{:?} {:?}", inst.operands, inst.reads);
            let expected = if word == faulty[0] && inst.companion_pc.is_some() {
                Confidence::Reviewed
            } else {
                Confidence::Unverified
            };
            assert_eq!(inst.confidence, expected, "{}", inst.explanation);
            assert!(!facts.contains("Upvalue"), "{facts}");
            assert!(inst.jump_target.is_none());
            assert!(inst.metamethod_fallbacks.is_empty());
            if expected == Confidence::Unverified {
                assert!(!facts.contains("value: 44"), "{facts}");
            }
        }
    }
    let inst = lift(&[abc(Opcode54::Setlist, 0, 2, 44, 1), ret]);
    assert_eq!(inst.confidence, Confidence::Unverified);
    assert!(
        inst.implicit_effects.is_empty(),
        "{:?}",
        inst.implicit_effects
    );
}

#[test]
fn a_repeated_closure_lists_its_captures_until_the_limit() {
    let source = "local a; local function f() return a end; return f";
    let mut chunk = compile_and_parse_lua54(source, false).unwrap();
    let words = &mut chunk.main_proto.instructions;
    let pc = lift_position(words, Opcode54::Closure);
    words[pc + 1] = words[pc].clone();
    let lifted = lift_proto_lua54(&chunk.main_proto);
    assert_eq!(show(&lifted[pc].reads), show(&lifted[pc + 1].reads));
    let child = chunk.main_proto.protos[0].upvalues[0].id.clone();
    let binding = |source: &luad_core::StableId| {
        XrefIndex::build(&chunk)
            .query_to(&child)
            .iter()
            .any(|entry| entry.source == *source && entry.relation == XrefRelation::Binds)
    };
    assert!(binding(&lifted[pc].id) && binding(&lifted[pc + 1].id));

    let limit_reported = |chunk: &luad_core::Chunk| {
        let (_, diagnostics) = luad_dialect_lua54::validate_chunk_lua54(chunk);
        diagnostics.iter().any(|d| d.code == "CORE-LIMIT-005")
    };
    let word = chunk.main_proto.instructions[pc].clone();
    chunk.main_proto.instructions = vec![word.clone(); 100_001];
    assert!(!limit_reported(&chunk));
    chunk.main_proto.instructions.push(word);
    assert!(limit_reported(&chunk));
}

fn lift_position(words: &[InstructionWord], op: Opcode54) -> usize {
    let is_op = |word: &InstructionWord| RawInstruction54::decode(word.raw_word).opcode == Some(op);
    words.iter().position(is_op).unwrap()
}

#[test]
fn loop_targets_agree_in_every_command() {
    // Official `luac -l` numbers instructions from 1 and prints "exit to 11" for the FORPREP
    // and "to 18" for the TFORPREP.
    let source = "local n,t=...; for i=1,n do print(i) end; for k in pairs(t) do print(k) end";
    let file = tempfile::NamedTempFile::new().unwrap();
    let bytes = luad_oracle::compile_source_lua54(source, true).expect("official compile");
    std::fs::write(file.path(), bytes).unwrap();
    let luad = |args: &[&str]| {
        let mut command = std::process::Command::new(luad_oracle::luad_binary_path());
        let output = command
            .arg(args[0])
            .arg(file.path())
            .args(&args[1..])
            .output();
        String::from_utf8(output.unwrap().stdout).unwrap()
    };
    let listing = luad(&["disasm"]);
    for line in ["FORPREP      2 3 ; exit to 10", "TFORPREP     2 3 ; to 17"] {
        assert!(listing.contains(line), "{line} not in {listing}");
    }
    let graph: serde_json::Value = serde_json::from_str(&luad(&["cfg", "-f", "json"])).unwrap();
    let blocks = graph["data"]["blocks"].as_array().unwrap();
    for (pc, target) in [(5, 10), (13, 17)] {
        let id = format!("proto:0:pc:{pc}");
        let explained = luad(&["explain", &id, "-f", "json"]);
        let explained: serde_json::Value = serde_json::from_str(&explained).unwrap();
        assert_eq!(explained["jump_target"], target, "pc {pc}");
        let leaves = blocks.iter().find(|block| block["end_pc"] == pc).unwrap();
        let reached: Vec<_> = leaves["successors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|edge| &blocks[edge["to_block"].as_u64().unwrap() as usize]["start_pc"])
            .collect();
        assert!(reached.contains(&&target.into()), "pc {pc} to {reached:?}");
    }
}

#[test]
fn an_unnamed_upvalue_is_shown_by_number() {
    // Stripped: `count = count + 1` in a closure, and `t.x` of a captured table.
    let source = "local count, t; return function() count = count + 1; return t.x end";
    for (strip, names) in [(true, ["0", "1"]), (false, ["count", "t"])] {
        let file = tempfile::NamedTempFile::new().unwrap();
        let bytes = luad_oracle::compile_source_lua54(source, strip).expect("official compile");
        std::fs::write(file.path(), &bytes).unwrap();
        let mut reader = luad_core::reader::SafeReader::new(&bytes);
        let chunk = luad_dialect_lua54::decode_chunk_lua54(&mut reader).unwrap();
        for inst in lift_proto_lua54(&chunk.main_proto.protos[0]) {
            let name = match inst.mnemonic.as_str() {
                "GETUPVAL" | "SETUPVAL" => names[0],
                "GETTABUP" => names[1],
                _ => continue,
            };
            let output = std::process::Command::new(luad_oracle::luad_binary_path())
                .arg("explain")
                .arg(file.path())
                .arg(inst.id.to_string())
                .output()
                .unwrap();
            let text = String::from_utf8(output.stdout).unwrap();
            assert!(text.contains(&format!("B={name}")), "{text}");
            assert!(!text.contains("_ENV"), "{text}");
        }
    }
}
