//! Function-aligned comparison, checked against source changes and the disassembler.

use std::collections::{HashMap, HashSet};
use std::process::{Command, Output};

use luad_analysis::{align_chunks, AlignedDiff, FunctionStatus, MatchBasis};
use luad_core::disasm::{DisassembledPrototype, OperandKind};
use luad_core::model::{Chunk, ConstantValue, Prototype};
use luad_core::{ProtoPath, StableId};
use luad_dialect_lua51::disassemble_proto_lua51;
use luad_oracle::{compile_and_parse_lua51, compile_source_lua51, luad_binary_path};
use serde_json::Value;

const UTIL_22_03: &str =
    include_str!("../../../tests/corpus/luci-22.03/libs/luci-lib-base/luasrc/util.lua");
const UTIL_23_05: &str =
    include_str!("../../../tests/corpus/luci-23.05/libs/luci-lib-base/luasrc/util.lua");

fn parse(source: &str) -> Chunk {
    compile_and_parse_lua51(source, true).expect("required official Lua 5.1.5")
}

fn compare(old: &str, new: &str) -> AlignedDiff {
    align_chunks(&parse(old), &parse(new)).expect("Lua 5.1 chunks")
}

/// Status, basis, and the stored name on each side.
fn outline(diff: &AlignedDiff) -> Vec<(FunctionStatus, Option<MatchBasis>, String, String)> {
    let name = |side: &Option<luad_analysis::FunctionRef>| {
        side.as_ref().map_or("absent".into(), |f| {
            f.stored_as.clone().unwrap_or("-".into())
        })
    };
    diff.functions
        .iter()
        .map(|f| (f.status, f.matched_by, name(&f.old), name(&f.new)))
        .collect()
}

#[test]
fn two_luci_releases_report_only_the_functions_edited_in_the_source() {
    use FunctionStatus::{Changed, Removed};
    let diff = compare(UTIL_22_03, UTIL_23_05);
    let row = |status, basis, old: &str, new: &str| (status, basis, old.into(), new.into());
    assert_eq!(
        outline(&diff),
        [
            row(Changed, Some(MatchBasis::Root), "-", "-"),
            row(
                Changed,
                Some(MatchBasis::Name),
                "threadlocal",
                "threadlocal"
            ),
            row(Changed, Some(MatchBasis::Name), "coxpcall", "coxpcall"),
            row(Removed, None, ".__index", "absent"),
            row(Removed, None, ".__newindex", "absent"),
        ]
    );
    assert_eq!(
        (diff.summary.old_functions, diff.summary.unchanged),
        (63, 58)
    );
    assert!(diff.is_complete && !diff.is_identical);
    let coxpcall = &diff.functions[2];
    assert_eq!(coxpcall.constants_removed, ["\"coxpt\""]);
    assert!(coxpcall.constants_added.is_empty());
    // The release deleted one assignment, so nothing is added and nothing else moves.
    assert_eq!(coxpcall.instruction_hunks.len(), 1);
    assert!(coxpcall.instruction_hunks[0].added.is_empty());
    assert!(coxpcall.jump_changes.is_empty());
}

#[test]
fn reversing_the_inputs_reverses_the_report() {
    let forward = compare(UTIL_22_03, UTIL_23_05);
    let backward = compare(UTIL_23_05, UTIL_22_03);
    assert_eq!(forward.summary.removed, backward.summary.added);
    assert_eq!(forward.summary.changed, backward.summary.changed);
    let lengths = |diff: &AlignedDiff| {
        let sum = |pick: fn(&luad_analysis::InstructionHunk) -> usize| {
            let hunks = diff.functions.iter().flat_map(|f| &f.instruction_hunks);
            hunks.map(pick).sum::<usize>()
        };
        (sum(|h| h.removed.len()), sum(|h| h.added.len()))
    };
    let (removed, added) = lengths(&forward);
    assert_eq!(lengths(&backward), (added, removed));
}

#[test]
fn each_kind_of_edit_is_reported_as_itself() {
    use FunctionStatus::{Added, Changed, Moved, RegistersOnly, Removed, Renamed};
    let only = |old: &str, new: &str| -> Vec<FunctionStatus> {
        let diff = compare(old, new);
        assert!(!diff.is_identical, "{old} / {new}");
        let nested = diff
            .functions
            .iter()
            .filter(|f| f.matched_by != Some(MatchBasis::Root));
        nested.map(|f| f.status).collect()
    };
    let body = "return a.x + a.y * 2";
    assert_eq!(
        only(
            &format!("function f(a) {body} end"),
            &format!("function g(a) {body} end")
        ),
        [Renamed]
    );
    assert_eq!(
        only(
            "function f() end",
            "function f() end function g() return 1 end"
        ),
        [Added]
    );
    assert_eq!(
        only(
            "function f() end function g() return 1 end",
            "function f() end"
        ),
        [Removed]
    );
    assert_eq!(
        only(
            "function f(a) return a > 1 end",
            "function f(a) return a > 2 end"
        ),
        [Changed]
    );
    // An unused leading local moves every register and changes nothing else in `g`.
    let old = "function f(a, b) local c = a.x; local d = a.y; return c(d) end";
    let new = "function f(a, b, z) local c = a.x; local d = a.y; return c(d) end";
    assert_eq!(only(old, new), [Changed]);
    let old = "function f(a, b) local c, d = a.p, a.q; b(c, d) end";
    let new = "function f(a, b) local d, c = a.p, a.q; b(d, c) end";
    assert!(
        compare(old, new).is_identical,
        "renaming locals is not a change"
    );
    let old = "function f() local a = x(); local b = y(); return a end";
    let new = "function f() local a = x(); local b = y(); return b end";
    assert_eq!(
        only(old, new),
        [RegistersOnly],
        "a register swap is still reported"
    );
    let inner = "function g() return p.q.r.s end";
    let old = format!("{inner} function f() return 1 end");
    let new = format!("function f() {inner} return 1 end");
    assert_eq!(only(&old, &new), [Changed, Moved]);
    // The new parent did not exist before.
    assert_eq!(
        only(inner, &format!("function f() {inner} end")),
        [Added, Moved]
    );
    assert_eq!(
        only(&format!("function f() {inner} end"), inner),
        [Moved, Removed]
    );
}

#[test]
fn swapping_two_function_bodies_is_not_equality() {
    let old = "f = function(a) return a.one end; g = function(a) return a.two end";
    let new = "f = function(a) return a.two end; g = function(a) return a.one end";
    assert!(!compare(old, new).is_identical);
}

#[test]
fn a_retargeted_jump_is_reported() {
    let mut new = parse("local a = x; if a then p() end q() return a");
    let old = new.clone();
    let main = &mut new.main_proto;
    let jump = (0..main.instructions.len())
        .find(|&pc| main.instructions[pc].raw_word & 0x3f == 22)
        .expect("a JMP");
    main.instructions[jump].raw_word += 1 << 14;
    let diff = align_chunks(&old, &new).unwrap();
    let changes = &diff.functions[0].jump_changes;
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].new_target, changes[0].old_target + 1);
    assert_eq!((changes[0].old_pc, changes[0].new_pc), (jump, jump));
    assert!(!changes[0].registers_differ);
    assert!(diff.functions[0].instruction_hunks.is_empty());
}

fn function_at<'a>(root: &'a mut Prototype, path: &[usize]) -> &'a mut Prototype {
    path.iter()
        .fold(root, |proto, &child| &mut proto.protos[child])
}

fn paths(proto: &Prototype, at: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
    out.push(at.clone());
    for (index, child) in proto.protos.iter().enumerate() {
        at.push(index);
        paths(child, at, out);
        at.pop();
    }
}

/// What the separately written disassembler says each instruction means.
fn meaning(proto: &DisassembledPrototype, registers: bool) -> Vec<(String, Vec<String>)> {
    let own = proto.instructions.iter().map(|i| {
        let operands = i.operands.iter().enumerate().map(|(at, o)| {
            // How many registers LOADNIL clears and CONCAT joins is not a mere renumbering.
            let range = i.mnemonic == "LOADNIL" || i.mnemonic == "CONCAT" && at > 0;
            let register = matches!(o.kind, OperandKind::Register { .. });
            if register && !registers && !range {
                "register".to_string()
            } else {
                format!("{o:?}")
            }
        });
        (i.mnemonic.clone(), operands.collect())
    });
    let children = proto.child_protos.iter();
    own.chain(children.flat_map(|child| meaning(child, registers)))
        .collect()
}

/// Flip every operand bit of every instruction in the decoded model, where some results
/// are not chunks a compiler or validator would accept. A flip must be reported exactly when it
/// changes what the disassembler prints.
#[test]
fn every_operand_bit_that_changes_meaning_is_reported() {
    let source = "
        local up, t = 1, {1, 2, k = 'v'}
        function f(a, b, ...)
            local x, y = nil, ...
            for i = 1, #a do t[i] = a[i] + up - 2 end
            for k, v in pairs(b) do up = k .. v .. 'z' end
            while a ~= b and not x do a = -a; if a <= 3 then break end end
            local g = function(n) up = n; return n and a or up end
            return g(a:m(x), y % 2)
        end";
    let base = parse(source);
    let read =
        |chunk: &Chunk, registers| meaning(&disassemble_proto_lua51(&chunk.main_proto), registers);
    let [base_meaning, base_without_registers] = [true, false].map(|r| read(&base, r));
    let mut locations = Vec::new();
    paths(&base.main_proto, &mut Vec::new(), &mut locations);
    let (mut reported, mut silent) = (0, 0);
    for path in locations {
        let count = function_at(&mut base.clone().main_proto, &path)
            .instructions
            .len();
        for pc in 0..count {
            for bit in 6..32 {
                let mut edited = base.clone();
                function_at(&mut edited.main_proto, &path).instructions[pc].raw_word ^= 1 << bit;
                let differs = read(&edited, true) != base_meaning;
                let diff = align_chunks(&base, &edited).unwrap();
                let at = format!("{path:?} pc {pc} bit {bit}");
                assert_eq!(!diff.is_identical, differs, "{at}");
                // The report names this function and this instruction, and nothing else.
                // CLOSURE and SETLIST can change what the next words are, and SETGLOBAL
                // and SETTABLE can rename a child, so those four are checked above only.
                let mut original = base.main_proto.clone();
                let own = function_at(&mut original, &path);
                let word = own.instructions[pc].raw_word;
                if differs && ![7, 9, 34, 36].contains(&(word & 0x3f)) {
                    let expected = own.id.clone();
                    let [only] = &diff.functions[..] else {
                        panic!("{at}: {:?}", diff.functions)
                    };
                    assert_eq!(only.new.as_ref().unwrap().id, expected, "{at}");
                    let hunks = only.instruction_hunks.iter();
                    let listed: Vec<usize> = hunks.flat_map(|h| &h.added).map(|i| i.pc).collect();
                    let jumps: Vec<usize> = only.jump_changes.iter().map(|j| j.new_pc).collect();
                    let registers_only = read(&edited, false) == base_without_registers;
                    match (&listed[..], &jumps[..], only.register_only_changes) {
                        ([one], [], 0) | ([], [one], 0) => {
                            assert_eq!(*one, pc, "{at}");
                            assert!(!registers_only, "{at}");
                        }
                        ([], [], 1) => assert!(registers_only, "{at}"),
                        other => panic!("{at}: {other:?}"),
                    }
                }
                if differs {
                    reported += 1;
                } else {
                    silent += 1;
                }
            }
        }
    }
    assert!(reported > 1_000 && silent > 50, "{reported} {silent}");
}

fn run(args: &[&str]) -> Output {
    let mut command = Command::new(luad_binary_path());
    command
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("run luad")
}

#[test]
fn command_reports_offsets_that_hold_the_named_words() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = [UTIL_22_03, UTIL_23_05].map(|s| compile_source_lua51(s, true).unwrap());
    let paths = ["old.luac", "new.luac"].map(|name| dir.path().join(name));
    for (path, bytes) in paths.iter().zip(&bytes) {
        std::fs::write(path, bytes).unwrap();
    }
    let [old, new] = paths.each_ref().map(|p| p.to_str().unwrap());
    let output = run(&["diff", "--align", old, new, "--format", "json"]);
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let schema: Value = serde_json::from_slice(&run(&["schema", "diff-align"]).stdout).unwrap();
    assert!(jsonschema::is_valid(&schema, &document));

    let chunks = [UTIL_22_03, UTIL_23_05].map(parse);
    let mut checked = 0;
    for function in document["data"]["functions"].as_array().unwrap() {
        for hunk in function["instruction_hunks"].as_array().unwrap() {
            for (side, list) in [(0, "removed"), (1, "added")] {
                for entry in hunk[list].as_array().unwrap() {
                    let id = function[["old", "new"][side]]["id"].as_str().unwrap();
                    let path = id.strip_prefix("proto:0").unwrap();
                    let path = path.split('/').filter(|p| !p.is_empty());
                    let path: Vec<usize> = path.map(|p| p.parse().unwrap()).collect();
                    let mut root = chunks[side].main_proto.clone();
                    let word = &function_at(&mut root, &path).instructions
                        [entry["pc"].as_u64().unwrap() as usize];
                    let at = entry["byte_offset"].as_u64().unwrap() as usize;
                    assert_eq!(bytes[side][at..at + 4], word.raw_word.to_le_bytes());
                    let text = entry["text"].as_str().unwrap();
                    let listing = disassemble_proto_lua51(function_at(&mut root, &path));
                    let pc = entry["pc"].as_u64().unwrap() as usize;
                    let mnemonic = &*listing.instructions[pc].mnemonic;
                    if mnemonic.ends_with("(binding descriptor)") {
                        assert!(text.starts_with("capture-"), "{text}");
                    } else {
                        assert_eq!(text.split(' ').next(), Some(mnemonic));
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 20, "{checked}");
    let text = String::from_utf8(run(&["diff", "--align", old, new]).stdout).unwrap();
    assert!(text.lines().count() < 100, "{text}");
    assert!(text.contains("removed .__newindex proto:0/5"), "{text}");
    let coxpcall = &document["data"]["functions"][2]["instruction_hunks"][0]["removed"];
    assert_eq!(coxpcall[8]["text"], "SETTABLE R6 R5 R7");
    let not_compared = document["data"]["not_compared"].to_string();
    assert!(not_compared.contains("names of local and captured variables"));
}

#[test]
fn unsupported_requests_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.luac");
    std::fs::write(&path, compile_source_lua51("return 1", true).unwrap()).unwrap();
    let path = path.to_str().unwrap();
    for extra in [
        &["--semantic"][..],
        &["--format", "jsonl"],
        &["--format", "dot"],
    ] {
        let output = run(&[&["diff", "--align", path, path], extra].concat());
        assert_eq!(output.status.code(), Some(2), "{extra:?}");
        assert!(output.stdout.is_empty());
    }
    let mut chunk = parse("return 1");
    chunk.dialect = "lua5.4".into();
    assert!(align_chunks(&chunk, &chunk).is_err());
}

/// Whole numbers are stored differently by OpenWrt's compiler but mean the same number.
#[test]
fn builds_from_different_compilers_can_be_compared() {
    let root = luad_oracle::find_workspace_root();
    let base = "tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32";
    let source = std::fs::read_to_string(root.join(format!("{base}.lua"))).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let stock = dir.path().join("stock.luac");
    std::fs::write(&stock, compile_source_lua51(&source, true).unwrap()).unwrap();
    let vendor = root.join(format!("{base}_stripped.luac"));
    let args = [
        "diff",
        "--align",
        stock.to_str().unwrap(),
        vendor.to_str().unwrap(),
    ];
    let output = run(&[&args[..], &["--format", "json"]].concat());
    assert!(output.status.success());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let data = &document["data"];
    assert_eq!(data["new_profile"], "lua5.1-lnum32");
    assert_eq!(data["summary"]["unchanged"], 3, "{data}");
    // 2147483648 does not fit OpenWrt's 32-bit integers. The compiler wraps it.
    assert_eq!(data["functions"][0]["constants_removed"][0], "2147483648.0");
    assert_eq!(data["functions"][0]["constants_added"][0], "-2147483648");
}

/// Replace one instruction word in the decoded model.
fn set_word(proto: &mut Prototype, pc: usize, word: u32) {
    proto.instructions[pc].raw_word = word;
}

fn abc(opcode: u32, a: u32, b: u32, c: u32) -> u32 {
    opcode | a << 6 | c << 14 | b << 23
}

fn jump(opcode: u32, a: u32, distance: i32) -> u32 {
    opcode | a << 6 | ((distance + 131_071) as u32) << 14
}

/// A chunk whose main function holds exactly these words.
fn with_words(words: &[u32]) -> Chunk {
    let mut chunk = parse("local a = b c(a) d(a) e(a) f(a) g(a)");
    let main = &mut chunk.main_proto;
    assert!(words.len() <= main.instructions.len());
    main.instructions.truncate(words.len());
    main.maxstacksize = 6;
    for (pc, word) in words.iter().enumerate() {
        set_word(main, pc, *word);
    }
    let (_, findings) = luad_dialect_lua51::validate_chunk_lua51(&chunk);
    assert!(findings.is_empty(), "{findings:?}");
    chunk
}

#[test]
fn a_changed_number_model_is_not_equality() {
    let source = "local x, y = 1, 2 return x / y";
    let dir = tempfile::tempdir().unwrap();
    let float = compile_source_lua51(source, true).unwrap();
    let mut integer = float.clone();
    assert_eq!(integer[11], 0);
    integer[11] = 1;
    let paths = ["float.luac", "integer.luac"].map(|name| dir.path().join(name));
    std::fs::write(&paths[0], float).unwrap();
    std::fs::write(&paths[1], integer).unwrap();
    let [old, new] = paths.each_ref().map(|p| p.to_str().unwrap());
    let output = run(&["diff", "--align", old, new, "--format", "json"]);
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["data"]["is_identical"], false);
    // Without a numeric constant, the header is the only difference.
    let source = "return x / y";
    let mut bytes = compile_source_lua51(source, true).unwrap();
    std::fs::write(&paths[0], &bytes).unwrap();
    bytes[11] = 1;
    std::fs::write(&paths[1], &bytes).unwrap();
    let output = run(&["diff", "--align", old, new, "--format", "json"]);
    let only_header: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(only_header["data"]["functions"], serde_json::json!([]));
    assert_eq!(only_header["data"]["is_identical"], false);
    let changes = document["data"]["header_changes"].as_array().unwrap();
    assert!(
        changes[0].as_str().unwrap().starts_with("layout: "),
        "{changes:?}"
    );
}

#[test]
fn renumbering_functions_is_not_a_change() {
    fn reverse_children(proto: &mut Prototype) {
        let count = proto.protos.len() as u32;
        proto.protos.reverse();
        for word in &mut proto.instructions {
            if word.raw_word & 0x3f == 36 {
                let child = word.raw_word >> 14;
                word.raw_word = word.raw_word & 0x3fff | (count - 1 - child) << 14;
            }
        }
        proto.protos.iter_mut().for_each(reverse_children);
    }
    let pair = |x: &str, y: &str| {
        format!("function() local a = function() return {x} end; return function() return {y} end, a end")
    };
    let old = parse(&format!(
        "return {}, {}",
        pair("p", "q.r"),
        pair("s()", "#t")
    ));
    let mut new = old.clone();
    reverse_children(&mut new.main_proto);
    assert_ne!(old.main_proto, new.main_proto);
    let diff = align_chunks(&old, &new).unwrap();
    assert!(diff.is_identical, "{:?}", diff.functions);
    assert_eq!(diff.summary.unchanged, 7);
}

#[test]
fn a_jump_into_inserted_code_is_reported() {
    let old = with_words(&[jump(22, 0, 1), abc(0, 0, 1, 0), abc(30, 0, 1, 0)]);
    let new = |distance| {
        with_words(&[
            jump(22, 0, distance),
            abc(0, 0, 1, 0),
            abc(10, 0, 0, 0),
            abc(2, 0, 0, 0),
            abc(30, 0, 1, 0),
        ])
    };
    let changes = |new: &Chunk| {
        let diff = align_chunks(&old, new).unwrap();
        assert_eq!(diff.functions[0].instruction_hunks.len(), 1);
        diff.functions[0].jump_changes.clone()
    };
    for (distance, target) in [(1, 2), (2, 3)] {
        let found = changes(&new(distance));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].old_target, found[0].new_target), (2, target));
    }
    assert!(
        changes(&new(3)).is_empty(),
        "it still lands on the same RETURN"
    );
}

#[test]
fn a_retargeted_loop_is_not_also_a_register_change() {
    let tail = [abc(0, 0, 1, 0), abc(0, 1, 0, 0), abc(30, 0, 1, 0)];
    let chunk = |word| with_words(&[&[word][..], &tail].concat());
    let diff = align_chunks(&chunk(jump(32, 0, 0)), &chunk(jump(32, 1, 1))).unwrap();
    let [change] = &diff.functions[0].jump_changes[..] else {
        panic!("{:?}", diff.functions)
    };
    assert!(change.registers_differ);
    assert_eq!(diff.functions[0].register_only_changes, 0);
}

#[test]
fn long_names_are_compared_in_full() {
    let name = |end: &str| format!("{}{end}", "a".repeat(64));
    let same_body = |end: &str| format!("function {}() return 1 end", name(end));
    let statuses = |diff: &AlignedDiff| -> Vec<_> {
        diff.functions
            .iter()
            .map(|f| (f.status, f.matched_by))
            .collect()
    };
    use FunctionStatus::{Added, Changed, Removed, Renamed};
    let root = (Changed, Some(MatchBasis::Root));
    assert_eq!(
        statuses(&compare(&same_body("x"), &same_body("y"))),
        [root, (Renamed, Some(MatchBasis::Content))]
    );
    let other = format!("function {}(a, b) while a do b(a.k, #b) end end", name("y"));
    assert_eq!(
        statuses(&compare(&same_body("x"), &other)),
        [root, (Added, None), (Removed, None)]
    );
}

#[test]
fn similarity_pairs_the_closest_function_and_says_how_close() {
    // Anonymous functions, so names cannot decide. The second old one lost one call.
    let old = "x(function() p(1) q(2) end, function() r(3) s(4) t(5) end)";
    let new = "x(function() r(3) t(5) end, function() p(1) q(2) end)";
    let diff = compare(old, new);
    let pair = diff
        .functions
        .iter()
        .find(|f| f.matched_by == Some(MatchBasis::Similarity));
    let pair = pair.expect("a similarity pair");
    assert_eq!(pair.old.as_ref().unwrap().id.to_string(), "proto:0/1");
    assert_eq!(pair.new.as_ref().unwrap().id.to_string(), "proto:0/0");
    // Ten and seven instructions with seven in common.
    assert_eq!(pair.similarity, Some(0.824));
    assert_eq!(diff.summary.unchanged, 1);
    let unrelated = compare(
        "x(function() p(1) q(2) end)",
        "x(function(a) return a.b.c.d end)",
    );
    assert_eq!((unrelated.summary.added, unrelated.summary.removed), (1, 1));
}

#[test]
fn descriptions_give_the_operands_as_encoded() {
    let texts = |diff: &AlignedDiff, side: fn(&luad_analysis::InstructionHunk) -> &Vec<_>| {
        let hunks = diff.functions.iter().flat_map(|f| &f.instruction_hunks);
        hunks
            .flat_map(side)
            .map(|i: &luad_analysis::InstructionRef| i.text.clone())
            .collect::<Vec<_>>()
    };
    let diff = compare("return a", "return a, nil, nil, nil");
    let added = texts(&diff, |h| &h.added);
    assert!(added.contains(&"LOADNIL R1 R3".to_string()), "{added:?}");
    let diff = compare(
        "local a, b return a",
        "local a, b return a .. b .. 'z' .. a",
    );
    let added = texts(&diff, |h| &h.added);
    assert!(added.contains(&"CONCAT R2 R2 R5".to_string()), "{added:?}");
    assert!(added.contains(&"LOADK R4 \"z\"".to_string()), "{added:?}");

    let removed = texts(&compare(UTIL_22_03, UTIL_23_05), |h| &h.removed);
    let assignment = [
        "GETGLOBAL R6 \"coxpt\"",
        "GETGLOBAL R7 \"coxpt\"",
        "GETTABLE R7 R7 R3",
        "TEST R7 1",
        "JMP ->59",
        "TESTSET R7 R3 1",
        "JMP ->59",
        "LOADK R7 0.0",
        "SETTABLE R6 R5 R7",
    ];
    assert!(
        removed.ends_with(&assignment.map(String::from)),
        "{removed:?}"
    );
}

#[test]
fn stored_nan_bits_and_large_whole_numbers_are_compared() {
    let mut old = parse("return 5");
    let mut new = old.clone();
    let number = |val: f64, raw_hex: &str| ConstantValue::Float {
        val,
        raw_hex: raw_hex.into(),
        is_nan: val.is_nan(),
        is_inf: false,
    };
    // Both 4-byte NaNs widen to the same 8-byte value on some machines.
    old.main_proto.constants[0].value = number(f64::NAN, "0100807f");
    new.main_proto.constants[0].value = number(f64::NAN, "0100c07f");
    let diff = align_chunks(&old, &new).unwrap();
    assert!(!diff.is_identical);
    let root = &diff.functions[0];
    assert_eq!(root.constants_removed, ["nan (0x0100807f)"]);
    assert_eq!(root.constants_added, ["nan (0x0100c07f)"]);
    let hunk = &root.instruction_hunks[0];
    assert_eq!(hunk.removed[0].text, "LOADK R0 nan (0x0100807f)");

    let whole = |val: i64| ConstantValue::Integer {
        val,
        raw_hex: hex::encode(val.to_le_bytes()),
    };
    new.dialect = "lua5.1-lnum32".into();
    for (integer, equal) in [(1 << 54, true), ((1 << 54) + 1, false)] {
        old.main_proto.constants[0].value = whole(integer);
        new.main_proto.constants[0].value = number((1u64 << 54) as f64, "");
        let diff = align_chunks(&old, &new).unwrap();
        assert_eq!(diff.functions.is_empty(), equal, "{integer}");
    }
}

/// Inputs at the parser's limits must finish with a bounded report that says it is partial.
#[test]
fn limits_are_reported_as_an_incomplete_comparison() {
    let body = |first: usize| {
        let calls = (first..first + 1_500).map(|i| format!("t.k = {i} "));
        calls.collect::<String>()
    };
    let diff = compare(&body(0), &body(10_000));
    assert!(!diff.is_complete && !diff.functions[0].alignment_complete);

    let calls = |name: &str| format!("{name}() ").repeat(30_000);
    let diff = compare(&calls("f"), &calls("g"));
    assert!(!diff.is_complete);
    let hunk = &diff.functions[0].instruction_hunks[0];
    let omitted = diff.functions[0].omitted.as_ref().unwrap();
    assert_eq!(hunk.removed.len() + hunk.added.len(), 50_000);
    let removed = hunk.removed.len() + omitted.removed_instructions;
    let added = hunk.added.len() + omitted.added_instructions;
    assert_eq!((removed, added), (60_001, 60_001));
    assert_eq!((omitted.removed_constants, omitted.added_constants), (1, 1));

    // Every function aligns, and only the length of the report is the problem.
    let functions = |value: &str| {
        let body = format!("x = {value} ").repeat(50);
        let all = (0..501).map(|i| format!("function f{i}() {body} end "));
        parse(&all.collect::<String>())
    };
    let diff = align_chunks(&functions("1"), &functions("2")).unwrap();
    assert_eq!(diff.summary.changed, 501);
    assert!(diff.functions.iter().all(|f| f.alignment_complete));
    assert!(diff.functions.iter().any(|f| f.omitted.is_some()));
    assert!(!diff.is_complete);

    // Constants of functions on one side only count against the same limit.
    let constants: String = (0..60_000).map(|i| format!("{i},")).collect();
    let diff = compare("", &format!("function f() return {{{constants}}} end"));
    let added = &diff.functions[1];
    assert_eq!(added.status, FunctionStatus::Added);
    let left_out = added.omitted.as_ref().unwrap().added_constants;
    assert_eq!(added.constants_added.len() + left_out, 60_000);
    assert!(added.constants_added.len() < 50_000 && !diff.is_complete);

    // Changed jumps count too: 50,001 that differ, in one function that aligns fully.
    let words = |distance| {
        let mut chunk = parse("local a = b");
        let word = chunk.main_proto.instructions[0].clone();
        chunk.main_proto.instructions = vec![word; 50_004];
        for pc in 0..50_004 {
            let word = match pc {
                0..=50_000 => jump(22, 0, 50_001 - pc as i32 + distance),
                50_003 => abc(30, 0, 1, 0),
                _ => abc(0, 0, 0, 0),
            };
            set_word(&mut chunk.main_proto, pc, word);
        }
        chunk
    };
    let diff = align_chunks(&words(0), &words(-1)).unwrap();
    let root = &diff.functions[0];
    assert!(root.alignment_complete && !diff.is_complete);
    assert_eq!(root.jump_changes.len(), 50_000);
    assert_eq!(root.omitted.as_ref().unwrap().jump_changes, 1);

    // Every pair of these functions is equally similar.
    let functions = "function() end,".repeat(4_000);
    let old = parse(&format!("return {{{functions}}}"));
    let mut new = old.clone();
    for child in &mut new.main_proto.protos {
        child.maxstacksize += 1;
    }
    let diff = align_chunks(&old, &new).unwrap();
    assert!(!diff.is_complete);
    assert_eq!((diff.summary.removed, diff.summary.added), (4_000, 4_000));
}

/// Two instructions that create the same child, against two that create equal children.
#[test]
fn how_many_equal_functions_exist_is_compared() {
    let two = parse("x(function() end, function() end)");
    let closures = |chunk: &Chunk| -> Vec<usize> {
        let words = chunk.main_proto.instructions.iter().enumerate();
        words
            .filter(|(_, i)| i.raw_word & 0x3f == 36)
            .map(|(pc, _)| pc)
            .collect()
    };
    let sites = closures(&two);
    assert_eq!(sites.len(), 2);
    let mut shared = two.clone();
    shared.main_proto.instructions[sites[1]].raw_word &= 0x3fff;
    let mut one = shared.clone();
    one.main_proto.protos.truncate(1);
    for (old, new) in [(&two, &shared), (&shared, &two), (&two, &one), (&one, &two)] {
        let diff = align_chunks(old, new).unwrap();
        assert!(!diff.is_identical);
        assert_eq!(diff.functions[0].status, FunctionStatus::Changed);
        assert_eq!(diff.functions[0].instruction_hunks.len(), 1);
    }
    assert!(align_chunks(&shared, &shared).unwrap().is_identical);
}

#[test]
fn editing_one_of_two_equal_functions_changes_only_that_one() {
    let one = "function() return 1 end";
    let two = "function() return 2 end";
    let old = format!("x({one}, {one})");
    for (new, edited) in [
        (format!("x({two}, {one})"), "proto:0/0"),
        (format!("x({one}, {two})"), "proto:0/1"),
    ] {
        let diff = compare(&old, &new);
        let [only] = &diff.functions[..] else {
            panic!("{:?}", diff.functions)
        };
        assert_eq!(only.old.as_ref().unwrap().id.to_string(), edited);
        assert_eq!(only.new.as_ref().unwrap().id.to_string(), edited);
        assert_eq!(diff.summary.unchanged, 2);
    }
}

#[test]
fn a_moved_function_is_not_taken_by_a_similar_neighbor() {
    use FunctionStatus::{Added, Changed, Moved};
    // `g` moved into `f`, and an unrelated but similar `k` took its place.
    let old = "function f() return 0 end function g() return 1 end";
    let new = "function f() function g() return 1 end return 0 end function k() return 2 end";
    let find = |diff: &AlignedDiff, name: &str| {
        let all = outline(diff).into_iter();
        let mut named = all.filter(|(_, _, _, new)| new == name);
        let first = named.next().expect(name);
        assert!(named.next().is_none());
        (first.0, first.2)
    };
    let diff = compare(old, new);
    assert_eq!(find(&diff, "g"), (Moved, "g".into()));
    assert_eq!(find(&diff, "k"), (Added, "absent".into()));
    assert_eq!(find(&diff, "f"), (Changed, "f".into()));

    // Two equal bodies arrive. The one that kept its name is the one that moved.
    let body = "() return p.q.r end";
    let old = format!("function g{body} function f() end");
    let new = format!("function f() function h{body} function g{body} end");
    let diff = compare(&old, &new);
    assert_eq!(find(&diff, "g"), (Moved, "g".into()));
    assert_eq!(find(&diff, "h"), (Added, "absent".into()));
}

#[test]
fn similarity_counts_nested_functions_and_includes_one_half() {
    let score = |old: &str, new: &str| {
        let diff = compare(old, new);
        let mut found = diff.functions.iter().filter_map(|f| f.similarity);
        found.next()
    };
    // One of one and one of three instructions: 2 * 1 / 4.
    assert_eq!(
        score("return function() end", "return function() return 1 end"),
        Some(0.5)
    );
    // Four instructions each with three in common, and the same nested function.
    let nested = |k: u32| format!("return function() x({k}, function() return y end) end");
    let flat = |k: u32| format!("return function() x({k}, y) end");
    assert_eq!(score(&nested(1), &nested(2)), Some(0.833));
    assert_eq!(score(&flat(1), &flat(2)), Some(0.8));
    // The closer of two candidates wins, wherever it stands.
    let old = "x(function() p(1) q(2) r(3) end)";
    let far = "function() p(1) s(4) t(5) end";
    let near = "function() p(1) q(2) r(4) end";
    for (new, id) in [
        (format!("x({far}, {near})"), "proto:0/1"),
        (format!("x({near}, {far})"), "proto:0/0"),
    ] {
        let diff = compare(old, &new);
        let mut pairs = diff.functions.iter().filter(|f| f.similarity.is_some());
        assert_eq!(
            pairs.next().unwrap().new.as_ref().unwrap().id.to_string(),
            id
        );
    }
}

#[test]
fn a_changed_skip_is_reported_with_the_jumps() {
    // LOADBOOL with C set skips the next instruction, whatever that now is.
    let tail = [abc(0, 0, 1, 0), abc(30, 0, 1, 0)];
    let old = with_words(&[&[abc(2, 0, 0, 1), abc(2, 0, 1, 0)][..], &tail].concat());
    let inserted = [abc(2, 0, 0, 1), abc(10, 0, 0, 0), abc(2, 0, 1, 0)];
    let new = with_words(&[&inserted[..], &tail].concat());
    let diff = align_chunks(&old, &new).unwrap();
    let [change] = &diff.functions[0].jump_changes[..] else {
        panic!("{:?}", diff.functions)
    };
    assert_eq!((change.old_target, change.new_target), (2, 2));
}

/// A main function that creates these children in this order. Each child loads one number.
fn closures(children: &[f64], sites: &[usize]) -> Chunk {
    let functions = "function() return 1 end,".repeat(children.len());
    let mut chunk = parse(&format!("return {{{functions}}}"));
    let main = &mut chunk.main_proto;
    for (child, value) in main.protos.iter_mut().zip(children) {
        child.constants[0].value = ConstantValue::Float {
            val: *value,
            raw_hex: hex::encode(value.to_le_bytes()),
            is_nan: false,
            is_inf: false,
        };
    }
    let word = main.instructions[0].clone();
    main.instructions = vec![word; sites.len() + 1];
    for (pc, child) in sites.iter().enumerate() {
        set_word(main, pc, 36 | (*child as u32) << 14);
    }
    set_word(main, sites.len(), abc(30, 0, 1, 0));
    let (_, findings) = luad_dialect_lua51::validate_chunk_lua51(&chunk);
    assert!(findings.is_empty(), "{findings:?}");
    chunk
}

#[test]
fn the_most_shared_creating_instructions_decide_between_equal_functions() {
    for repeats in [3, 1_001] {
        let sites = |second: usize| [&[0, second][..], &vec![1; repeats]].concat();
        let old = closures(&[1.0, 1.0], &sites(1));
        let new = closures(&[2.0, 1.0], &sites(0));
        for (a, b) in [(&old, &new), (&new, &old)] {
            let diff = align_chunks(a, b).unwrap();
            assert!(diff.is_complete);
            let [root, child] = &diff.functions[..] else {
                panic!("{:?}", diff.summary)
            };
            let [hunk] = &root.instruction_hunks[..] else {
                panic!()
            };
            assert_eq!((hunk.removed.len(), hunk.added.len()), (1, 1));
            assert_eq!((hunk.removed[0].pc, hunk.added[0].pc), (1, 1));
            for side in [&child.old, &child.new] {
                assert_eq!(side.as_ref().unwrap().id.to_string(), "proto:0/0");
            }
        }
    }
}

/// `(status, old name, new name)` for every function except the main one.
fn moves(old: &str, new: &str) -> Vec<(FunctionStatus, String, String)> {
    let rows = outline(&compare(old, new)).into_iter();
    let nested = rows.filter(|row| row.1 != Some(MatchBasis::Root));
    nested
        .map(|(status, _, old, new)| (status, old, new))
        .collect()
}

#[test]
fn exact_copies_are_paired_before_similar_functions() {
    use FunctionStatus::{Added, Changed, Moved, Removed};
    let row = |status, old: &str, new: &str| (status, old.to_string(), new.to_string());
    let (old, new) = (
        "function g() return 1 end",
        "function f() function h() return 1 end return 1 end",
    );
    assert_eq!(
        moves(old, new),
        [row(Added, "absent", "f"), row(Moved, "g", "h")]
    );
    assert_eq!(
        moves(new, old),
        [row(Moved, "h", "g"), row(Removed, "f", "absent")]
    );
    // Two copies and one place to go. The other copy is free to match `k`.
    let (old, new) = (
        "function g() return 1 end function g() return 1 end",
        "function f() function g() return 1 end return 1 end function k() return 2 end",
    );
    let found = moves(old, new);
    assert!(found.contains(&row(Moved, "g", "g")), "{found:?}");
    assert_eq!(found.iter().filter(|r| r.0 == Changed).count(), 1);
    let found = moves(new, old);
    assert!(found.contains(&row(Moved, "g", "g")), "{found:?}");
    // Every copy that can keep its name does.
    let (g, h) = ("function g() return 1 end", "function h() return 1 end");
    let new = format!("function f() {g} {h} end");
    for old in [format!("{g} {g} {h}"), format!("{h} {g} {g}")] {
        assert_eq!(
            moves(&old, &new),
            [
                row(Added, "absent", "f"),
                row(Moved, "g", "g"),
                row(Moved, "h", "h"),
                row(Removed, "g", "absent"),
            ]
        );
    }
    // Also when the copy with that name belongs to another parent.
    let parents = |a: &str, b: &str| format!("function A() {a} end function B() {b} end");
    let old = parents(g, h);
    let new = parents("function k() return 2 end", "function j() return 3 end") + " " + g;
    for swap in [false, true] {
        let old = if swap { parents(h, g) } else { old.clone() };
        let found = moves(&old, &new);
        assert!(found.contains(&row(Moved, "g", "g")), "{found:?}");
        assert!(found.iter().any(|r| r.0 == Changed && r.1 == "h"));
    }
}

/// Number the children of every function differently without changing what it means.
fn renumber(proto: &mut Prototype, random: &mut impl FnMut(usize) -> usize) {
    let mut order: Vec<usize> = (0..proto.protos.len()).collect();
    for at in (1..order.len()).rev() {
        order.swap(at, random(at + 1));
    }
    let old = std::mem::take(&mut proto.protos);
    proto.protos = order.iter().map(|&child| old[child].clone()).collect();
    for word in &mut proto.instructions {
        if word.raw_word & 0x3f == 36 {
            let child = (word.raw_word >> 14) as usize;
            let new = order.iter().position(|&old| old == child).unwrap();
            word.raw_word = word.raw_word & 0x3fff | (new as u32) << 14;
        }
    }
    let children = proto.protos.iter_mut();
    children.for_each(|child| renumber(child, random));
}

/// Give some functions children that no instruction creates.
fn add_unused(proto: &mut Prototype, spare: &[Prototype], random: &mut impl FnMut(usize) -> usize) {
    for child in &mut proto.protos {
        add_unused(child, spare, random);
    }
    if random(3) == 0 {
        for _ in 0..random(4) {
            proto.protos.push(spare[random(spare.len())].clone());
        }
    }
}

/// Everything reported about each function except IDs and offsets, which follow numbering.
fn without_places(diff: &AlignedDiff) -> Vec<String> {
    fn strip(value: &mut serde_json::Value) {
        match value {
            serde_json::Value::Object(fields) => {
                fields.retain(|key, _| key != "id" && key != "byte_offset");
                if let Some(serde_json::Value::String(text)) = fields.get_mut("text") {
                    // `CLOSURE R0 0/2` names the child it creates.
                    if text.starts_with("CLOSURE") {
                        text.truncate(text.rfind(' ').unwrap());
                    }
                }
                fields.values_mut().for_each(strip);
            }
            serde_json::Value::Array(items) => items.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let rows = diff.functions.iter().map(|function| {
        let mut row = serde_json::to_value(function).unwrap();
        strip(&mut row);
        row.to_string()
    });
    let mut rows: Vec<String> = rows.collect();
    rows.sort();
    rows
}

/// Content of a function and everything nested in it, whatever its children's numbers.
fn signature(proto: &Prototype) -> String {
    let children: Vec<String> = proto.protos.iter().map(signature).collect();
    let mut uses = Vec::new();
    let mut out = format!(
        "({} {} {:?}",
        proto.numparams, proto.maxstacksize, proto.is_vararg
    );
    for constant in &proto.constants {
        out += &format!(" {:?}", constant.value);
    }
    for word in &proto.instructions {
        if word.raw_word & 0x3f == 36 {
            let child = (word.raw_word >> 14) as usize;
            let first = uses.iter().position(|&used| used == child);
            let first = first.unwrap_or_else(|| {
                uses.push(child);
                uses.len() - 1
            });
            out += &format!(" {:x}#{first}{}", word.raw_word & 0x3fff, children[child]);
        } else {
            out += &format!(" {:x}", word.raw_word);
        }
    }
    let unused = (0..children.len()).filter(|child| !uses.contains(child));
    let mut unused: Vec<&String> = unused.map(|child| &children[child]).collect();
    unused.sort();
    format!("{out} | {unused:?})")
}

fn signatures(proto: &Prototype, out: &mut HashMap<String, String>) {
    out.insert(proto.id.to_string(), signature(proto));
    proto.protos.iter().for_each(|child| signatures(child, out));
}

/// Set the IDs that a parser would have given.
fn number(proto: &mut Prototype, path: ProtoPath) {
    for (at, child) in proto.protos.iter_mut().enumerate() {
        number(child, path.child(at));
    }
    proto.id = StableId::proto(path);
}

/// Which parent is compared first, and which unused function is read first, both decide who
/// gets a shared match. Neither may depend on numbering.
#[test]
fn numbering_never_decides_between_matches() {
    let old = parse(
        "function A() function g() return 1 end end function B() function h() return 3 end end",
    );
    let new = parse(
        "function A() function k() return 2 end end function B() function h() return 1 end end",
    );
    let mut swapped = new.clone();
    let mut reverse = |below: usize| below.saturating_sub(2);
    renumber(&mut swapped.main_proto, &mut reverse);
    assert_ne!(
        new.main_proto.instructions[0].raw_word,
        swapped.main_proto.instructions[0].raw_word
    );
    let (a, b) = (
        align_chunks(&old, &new).unwrap(),
        align_chunks(&old, &swapped).unwrap(),
    );
    assert_eq!(a.summary, b.summary);
    assert_eq!(without_places(&a), without_places(&b));

    let unused = |bodies: &[&str]| {
        let mut chunk = parse("");
        for body in bodies {
            let function = parse(&format!("function f() {body} end"));
            chunk
                .main_proto
                .protos
                .push(function.main_proto.protos[0].clone());
        }
        chunk
    };
    // Nothing creates these, so there is no order or name to match similar ones by.
    let old = unused(&["a() b() c()", "return 1"]);
    let bodies = ["a() c() b()", "return 1", "c() b() a()"];
    let new = unused(&bodies);
    let report = align_chunks(&old, &new).unwrap();
    assert_eq!((report.summary.added, report.summary.removed), (2, 1));
    // Neither their numbers, nor unused instruction bits, nor the order of their constants
    // changes the report.
    let mut bits = new.clone();
    let returns = &mut bits.main_proto.protos[0].instructions;
    returns.last_mut().unwrap().raw_word |= 1 << 14;
    let mut pool = new.clone();
    let function = &mut pool.main_proto.protos[2];
    function.constants.reverse();
    let last = function.constants.len() as u32 - 1;
    for word in &mut function.instructions {
        if word.raw_word & 0x3f == 5 {
            word.raw_word = word.raw_word & 0x3fff | (last - (word.raw_word >> 14)) << 14;
        }
    }
    for other in [&unused(&[bodies[2], bodies[0], bodies[1]]), &bits, &pool] {
        assert!(align_chunks(&new, other).unwrap().is_identical);
        let found = align_chunks(&old, other).unwrap();
        assert_eq!(found.summary, report.summary);
        assert!(found.is_complete);
    }
    // Equal functions on different lines. Which one is new depends on the lines alone.
    let old = unused(&["return 1"]);
    let mut new = unused(&["return 1", "return 1"]);
    new.main_proto.protos[0].line_defined = 20;
    new.main_proto.protos[1].line_defined = 10;
    let (a, mut swapped) = (align_chunks(&old, &new).unwrap(), new);
    swapped.main_proto.protos.reverse();
    let b = align_chunks(&old, &swapped).unwrap();
    assert_eq!(a.summary.added, 1);
    assert_eq!(without_places(&a), without_places(&b));
}

/// Every `CLOSURE` in the report names the child its instruction word selects.
fn check_closure_targets(diff: &AlignedDiff, old: &Chunk, new: &Chunk) {
    fn find<'a>(proto: &'a Prototype, id: &StableId) -> Option<&'a Prototype> {
        let mut children = proto.protos.iter();
        (proto.id == *id)
            .then_some(proto)
            .or_else(|| children.find_map(|child| find(child, id)))
    }
    for function in &diff.functions {
        let (Some(a), Some(b)) = (&function.old, &function.new) else {
            continue;
        };
        let a = find(&old.main_proto, &a.id).unwrap();
        let b = find(&new.main_proto, &b.id).unwrap();
        for hunk in &function.instruction_hunks {
            for (proto, side) in [(a, &hunk.removed), (b, &hunk.added)] {
                for entry in side.iter().filter(|e| e.text.starts_with("CLOSURE")) {
                    let child = (proto.instructions[entry.pc].raw_word >> 14) as usize;
                    let target = proto.protos[child].id.to_string();
                    let printed = entry.text.rsplit(' ').next().unwrap();
                    assert_eq!(target, format!("proto:{printed}"));
                }
            }
        }
    }
}

/// Function numbering is not compared, so it must not change what is reported either. Few
/// bodies and names make most functions here duplicates of others.
#[test]
fn numbering_never_changes_the_report() {
    let mut seed = 1u64;
    let mut random = move |below: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        (seed >> 33) as usize % below
    };
    fn functions(depth: usize, random: &mut impl FnMut(usize) -> usize) -> String {
        let one = |random: &mut _| {
            let random: &mut dyn FnMut(usize) -> usize = random;
            let name = ["f", "g", "h"][random(3)];
            let body = ["", "return 1", "return 2", "return x(1, 2)"][random(4)];
            (name, body)
        };
        let count = random(5);
        let mut out = String::new();
        for _ in 0..count {
            let (name, body) = one(random);
            let nested = if depth < 2 && random(3) == 0 {
                functions(depth + 1, random)
            } else {
                String::new()
            };
            out += &format!("function {name}() {nested} {body} end ");
        }
        out
    }
    let spare = parse(
        "function a() return 1 end function b() x() y() z() end function c() z() x() y() end
         function d() function f() return 1 end end function e() y() z() x() end",
    );
    let spare = spare.main_proto.protos;
    for case in 0..400 {
        let mut old = parse(&functions(0, &mut random));
        let mut new = parse(&functions(0, &mut random));
        if case % 2 == 0 {
            add_unused(&mut old.main_proto, &spare, &mut random);
            add_unused(&mut new.main_proto, &spare, &mut random);
            number(&mut old.main_proto, ProtoPath::root());
            number(&mut new.main_proto, ProtoPath::root());
        }
        let expected = align_chunks(&old, &new).unwrap();
        let (mut old2, mut new2) = (old.clone(), new.clone());
        renumber(&mut old2.main_proto, &mut random);
        renumber(&mut new2.main_proto, &mut random);
        assert!(align_chunks(&old, &old2).unwrap().is_identical, "{case}");
        for (a, b) in [(&old, &new2), (&old2, &new), (&old2, &new2)] {
            let found = align_chunks(a, b).unwrap();
            assert_eq!(without_places(&expected), without_places(&found), "{case}");
            assert_eq!(expected.summary, found.summary, "{case}");
            assert_eq!(expected.is_complete, found.is_complete, "{case}");
        }
        check_closure_targets(&expected, &old, &new);
        // A function reported as removed has no copy among the added ones.
        let (mut olds, mut news) = (HashMap::new(), HashMap::new());
        signatures(&old.main_proto, &mut olds);
        signatures(&new.main_proto, &mut news);
        let one_sided = expected.functions.iter();
        let one_sided = one_sided.filter(|f| f.old.is_none() || f.new.is_none());
        let (mut removed, mut added) = (HashSet::new(), HashSet::new());
        for function in one_sided {
            if let Some(f) = &function.old {
                removed.insert(&olds[&f.id.to_string()]);
            }
            if let Some(f) = &function.new {
                added.insert(&news[&f.id.to_string()]);
            }
        }
        assert!(removed.is_disjoint(&added), "{case}");
    }
}
