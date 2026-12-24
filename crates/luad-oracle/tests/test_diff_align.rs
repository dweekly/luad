//! Function-aligned comparison, checked against source changes and the disassembler.

use std::process::{Command, Output};

use luad_analysis::{align_chunks, AlignedDiff, FunctionStatus, MatchBasis};
use luad_core::disasm::DisassembledPrototype;
use luad_core::model::{Chunk, Prototype};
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
    assert!(only(&old, &new).contains(&Moved));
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
fn meaning(proto: &DisassembledPrototype) -> Vec<(String, Vec<String>)> {
    let own = proto.instructions.iter().map(|i| {
        let operands = i.operands.iter().map(|o| format!("{o:?}")).collect();
        (i.mnemonic.clone(), operands)
    });
    own.chain(proto.child_protos.iter().flat_map(meaning))
        .collect()
}

/// Flip every operand bit of every instruction. A flip must be reported exactly when it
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
    let base_meaning = meaning(&disassemble_proto_lua51(&base.main_proto));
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
                let differs = meaning(&disassemble_proto_lua51(&edited.main_proto)) != base_meaning;
                let diff = align_chunks(&base, &edited).unwrap();
                assert_eq!(!diff.is_identical, differs, "{path:?} pc {pc} bit {bit}");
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
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 20, "{checked}");
    let text = String::from_utf8(run(&["diff", "--align", old, new]).stdout).unwrap();
    assert!(text.lines().count() < 100, "{text}");
    assert!(text.contains("removed .__newindex proto:0/5"), "{text}");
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
