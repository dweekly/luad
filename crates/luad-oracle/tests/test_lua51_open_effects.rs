//! Reads and writes of Lua 5.1 instructions whose number of values is open.

use luad_core::ir::EffectTarget;
use luad_core::reader::SafeReader;
use luad_dialect_lua51::lift_proto_lua51;

/// Reads and writes of the first `mnemonic` in the main function of `source`.
fn effects(source: &str, mnemonic: &str) -> (Vec<EffectTarget>, Vec<EffectTarget>) {
    let bytes = luad_oracle::compile_source_lua51(source, true).expect("official compile");
    let mut reader = SafeReader::new(&bytes);
    let chunk = luad_dialect_lua51::decode_chunk_lua51(&mut reader).expect("decode");
    let instructions = lift_proto_lua51(&chunk.main_proto);
    let found = instructions.iter().find(|i| i.mnemonic == mnemonic);
    let found = found.unwrap_or_else(|| panic!("{source} has no {mnemonic}"));
    (found.reads.clone(), found.writes.clone())
}

#[test]
fn open_counts_reach_to_the_top_of_the_stack() {
    let one = |index| EffectTarget::Register { index };
    let to_top = |start| EffectTarget::RegisterRangeToTop { start };
    let range = |start, end| EffectTarget::RegisterRange { start, end };
    let cases = [
        // Without an open count: the registers are known.
        ("f(1, 2)", "CALL", vec![one(0), range(1, 2)], vec![]),
        ("local a, b = ...", "VARARG", vec![], vec![range(0, 1)]),
        (
            "local t = {1, 2}",
            "SETLIST",
            vec![one(0), range(1, 2)],
            vec![],
        ),
        // With one: `f` takes, returns or stores everything from a register on.
        ("f(...)", "CALL", vec![one(0), to_top(1)], vec![]),
        ("f(...)", "VARARG", vec![], vec![to_top(1)]),
        ("return f(...)", "TAILCALL", vec![one(0), to_top(1)], vec![]),
        ("return ...", "RETURN", vec![to_top(0)], vec![]),
        ("local t = {f()}", "CALL", vec![one(1)], vec![to_top(1)]),
        (
            "local t = {f()}",
            "SETLIST",
            vec![one(0), to_top(1)],
            vec![],
        ),
        // The loop's own variable, R2, takes the first result.
        (
            "for k, v in f do end",
            "TFORLOOP",
            vec![range(0, 2)],
            vec![range(2, 4)],
        ),
    ];
    for (source, mnemonic, reads, writes) in cases {
        assert_eq!(
            effects(source, mnemonic),
            (reads, writes),
            "{source}: {mnemonic}"
        );
    }
}
