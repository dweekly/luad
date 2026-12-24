//! Reads and writes of Lua 5.1 instructions, checked against `lvm.c`.

#[path = "common/effects.rs"]
mod effects;

use effects::show;
use luad_dialect_lua51::lift_proto_lua51;
use luad_oracle::compile_and_parse_lua51;

#[test]
fn instruction_reads_and_writes_follow_the_virtual_machine() {
    // (source, mnemonic, reads, writes). Locals occupy registers in declaration order.
    let cases = [
        ("return g", "GETGLOBAL", "K0", "R0"),
        ("local a, b; a[b] = 'v'", "SETTABLE", "K0 R0 R1", ""),
        ("local a, b; return a < b", "LT", "R0 R1", ""),
        ("local a, b = ...", "VARARG", "", "R0 R1"),
        ("return ...", "VARARG", "", "R0-top"),
        ("return ...", "RETURN", "R0-top", ""),
        ("local a, b = f(1, 2)", "CALL", "R0 R1 R2", "R0 R1"),
        ("local a; a(...)", "CALL", "R1 R2-top", ""),
        ("return (f()), f()", "CALL", "R0", "R0"),
        ("return {f()}", "CALL", "R1", "R1-top"),
        ("local a, b; return a(b)", "TAILCALL", "R2 R3", ""),
        ("local a; return a(...)", "TAILCALL", "R1 R2-top", ""),
        ("return {1, 2}", "SETLIST", "R0 R1 R2", ""),
        ("return {...}", "SETLIST", "R0 R1-top", ""),
        ("for i = 1, 2 do end", "FORPREP", "R0 R1 R2", "R0"),
        ("for i = 1, 2 do end", "FORLOOP", "R0 R1 R2", "R0 R3"),
        // The first result also becomes the control variable at A+2.
        ("for a, b in f do end", "TFORLOOP", "R0 R1 R2", "R2 R3 R4"),
    ];
    for (source, mnemonic, reads, writes) in cases {
        let chunk = compile_and_parse_lua51(source, false).expect("official Lua 5.1 compile");
        let instructions = lift_proto_lua51(&chunk.main_proto);
        let inst = instructions
            .iter()
            .find(|i| i.mnemonic == mnemonic)
            .unwrap_or_else(|| panic!("{source}: no {mnemonic}"));
        assert_eq!(show(&inst.reads), reads, "{source}: {mnemonic} reads");
        assert_eq!(show(&inst.writes), writes, "{source}: {mnemonic} writes");
    }
}
