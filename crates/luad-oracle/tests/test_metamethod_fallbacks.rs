//! Metamethods that an instruction calls when it can't use its operands directly.

use luad_core::ir::SemanticInstruction;
use luad_core::reader::SafeReader;

fn lua51(source: &str) -> Vec<SemanticInstruction> {
    let bytes = luad_oracle::compile_source_lua51(source, true).expect("official compile");
    let mut reader = SafeReader::new(&bytes);
    let chunk = luad_dialect_lua51::decode_chunk_lua51(&mut reader).expect("decode");
    luad_dialect_lua51::lift_proto_lua51(&chunk.main_proto)
}

fn lua54(source: &str) -> Vec<SemanticInstruction> {
    let bytes = luad_oracle::compile_source_lua54(source, true).expect("official compile");
    let mut reader = SafeReader::new(&bytes);
    let chunk = luad_dialect_lua54::decode_chunk_lua54(&mut reader).expect("decode");
    luad_dialect_lua54::lift_proto_lua54(&chunk.main_proto)
}

fn find<'a>(all: &'a [SemanticInstruction], mnemonic: &str) -> &'a SemanticInstruction {
    let found = all.iter().find(|i| i.mnemonic == mnemonic);
    found.unwrap_or_else(|| panic!("no {mnemonic}"))
}

#[test]
fn lua51_operators_name_their_metamethods() {
    let cases: [(&str, &str, &[&str]); 17] = [
        ("local a, b; return a == b", "EQ", &["__eq"]),
        ("local a, b; return a < b", "LT", &["__lt"]),
        ("local a, b; return a <= b", "LE", &["__le", "__lt"]),
        // `debug.setmetatable` can give booleans and nil an order, but not another equality.
        ("local a; return a < true", "LT", &["__lt"]),
        ("local a; return nil <= a", "LE", &["__le", "__lt"]),
        ("return true < false", "LT", &["__lt"]),
        // Values of different types raise an error at once.
        ("return nil < true", "LT", &[]),
        ("return false <= nil", "LE", &[]),
        ("local a; return a == true", "EQ", &[]),
        // The VM compares numbers and strings itself.
        ("local a; return a == 1", "EQ", &[]),
        ("local a; return a < 1", "LT", &[]),
        ("local a; return a <= 'x'", "LE", &[]),
        ("local a; return -a", "UNM", &["__unm"]),
        ("local a; return #a", "LEN", &["__len"]),
        ("local a; return not a", "NOT", &[]),
        ("local a; for k in a do end", "TFORLOOP", &["__call"]),
        ("local a; return a + 1", "ADD", &["__add"]),
    ];
    for (source, mnemonic, expected) in cases {
        let all = lua51(source);
        assert_eq!(
            find(&all, mnemonic).metamethod_fallbacks,
            expected,
            "{source}"
        );
    }
}

#[test]
fn lua54_comparisons_name_their_metamethods() {
    let cases: [(&str, &str, &[&str], &str); 7] = [
        ("local a; return a < 5", "LTI", &["__lt"], "(R(0) < 5)"),
        (
            "local a; return a <= 5",
            "LEI",
            &["__le", "__lt"],
            "(R(0) <= 5)",
        ),
        ("local a; return a > 5", "GTI", &["__lt"], "(R(0) > 5)"),
        (
            "local a; return a >= 5",
            "GEI",
            &["__le", "__lt"],
            "(R(0) >= 5)",
        ),
        (
            "local a, b; return a <= b",
            "LE",
            &["__le", "__lt"],
            "(R(0) <= R(1))",
        ),
        ("local a; return a == 5", "EQI", &[], "(R(0) == 5)"),
        // `__lt` receives 5.0 here, not 5.
        ("local a; return a < 5.0", "LTI", &["__lt"], "(R(0) < 5.0)"),
    ];
    for (source, mnemonic, expected, condition) in cases {
        let all = lua54(source);
        let found = find(&all, mnemonic);
        assert_eq!(found.metamethod_fallbacks, expected, "{source}");
        let text = &found.explanation;
        assert!(text.contains(condition), "{source}: {text}");
    }
}
