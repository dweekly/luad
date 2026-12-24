//! How cross-references read a Lua 5.4 capture's register flag.

use luad_core::id::StableId;
use luad_core::reader::SafeReader;

#[test]
fn any_nonzero_capture_flag_means_a_register() {
    // Lua tests the byte for zero, so 2 captures a register just as 1 does.
    let source = "local a, b; return function() return b end";
    let bytes = luad_oracle::compile_source_lua54(source, true).expect("compile");
    let mut reader = SafeReader::new(&bytes);
    let mut chunk = luad_dialect_lua54::decode_chunk_lua54(&mut reader).expect("decode");
    let captured = &mut chunk.main_proto.protos[0].upvalues[0];
    assert_eq!((captured.instack, captured.idx), (1, 1));
    captured.instack = 2;
    let index = luad_analysis::xrefs::XrefIndex::build(&chunk);
    let register = StableId::local(chunk.main_proto.path.clone(), 1);
    assert!(index.entries.iter().any(|entry| entry.source == register));
}
