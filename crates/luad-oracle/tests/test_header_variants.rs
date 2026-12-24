//! Lua layouts that differ from the default 64-bit build.

use luad_core::dialect::SelectionMode;
use luad_core::model::{Chunk, Prototype};
use luad_core::reader::SafeReader;
use luad_core::{ConstantValue, Diagnostic, Verdict};
use luad_dialect_lua51::decode_chunk_lua51;
use luad_dialect_lua52::decode_chunk_lua52;
use luad_dialect_lua53::decode_chunk_lua53;
use luad_dialect_lua54::decode_chunk_lua54;
use luad_dialect_lua55::decode_chunk_lua55;

type Decode = fn(&mut SafeReader) -> Result<Chunk, Diagnostic>;

/// (fixture directory, decoder, offset of `LUAC_INT`, error code for a bad check value)
const VERSIONS: [(&str, Decode, usize, &str); 2] = [
    ("lua53", decode_chunk_lua53, 17, "L53-HEADER-010"),
    ("lua54", decode_chunk_lua54, 15, "L54-HEADER-008"),
];
const FIXTURES: [&str; 5] = ["hello", "closures", "control_flow", "numerics", "tables"];

fn fixture(directory: &str, name: &str) -> Vec<u8> {
    let path = format!("tests/fixtures/precompiled/{directory}/{name}.luac");
    std::fs::read(luad_oracle::find_workspace_root().join(path)).expect("read fixture")
}

/// What OpenWrt's `archindependent-bytecode` patch writes: `order` in place of 16 bytes, and
/// on 5.3 string lengths declared as `unsigned int`.
fn with_byte_order(stock: &[u8], check_values: usize, order: u8) -> Vec<u8> {
    let mut patched = [
        &stock[..check_values],
        &[order],
        &stock[check_values + 16..],
    ]
    .concat();
    if patched[4] == 0x53 {
        patched[13] = 4;
    }
    patched
}

/// Everything a prototype says, apart from where its bytes were.
fn content(proto: &Prototype) -> String {
    let words: Vec<u32> = proto.instructions.iter().map(|i| i.raw_word).collect();
    let constants: Vec<_> = proto.constants.iter().map(|c| &c.value).collect();
    let locals: Vec<_> = proto
        .loc_vars
        .iter()
        .map(|l| (&l.name, l.startpc, l.endpc))
        .collect();
    let children: Vec<String> = proto.protos.iter().map(content).collect();
    format!(
        "{:?} {words:x?} {constants:?} {locals:?} {:?} {:?} {children:?}",
        proto.source_name, proto.line_info, proto.upvalue_names
    )
}

#[test]
fn a_byte_order_byte_replaces_the_check_values() {
    for (directory, decode, check_values, _) in VERSIONS {
        for name in FIXTURES {
            let stock = fixture(directory, name);
            let patched = with_byte_order(&stock, check_values, 0);
            let expected = decode(&mut SafeReader::new(&stock)).expect("stock chunk");
            let chunk = decode(&mut SafeReader::new(&patched)).expect("patched chunk");
            assert_eq!(content(&chunk.main_proto), content(&expected.main_proto));
            assert_eq!(chunk.verdict, Verdict::ValidForParser);
            assert_eq!(chunk.trailing_bytes, None, "{directory}/{name}");
            assert_eq!(
                chunk.header.source.byte_length,
                check_values + 1,
                "{directory}/{name}"
            );
            let layout = chunk.interpretation.unwrap().validated_layout.unwrap();
            assert!(layout.ends_with("endian=1,byte_order_byte=0"), "{layout}");
        }
    }
}

#[test]
fn other_byte_orders_are_refused() {
    for (directory, decode, check_values, code) in VERSIONS {
        for order in [1, 2, 0xff] {
            let bytes = with_byte_order(&fixture(directory, "hello"), check_values, order);
            let error = decode(&mut SafeReader::new(&bytes)).unwrap_err();
            assert_eq!(error.code, code, "{directory} order {order}");
        }
    }
}

/// The fixtures come from official Lua 5.3.6 built with `-DLUA_32BITS`, which EdgeTX uses.
#[test]
fn four_byte_numbers_keep_their_values_and_bytes() {
    let bytes = fixture("lua53_32bit", "numerics");
    let chunk = decode_chunk_lua53(&mut SafeReader::new(&bytes)).expect("32-bit chunk");
    assert_eq!(chunk.verdict, Verdict::ValidForParser);
    assert_eq!(chunk.trailing_bytes, None);
    let layout = chunk.interpretation.unwrap().validated_layout.unwrap();
    assert!(layout.contains("lua_int=4,num=4"), "{layout}");

    let source = [
        -9_223_372_036_854_775_808_f32,
        9_223_372_036_854_775_807_f32,
        std::f32::consts::PI,
        1.2345e-12,
    ];
    for value in source {
        let found = chunk.main_proto.constants.iter().any(|c| {
            matches!(&c.value, ConstantValue::Float { val, raw_hex, .. }
                if *val == f64::from(value) && *raw_hex == hex::encode(value.to_le_bytes()))
        });
        assert!(found, "{value}: {:?}", chunk.main_proto.constants);
    }
    let zero = chunk.main_proto.constants.iter().any(
        |c| matches!(&c.value, ConstantValue::Integer { val: 0, raw_hex } if raw_hex == "00000000"),
    );
    assert!(zero, "{:?}", chunk.main_proto.constants);
}

/// Instructions don't depend on number widths, so both builds emit the same ones.
#[test]
fn a_32_bit_build_has_the_same_instructions() {
    fn words(proto: &Prototype) -> Vec<Vec<u32>> {
        let own = proto.instructions.iter().map(|i| i.raw_word).collect();
        let children = proto.protos.iter().flat_map(words);
        std::iter::once(own).chain(children).collect()
    }
    let [narrow, wide] = [("lua53_32bit", "control_flow"), ("lua53", "control_flow")]
        .map(|(directory, name)| fixture(directory, name))
        .map(|bytes| decode_chunk_lua53(&mut SafeReader::new(&bytes)).unwrap());
    assert_eq!(words(&narrow.main_proto), words(&wide.main_proto));
}

/// EdgeTX's desktop compiler writes 8-byte lengths under a 4-byte `size_t`. The header is
/// taken at its word, so the file doesn't read.
#[test]
fn a_long_string_length_has_the_declared_width() {
    let mut bytes = fixture("lua53_32bit", "long_string");
    assert_eq!(bytes[13], 8);
    decode_chunk_lua53(&mut SafeReader::new(&bytes)).expect("consistent chunk");
    bytes[13] = 4;
    assert!(decode_chunk_lua53(&mut SafeReader::new(&bytes)).is_err());
}

/// Damage that leaves a 0 where a byte-order byte would be, and lengths that then add up.
#[test]
fn a_damaged_stock_header_is_not_taken_for_a_byte_order_header() {
    for declared_size_t in [8, 4] {
        let mut bytes = fixture("lua53", "hello_stripped");
        bytes[13] = declared_size_t;
        (bytes[17], bytes[19], bytes[25]) = (0, 0x10, 1);
        let error = decode_chunk_lua53(&mut SafeReader::new(&bytes)).unwrap_err();
        assert_eq!(error.code, "L53-HEADER-010", "{}", error.message);
    }
    for damage in [
        [(15, 0), (28, 0x85)].as_slice(),
        &[(15, 0), (16, 1), (17, 0x90)],
    ] {
        let mut bytes = fixture("lua54", "hello_stripped");
        for &(offset, value) in damage {
            bytes[offset] = value;
        }
        let error = decode_chunk_lua54(&mut SafeReader::new(&bytes)).unwrap_err();
        assert_eq!(error.code, "L54-HEADER-008", "{}", error.message);
    }
}

/// The source name `@test@w(` puts 370.5 where a stock header has it.
#[test]
fn a_source_name_may_look_like_a_check_value() {
    let mut bytes = hex::decode(GL_INET).unwrap();
    assert_eq!(bytes[19], 0);
    bytes.splice(19..20, *b"\x09@test@w(");
    assert_eq!(bytes[25..33], 370.5_f64.to_be_bytes());
    let chunk = decode_chunk_lua53(&mut SafeReader::new(&bytes)).expect("GL.iNet chunk");
    let name = chunk.main_proto.source_name.unwrap();
    assert_eq!(&name.raw_bytes[..], b"@test@w(");
}

/// `VENDOR_SOURCE` without a trailing newline, compiled with `-s` by each vendor's own
/// `luac`, built from published source. The three write the same constants differently.
const VENDOR_SOURCE: &str =
    r#"local t = {1, 2.5, "x"}; for i = 1, 3 do t[i] = i + 0.1 end; return print(t, -7, 1e10)"#;

/// opentx/opentx 794b55ea, `radio/src/thirdparty/Lua/src`, with the radio's 4-byte `size_t`.
const OPENTX: &str = "1b4c7561520001040404080019930d0a1a0a0000000000000000000106130000000b0080014100000081400000c1800000244080014100000081c00000c1000000614000804d0141020a4001026000ff7f4640410080000000c180010001c101005e0000025f0000001f0080000800000005000000000000f03f05000000000000044006020000007800050000000000000840059a9999999999b93f06060000007072696e7400050000000000001cc005000000205fa002420000000001000000010000000000000000000000000000000000";
/// EdgeTX/edgetx 55c03443, `radio/src/thirdparty/Lua/src`.
const EDGETX: &str = "1b4c7561530019930d0a1a0a0404040404785600000040b94301000000000000000000000106130000000b0080014100000081400000c18000002b4080014100000081c00000c1000000684000804d0141020a4001026700ff7f4640410080000000c180010001c101006500000266000000260080000800000013010000000300002040040278130300000003cdcccc3d04067072696e7413f9ffffff03f902155001000000010000000000000000000000000000000000";
/// Lua 5.3.5 with the patches in gl-inet/gl-image 617e1f1d,
/// `versions/4.9.0/package/utils/lua5.3/patches`.
const GL_INET: &str = "1b4c7561530019930d0a1a0a04040408080001000000000000000000000106130000000b0080014100000081400000c18000002b4080014100000081c00000c1000000684000804d0141020a4001026700ff7f4640410080000000c180010001c1010065000002660000002600800008000000130100000000000000030000000000000440040278130300000000000000039a9999999999b93f04067072696e7413f9ffffffffffffff03000000205fa0024201000000010000000000000000000000000000000000";

#[test]
fn vendor_compiler_output_reads_as_the_source_says() {
    assert!(VENDOR_SOURCE.contains("-7, 1e10"));
    let cases: [(&str, Decode, &str); 3] = [
        (OPENTX, decode_chunk_lua52, "number_tag=5,string_tag=6"),
        (EDGETX, decode_chunk_lua53, "lua_int=4,num=4,endian=1"),
        (GL_INET, decode_chunk_lua53, "byte_order_byte=0"),
    ];
    let numbers = [1.0, 2.5, 3.0, 0.1, -7.0, 1e10];
    for (hex_bytes, decode, layout_end) in cases {
        let bytes = hex::decode(hex_bytes).unwrap();
        let chunk = decode(&mut SafeReader::new(&bytes)).expect("vendor chunk");
        assert_eq!(chunk.verdict, Verdict::ValidForParser, "{layout_end}");
        assert_eq!(chunk.trailing_bytes, None);
        let interpretation = chunk.interpretation.unwrap();
        let layout = interpretation.validated_layout.unwrap();
        assert!(layout.ends_with(layout_end), "{layout}");
        // OpenTX's header says nothing about its constant tags.
        let inferred = interpretation.selection_mode == SelectionMode::Inferred;
        assert_eq!(inferred, layout.contains("number_tag"), "{layout}");

        let (mut found, mut strings) = (Vec::new(), Vec::new());
        for constant in &chunk.main_proto.constants {
            match &constant.value {
                ConstantValue::Integer { val, .. } => found.push(*val as f64),
                ConstantValue::Float { val, .. } => found.push(*val),
                ConstantValue::ShortString(s) => strings.push(s.raw_bytes.to_vec()),
                other => panic!("unexpected constant {other:?}"),
            }
        }
        assert_eq!(strings, [b"x".to_vec(), b"print".to_vec()]);
        assert_eq!(found.len(), numbers.len());
        for (found, expected) in found.iter().zip(numbers) {
            assert!((found - expected).abs() < 1e-7, "{found} {expected}");
        }
    }
}

#[test]
fn opentx_and_stock_constant_tags_do_not_mix() {
    let mut bytes = hex::decode(OPENTX).unwrap();
    let string_tag = bytes
        .windows(6)
        .position(|w| w == [6, 2, 0, 0, 0, b'x'])
        .unwrap();
    bytes[string_tag] = 4;
    let error = decode_chunk_lua52(&mut SafeReader::new(&bytes)).unwrap_err();
    assert_eq!(error.code, "L52-CONST-003");
}

#[test]
fn lua52_strings_over_40_bytes_are_long() {
    let texts = ["s".repeat(40), "l".repeat(41)];
    let source = format!("return '{}', '{}'", texts[0], texts[1]);
    let chunk = luad_oracle::compile_and_parse_lua52(&source, true).unwrap();
    let kinds: Vec<_> = chunk
        .main_proto
        .constants
        .iter()
        .map(|constant| matches!(constant.value, ConstantValue::LongString(_)))
        .collect();
    assert_eq!(kinds, [false, true]);
}

/// The big-endian fixtures come from the official compilers built for s390x.
#[test]
fn a_big_endian_file_says_the_same_as_a_little_endian_one() {
    type Compile = fn(&str, bool) -> Result<Vec<u8>, String>;
    let versions: [(&str, Decode, Compile); 5] = [
        (
            "lua51",
            decode_chunk_lua51,
            luad_oracle::compile_source_lua51,
        ),
        (
            "lua52",
            decode_chunk_lua52,
            luad_oracle::compile_source_lua52,
        ),
        (
            "lua53",
            decode_chunk_lua53,
            luad_oracle::compile_source_lua53,
        ),
        (
            "lua54",
            decode_chunk_lua54,
            luad_oracle::compile_source_lua54,
        ),
        (
            "lua55",
            decode_chunk_lua55,
            luad_oracle::compile_source_lua55,
        ),
    ];
    let root = luad_oracle::find_workspace_root();
    for (directory, decode, compile) in versions {
        for name in ["closures", "numerics"] {
            let source =
                std::fs::read_to_string(root.join(format!("tests/fixtures/{name}.lua"))).unwrap();
            let little = compile(&source, false).unwrap();
            let big = fixture(&format!("{directory}_big_endian"), name);
            let [little_chunk, big_chunk] = [&little, &big].map(|bytes| {
                let mut chunk = decode(&mut SafeReader::new(bytes)).expect(directory);
                // The name of the source file is the one thing the two compilations differ in.
                clear_source_names(&mut chunk.main_proto);
                chunk
            });
            assert_eq!(big_chunk.verdict, little_chunk.verdict);
            assert_eq!(big_chunk.trailing_bytes, None);
            assert_eq!(
                content(&big_chunk.main_proto),
                content(&little_chunk.main_proto),
                "{directory} {name}"
            );
            let layouts = [&little_chunk, &big_chunk].map(|chunk| {
                let interpretation = chunk.interpretation.as_ref().unwrap();
                interpretation.validated_layout.clone().unwrap()
            });
            assert!(layouts[1].contains("endian=0"), "{}", layouts[1]);
            assert_eq!(layouts[1].replace("endian=0", "endian=1"), layouts[0]);

            let word = &big_chunk.main_proto.instructions[0];
            let offset = word.source.byte_offset;
            assert_eq!(big[offset..offset + 4], word.raw_word.to_be_bytes());
            assert_eq!(word.source.raw_hex, hex::encode(&big[offset..offset + 4]));
            assert_eq!(word.raw_hex, hex::encode(word.raw_word.to_le_bytes()));
        }
    }
}

fn clear_source_names(proto: &mut Prototype) {
    proto.source_name = None;
    proto.protos.iter_mut().for_each(clear_source_names);
}
