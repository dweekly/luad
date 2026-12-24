//! Every validator must describe register spans that run past the last register, 255.

use luad_core::diagnostic::Diagnostic;
use luad_core::model::Chunk;
use luad_core::reader::SafeReader;
use luad_oracle::get_fixture_bytes;

type Check = fn(&[u8]) -> (Chunk, Vec<Diagnostic>);

macro_rules! check {
    ($decode:path, $validate:path) => {
        |bytes| {
            let chunk = $decode(&mut SafeReader::new(bytes)).expect("patched fixture decodes");
            let (_, diagnostics) = $validate(&chunk);
            (chunk, diagnostics)
        }
    };
}

/// The register numbers of the first `R(x)..R(y)` in a message.
fn span(message: &str) -> Option<(u32, u32)> {
    let (left, right) = message.split_once(")..R(")?;
    let start = left.rsplit_once("R(")?.1.parse().ok()?;
    let end = right.split_once(')')?.0.parse().ok()?;
    Some((start, end))
}

#[test]
fn test_spans_past_the_last_register_are_reported_without_wrapping() {
    let dialects: [(&str, u32, Check); 5] = [
        (
            "lua5.1",
            6,
            check!(
                luad_dialect_lua51::decode_chunk_lua51,
                luad_dialect_lua51::validate_chunk_lua51
            ),
        ),
        (
            "lua5.2",
            6,
            check!(
                luad_dialect_lua52::decode_chunk_lua52,
                luad_dialect_lua52::validate_chunk_lua52
            ),
        ),
        (
            "lua5.3",
            6,
            check!(
                luad_dialect_lua53::decode_chunk_lua53,
                luad_dialect_lua53::validate_chunk_lua53
            ),
        ),
        (
            "lua5.4",
            7,
            check!(
                luad_dialect_lua54::decode_chunk_lua54,
                luad_dialect_lua54::validate_chunk_lua54
            ),
        ),
        (
            "lua5.5",
            7,
            check!(
                luad_dialect_lua55::decode_chunk_lua55,
                luad_dialect_lua55::validate_chunk_lua55
            ),
        ),
    ];
    for (dialect, opcode_bits, check) in dialects {
        let fixture = get_fixture_bytes(dialect, "hello", false).expect("fixture");
        let (chunk, _) = check(&fixture);
        let offset = chunk.main_proto.instructions[1].source.byte_offset;
        let operand_bits = opcode_bits + 8;
        let all_operands = u32::MAX << operand_bits;
        // No operand, each operand bit on its own, and all of them.
        let operands = (operand_bits..32)
            .map(|bit| 1 << bit)
            .chain([0, all_operands]);
        let mut past_the_end = 0;
        for operand in operands {
            for opcode in 0..1 << opcode_bits {
                for register in 250..=255 {
                    let word: u32 = opcode | register << opcode_bits | operand;
                    let mut bytes = fixture.clone();
                    bytes[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
                    for diagnostic in check(&bytes).1 {
                        let Some((start, end)) = span(&diagnostic.message) else {
                            continue;
                        };
                        assert!(
                            start <= end,
                            "{dialect} {word:#010x}: {}",
                            diagnostic.message
                        );
                        past_the_end += usize::from(end > 255);
                    }
                }
            }
        }
        // The Lua 5.4 validator names single registers, not spans.
        let names_spans = dialect != "lua5.4";
        assert_eq!(past_the_end > 0, names_spans, "{dialect}");
    }
}
