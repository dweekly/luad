//! Lua 5.1 header detector and decoder.

use luad_core::diagnostic::{Diagnostic, DiagnosticCategory};
use luad_core::dialect::DetectionResult;
use luad_core::id::StableId;
use luad_core::model::Header;
use luad_core::provenance::{Confidence, SourceLocation};
use luad_core::reader::{ByteOrder, SafeReader};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub const LUA_SIGNATURE: &[u8; 4] = b"\x1bLua";
pub const LUAC_VERSION_51: u8 = 0x51;
pub const LUAC_FORMAT_STOCK: u8 = 0;

/// Profile selection for Lua 5.1 bytecode parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "kebab-case")]
pub enum Lua51Profile {
    /// Official stock 64-bit/32-bit Lua 5.1 (standard constant tags only: 0, 1, 3, 4).
    #[default]
    Stock,
    /// Explicit 32-bit size_t stock profile.
    Stock32,
    /// OpenWrt / eLua LNUM profile with 32-bit integer constant extension (tag 9).
    Lnum32,
    /// LNUM32 layout with the opcode numbers of TP-Link's published Archer Lua source.
    #[serde(rename = "lnum32-tplink")]
    Lnum32Tplink,
}

/// Standard Lua 5.1 opcode number for each number TP-Link's Archer compiler writes.
///
/// Taken from `enum OpCode` in `ibase/lua/src/src/lopcodes.h`, identical in the source
/// TP-Link publishes for Archer AX55 V1, AX50 V1, C7 V5, AX21 V5 and AX1800 V5. See
/// `docs/TPLINK-ARCHER-PROFILE.md` for the archives and hashes.
pub const TPLINK_STANDARD_OPCODES: [u8; 38] = [
    6, 5, 7, 8, 9, 10, 11, 3, 1, 2, 4, 24, 25, 23, 15, 14, 13, 12, 16, 17, 18, 19, 20, 21, 22, 26,
    27, 0, 31, 32, 33, 34, 35, 36, 28, 30, 29, 37,
];

/// Every selectable Lua 5.1 profile.
pub const LUA51_PROFILES: [Lua51Profile; 4] = [
    Lua51Profile::Stock,
    Lua51Profile::Stock32,
    Lua51Profile::Lnum32,
    Lua51Profile::Lnum32Tplink,
];

/// Whether `name` is the identifier of a Lua 5.1 profile.
#[must_use]
pub fn is_lua51_profile(name: &str) -> bool {
    LUA51_PROFILES.iter().any(|profile| profile.name() == name)
}

impl Lua51Profile {
    /// Profile identifier, as used by `--dialect` and in output documents.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Stock => "lua5.1",
            Self::Stock32 => "lua5.1-stock32",
            Self::Lnum32 => "lua5.1-lnum32",
            Self::Lnum32Tplink => "lua5.1-lnum32-tplink",
        }
    }

    /// Whether the chunk uses the LNUM32 layout and its integer constant tag.
    #[must_use]
    pub const fn is_lnum32(self) -> bool {
        matches!(self, Self::Lnum32 | Self::Lnum32Tplink)
    }

    /// Published opcode renumbering, or `None` when the profile uses standard numbers.
    #[must_use]
    pub const fn opcode_map(self) -> Option<&'static [u8; 38]> {
        match self {
            Self::Lnum32Tplink => Some(&TPLINK_STANDARD_OPCODES),
            _ => None,
        }
    }

    /// Standard number for an encoded opcode, when the profile renumbers it.
    #[must_use]
    pub fn standard_opcode(self, encoded: u8) -> Option<u8> {
        self.opcode_map()?.get(usize::from(encoded)).copied()
    }
}

/// Immutable validated chunk layout descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChunkLayout {
    /// Declared integer width in bytes (4, the only width the decoder reads).
    pub sizeof_int: u8,
    /// Declared size_t width in bytes (4 or 8).
    pub sizeof_sizet: u8,
    /// Declared instruction size in bytes (4).
    pub instruction_size: u8,
    /// Declared lua_Number size in bytes (4 or 8).
    pub lua_number_size: u8,
    /// Declared endianness (1 = Little-Endian, 0 = Big-Endian).
    pub endianness: u8,
    /// Declared integral flag (0 = floating-point VM, 1 = integer VM, 4 = LNUM32 sizeof(lua_Integer)).
    pub integral_flag: u8,
    /// Selected dialect profile.
    pub profile: Lua51Profile,
}

impl ChunkLayout {
    /// Validate declared layout fields against architectural bounds and profile rules.
    pub fn validate(
        sizeof_int: u8,
        sizeof_sizet: u8,
        instruction_size: u8,
        lua_number_size: u8,
        endianness: u8,
        integral_flag: u8,
        profile: Lua51Profile,
    ) -> Result<Self, String> {
        if sizeof_int != 4 {
            return Err(format!(
                "Unsupported sizeof(int): {sizeof_int} (expected 4)"
            ));
        }
        if sizeof_sizet != 4 && sizeof_sizet != 8 {
            return Err(format!(
                "Unsupported sizeof(size_t): {sizeof_sizet} (expected 4 or 8)"
            ));
        }
        if instruction_size != 4 {
            return Err(format!(
                "Unsupported sizeof(Instruction): {instruction_size} (expected 4)"
            ));
        }
        if lua_number_size != 4 && lua_number_size != 8 {
            return Err(format!(
                "Unsupported sizeof(lua_Number): {lua_number_size} (expected 4 or 8)"
            ));
        }
        if endianness > 1 {
            return Err(format!(
                "Invalid endianness {endianness}: expected 1 (little-endian) or 0 (big-endian)"
            ));
        }
        // Byte 11 means different things per profile. Stock Lua 5.1 writes the
        // integral flag (0 = float VM, 1 = integer VM). The LNUM patch reuses the
        // slot for sizeof(lua_Integer), which is 4 on the 32-bit targets that carry
        // it. Validating it as a stock flag rejects every LNUM chunk.
        match profile {
            Lua51Profile::Lnum32 | Lua51Profile::Lnum32Tplink => {
                if integral_flag != 4 {
                    return Err(format!(
                        "Invalid lua_Integer size {integral_flag} for LNUM32 profile: expected 4 (stock integral flag 0 or 1 not accepted in explicit LNUM mode; use --dialect lua5.1)"
                    ));
                }
            }
            _ => {
                if integral_flag > 1 {
                    return Err(format!(
                        "Invalid integral flag {integral_flag}: expected 0 or 1{}",
                        if integral_flag == 4 {
                            " (value 4 indicates the OpenWrt/eLua LNUM32 patch; re-run with --dialect lua5.1-lnum32)"
                        } else {
                            ""
                        }
                    ));
                }
            }
        }

        Ok(Self {
            sizeof_int,
            sizeof_sizet,
            instruction_size,
            lua_number_size,
            endianness,
            integral_flag,
            profile,
        })
    }
}

/// Detect whether the input bytes begin with a valid Lua 5.1 binary signature.
#[must_use]
pub fn detect_lua51(bytes: &[u8]) -> Option<DetectionResult> {
    if bytes.len() < 4 || &bytes[0..4] != LUA_SIGNATURE {
        return None;
    }

    if bytes.len() >= 5 && bytes[4] == LUAC_VERSION_51 {
        // Byte 11 == 4 is not representable in stock Lua 5.1 (the integral flag is
        // 0 or 1), so it is an unambiguous LNUM marker worth reporting to the user.
        if bytes.len() >= 12 && bytes[11] == 4 {
            return Some(DetectionResult {
                dialect: "lua5.1-lnum32".to_string(),
                confidence: Confidence::Fact,
                evidence:
                    "Lua 5.1 signature matched; byte 11 = 4 indicates the OpenWrt/eLua LNUM32 patch \
                     (sizeof(lua_Integer)), which stock Lua 5.1 cannot emit"
                        .to_string(),
            });
        }
        let format_desc = if bytes.len() >= 6 && bytes[5] == LUAC_FORMAT_STOCK {
            "official stock format"
        } else {
            "custom or non-stock format"
        };
        return Some(DetectionResult {
            dialect: "lua5.1".to_string(),
            confidence: Confidence::Fact,
            evidence: format!(
                "Lua 5.1 signature matched (0x1bLua, version 0x51, {})",
                format_desc
            ),
        });
    }

    None
}

/// Parse and validate Lua 5.1 chunk header (12 bytes).
pub fn parse_header_lua51(
    reader: &mut SafeReader,
    profile: Lua51Profile,
) -> Result<(Header, ChunkLayout), Diagnostic> {
    let start_pos = reader.position();
    let start_cursor = reader.cursor_offset();

    // 1. Signature
    let sig_bytes = reader.read_exact(4)?;
    if sig_bytes != LUA_SIGNATURE {
        let diag = Diagnostic::error(
            "L51-HEADER-001",
            DiagnosticCategory::Parse,
            StableId::Chunk,
            format!("Invalid signature: expected \\x1bLua, found {sig_bytes:?}"),
        )
        .with_source(SourceLocation::new(start_pos, sig_bytes));
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }
    let signature = String::from_utf8_lossy(sig_bytes).to_string();

    // 2. Version
    let version = reader.read_u8()?;
    if version != LUAC_VERSION_51 {
        let diag = Diagnostic::error(
            "L51-HEADER-002",
            DiagnosticCategory::Parse,
            StableId::Chunk,
            format!("Version mismatch: expected 0x51 (Lua 5.1), found 0x{version:02x}"),
        )
        .with_source(SourceLocation::new(reader.position() - 1, &[version]));
        reader.record_diagnostic(diag.clone())?;
        return Err(diag);
    }

    // 3. Format
    let format = reader.read_u8()?;
    if format != LUAC_FORMAT_STOCK {
        return Err(Diagnostic::error(
            "L51-HEADER-003",
            DiagnosticCategory::Parse,
            StableId::Chunk,
            format!(
                "Chunk layout validation failed: Unsupported format byte {format} (expected 0)"
            ),
        )
        .with_source(SourceLocation::new(start_pos + 5, &[format])));
    }

    // 4. Endianness
    let endianness = reader.read_u8()?;

    // 5. sizeof(int)
    let sizeof_int = reader.read_u8()?;

    // 6. sizeof(size_t) -- governs the width of every string length field in the chunk.
    let sizeof_sizet = reader.read_u8()?;

    // 7. sizeof(Instruction)
    let instruction_size = reader.read_u8()?;

    // 8. sizeof(lua_Number)
    let lua_number_size = reader.read_u8()?;

    // 9. Integral flag
    let integral_flag = reader.read_u8()?;

    let layout = ChunkLayout::validate(
        sizeof_int,
        sizeof_sizet,
        instruction_size,
        lua_number_size,
        endianness,
        integral_flag,
        profile,
    )
    .map_err(|msg| {
        let (err_offset, err_bytes) =
            if msg.contains("integral flag") || msg.contains("lua_Integer size") {
                (start_pos + 11, vec![integral_flag])
            } else if msg.contains("sizeof(int)") {
                (start_pos + 7, vec![sizeof_int])
            } else if msg.contains("sizeof(size_t)") {
                (start_pos + 8, vec![sizeof_sizet])
            } else if msg.contains("sizeof(Instruction)") {
                (start_pos + 9, vec![instruction_size])
            } else if msg.contains("sizeof(lua_Number)") {
                (start_pos + 10, vec![lua_number_size])
            } else if msg.contains("endianness") {
                (start_pos + 6, vec![endianness])
            } else {
                (
                    start_pos,
                    vec![
                        endianness,
                        sizeof_int,
                        sizeof_sizet,
                        instruction_size,
                        lua_number_size,
                        integral_flag,
                    ],
                )
            };

        Diagnostic::error(
            "L51-HEADER-003",
            DiagnosticCategory::Parse,
            StableId::Chunk,
            format!("Chunk layout validation failed: {msg}"),
        )
        .with_source(SourceLocation::new(err_offset, &err_bytes))
    })?;

    if endianness == ByteOrder::Big.header_byte() {
        reader.set_byte_order(ByteOrder::Big);
    }

    let header_bytes = reader.slice_from_cursor(start_cursor)?;
    let loc = SourceLocation::new(start_pos, header_bytes);

    let lua_integer_size = if layout.profile.is_lnum32() {
        4
    } else {
        sizeof_int
    };

    let header = Header {
        signature,
        version,
        format,
        luac_data: String::new(),
        instruction_size,
        lua_integer_size,
        sizeof_sizet,
        lua_number_size,
        luac_int: 0,
        luac_num: 0.0,
        source: loc,
    };

    Ok((header, layout))
}
