//! Memory-safe, bounds-checked binary reader with resource limit enforcement,
//! provenance tracking, and strict/permissive error collection.

use std::cell::Cell;
use std::sync::{Arc, OnceLock};

use crate::diagnostic::{Diagnostic, DiagnosticCategory};
use crate::id::{ProtoPath, StableId};
use crate::limits::{ParseMode, ResourceLimits};
use crate::model::{ConstantValue, LuaString};
use crate::provenance::SourceLocation;
use crate::raw_hex::RawHex;

/// The order of the bytes in a chunk's integers, numbers and instruction words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ByteOrder {
    /// Least significant byte first, as on x86 and ARM.
    #[default]
    Little,
    /// Most significant byte first, as on s390x and many MIPS and PowerPC systems.
    Big,
}

impl ByteOrder {
    /// The value Lua 5.1 and 5.2 headers give this order, and `validated_layout` shows.
    #[must_use]
    pub fn header_byte(self) -> u8 {
        match self {
            Self::Little => 1,
            Self::Big => 0,
        }
    }
}

/// Most memory, in bytes, that the parts of one parsed chunk may take.
///
/// A part is 100 bytes or more in the model but may be a single byte in the file.
pub const MAX_MODEL_MEMORY: usize = 1_000_000_000;

/// About what the allocator takes for `bytes`: its own header, in steps of 16 bytes.
fn allocation(bytes: usize) -> usize {
    (bytes.saturating_add(8 + 15) & !15).max(32)
}

/// The two counts in front of the contents of an `Arc`.
const ARC_COUNTS: usize = 16;

/// A bounds-checked cursor reading over input bytes.
pub struct SafeReader<'a> {
    data: &'a [u8],
    /// One owned copy of `data`, made when the first source location needs it.
    shared_data: OnceLock<Arc<[u8]>>,
    cursor: usize,
    base_offset: usize,
    byte_order: ByteOrder,
    limits: ResourceLimits,
    mode: ParseMode,
    current_proto_path: ProtoPath,
    total_prototypes: usize,
    total_instructions: usize,
    model_memory: Cell<usize>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> SafeReader<'a> {
    /// Create a new reader with default limits and strict mode.
    #[must_use]
    pub fn new(data: &'a [u8]) -> Self {
        Self::with_options(data, 0, ResourceLimits::default(), ParseMode::Strict)
    }

    /// Create a new reader with custom options.
    #[must_use]
    pub fn with_options(
        data: &'a [u8],
        base_offset: usize,
        limits: ResourceLimits,
        mode: ParseMode,
    ) -> Self {
        Self {
            data,
            shared_data: OnceLock::new(),
            cursor: 0,
            base_offset,
            byte_order: ByteOrder::Little,
            limits,
            mode,
            current_proto_path: ProtoPath::root(),
            total_prototypes: 0,
            total_instructions: 0,
            model_memory: Cell::new(0),
            diagnostics: Vec::new(),
        }
    }

    /// Number of remaining bytes.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.cursor)
    }

    /// Whether there are bytes remaining to be read.
    #[must_use]
    pub fn has_remaining(&self) -> bool {
        self.cursor < self.data.len()
    }

    /// Current absolute byte position.
    #[must_use]
    pub fn position(&self) -> usize {
        self.base_offset + self.cursor
    }

    /// Relative cursor offset from beginning of data slice.
    #[must_use]
    pub fn cursor_offset(&self) -> usize {
        self.cursor
    }

    /// Slice of the remaining unconsumed bytes.
    #[must_use]
    pub fn remaining_bytes(&self) -> &'a [u8] {
        if self.cursor <= self.data.len() {
            &self.data[self.cursor..]
        } else {
            &[]
        }
    }

    /// Slice of bytes between start_cursor and current cursor.
    pub fn slice_from_cursor(&self, start_cursor: usize) -> Result<&'a [u8], Diagnostic> {
        if start_cursor <= self.cursor && self.cursor <= self.data.len() {
            Ok(&self.data[start_cursor..self.cursor])
        } else {
            Err(Diagnostic::error(
                "CORE-SLICE-001",
                DiagnosticCategory::Parse,
                StableId::Chunk,
                "Invalid cursor range for slice",
            ))
        }
    }

    /// Location of everything read since `start_cursor`.
    ///
    /// All locations made this way refer to one copy of the input, so a function's bytes are
    /// not repeated for each function that encloses it.
    pub fn source_since(&self, start_cursor: usize) -> Result<SourceLocation, Diagnostic> {
        let bytes = self.slice_from_cursor(start_cursor)?;
        let shared = self.shared_data.get_or_init(|| Arc::from(self.data));
        let raw_hex =
            RawHex::shared(shared, start_cursor, self.cursor).unwrap_or_else(|| RawHex::new(bytes));
        Ok(SourceLocation {
            byte_offset: self.base_offset + start_cursor,
            byte_length: bytes.len(),
            raw_hex,
        })
    }

    /// Complete raw data slice.
    #[must_use]
    pub fn raw_data(&self) -> &'a [u8] {
        self.data
    }

    /// Reader parse mode.
    #[must_use]
    pub fn mode(&self) -> ParseMode {
        self.mode
    }

    /// Get current prototype path.
    #[must_use]
    pub fn current_proto_path(&self) -> &ProtoPath {
        &self.current_proto_path
    }

    /// Access current resource limits.
    #[must_use]
    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Calculate safe vector pre-allocation capacity bounded by remaining input bytes.
    #[must_use]
    pub fn safe_capacity(&self, requested_count: usize, element_min_bytes: usize) -> usize {
        let max_possible = self
            .remaining()
            .checked_div(element_min_bytes)
            .unwrap_or_else(|| self.remaining());
        requested_count.min(max_possible).min(1024)
    }

    /// Total number of prototypes encountered so far.
    #[must_use]
    pub fn total_prototypes(&self) -> usize {
        self.total_prototypes
    }

    /// Charge one prototype's declared instruction count to the chunk-wide budget.
    ///
    /// Call this when the code size is read, before the instruction vector is
    /// allocated, so a hostile size is refused instead of reserved.
    pub fn charge_instructions(
        &mut self,
        count: usize,
        proto: &ProtoPath,
        location: SourceLocation,
    ) -> Result<(), Diagnostic> {
        self.total_instructions = self.total_instructions.saturating_add(count);
        if self.total_instructions > self.limits.max_total_instructions {
            let diag = Diagnostic::error(
                "CORE-LIMIT-004",
                DiagnosticCategory::Parse,
                StableId::Proto(proto.clone()),
                format!(
                    "Total instruction count {} exceeds configured limit of {}",
                    self.total_instructions, self.limits.max_total_instructions
                ),
            )
            .with_source(location);
            self.record_diagnostic(diag.clone())?;
            return Err(diag);
        }
        Ok(())
    }

    /// Location of the part of the model read since `start_cursor`, charging the `Part` itself
    /// to [`MAX_MODEL_MEMORY`]. Text that it holds is charged by [`Self::lua_string`] and
    /// [`Self::hex`].
    pub fn source_of<Part>(&self, start_cursor: usize) -> Result<SourceLocation, Diagnostic> {
        self.charge_memory(size_of::<Part>())?;
        self.source_since(start_cursor)
    }

    /// Keep a string from the file, charging it to [`MAX_MODEL_MEMORY`].
    pub fn lua_string(&self, bytes: &[u8]) -> Result<LuaString, Diagnostic> {
        let string = LuaString::from_bytes(bytes);
        self.charge_memory(allocation(ARC_COUNTS + string.raw_bytes.len()))?;
        self.charge_memory(allocation(ARC_COUNTS + string.display.len()))?;
        Ok(string)
    }

    /// Lowercase hex of `bytes`, charged to [`MAX_MODEL_MEMORY`].
    pub fn hex(&self, bytes: &[u8]) -> Result<String, Diagnostic> {
        self.charge_memory(allocation(2 * bytes.len()))?;
        Ok(hex::encode(bytes))
    }

    /// Memory charged to [`MAX_MODEL_MEMORY`] so far.
    #[must_use]
    pub fn model_memory(&self) -> usize {
        self.model_memory.get()
    }

    /// Charge memory to [`MAX_MODEL_MEMORY`]. Only what the methods above don't cover needs this.
    pub fn charge_memory(&self, bytes: usize) -> Result<(), Diagnostic> {
        let total = self.model_memory.get().saturating_add(bytes);
        self.model_memory.set(total);
        if total <= MAX_MODEL_MEMORY {
            return Ok(());
        }
        Err(Diagnostic::error(
            "CORE-LIMIT-006",
            DiagnosticCategory::Parse,
            StableId::Proto(self.current_proto_path.clone()),
            format!(
                "The file's functions, instructions, constants and debug entries need more than {MAX_MODEL_MEMORY} bytes of memory"
            ),
        )
        .with_source(SourceLocation::new(self.position(), &[])))
    }

    /// Access current collected diagnostics.
    #[must_use]
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Take diagnostics out of reader.
    pub fn take_diagnostics(&mut self) -> Vec<Diagnostic> {
        std::mem::take(&mut self.diagnostics)
    }

    /// Record a diagnostic.
    pub fn record_diagnostic(&mut self, diag: Diagnostic) -> Result<(), Diagnostic> {
        let is_error = diag.severity == crate::diagnostic::Severity::Error;
        if self.diagnostics.len() < self.limits.max_diagnostics {
            self.diagnostics.push(diag.clone());
        }
        if is_error && self.mode == ParseMode::Strict {
            Err(diag)
        } else {
            Ok(())
        }
    }

    /// Read exact number of bytes.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], Diagnostic> {
        let start = self.cursor;
        let end = start.checked_add(len).ok_or_else(|| {
            Diagnostic::error(
                "CORE-OVERFLOW-001",
                DiagnosticCategory::Parse,
                StableId::Chunk,
                "Integer overflow calculating byte slice bounds",
            )
        })?;

        if end > self.data.len() {
            let diag = Diagnostic::error(
                "CORE-TRUNC-001",
                DiagnosticCategory::Parse,
                StableId::Proto(self.current_proto_path.clone()),
                format!(
                    "Unexpected EOF: requested {len} bytes at offset {}, only {} available",
                    self.base_offset + start,
                    self.data.len().saturating_sub(start)
                ),
            )
            .with_source(SourceLocation::new(
                self.base_offset + start,
                &self.data[start..],
            ));

            self.record_diagnostic(diag.clone())?;
            return Err(diag);
        }

        self.cursor = end;
        Ok(&self.data[start..end])
    }

    /// Read a single byte.
    pub fn read_u8(&mut self) -> Result<u8, Diagnostic> {
        let bytes = self.read_exact(1)?;
        Ok(bytes[0])
    }

    /// The location of the last `len` bytes read.
    pub fn last_read(&self, len: usize) -> Result<SourceLocation, Diagnostic> {
        self.source_since(self.cursor.saturating_sub(len))
    }

    /// The order in which multi-byte values are read. Little-endian until a header says otherwise.
    #[must_use]
    pub fn byte_order(&self) -> ByteOrder {
        self.byte_order
    }

    /// Read every following multi-byte value in `order`.
    pub fn set_byte_order(&mut self, order: ByteOrder) {
        self.byte_order = order;
    }

    /// Read big-endian from here on if the next bytes are `big`, the big-endian form of a
    /// number that the header stores to show its byte order.
    pub fn detect_big_endian(&mut self, big: &[u8]) {
        if self.remaining_bytes().starts_with(big) {
            self.byte_order = ByteOrder::Big;
        }
    }

    /// Read `N` bytes, returned least significant first.
    fn read_ordered<const N: usize>(&mut self) -> Result<[u8; N], Diagnostic> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.read_exact(N)?);
        if self.byte_order == ByteOrder::Big {
            bytes.reverse();
        }
        Ok(bytes)
    }

    /// Read 2 bytes in the chunk's byte order as u16.
    pub fn read_u16(&mut self) -> Result<u16, Diagnostic> {
        Ok(u16::from_le_bytes(self.read_ordered()?))
    }

    /// Read 4 bytes in the chunk's byte order as u32.
    pub fn read_u32(&mut self) -> Result<u32, Diagnostic> {
        Ok(u32::from_le_bytes(self.read_ordered()?))
    }

    /// Read 8 bytes in the chunk's byte order as u64.
    pub fn read_u64(&mut self) -> Result<u64, Diagnostic> {
        Ok(u64::from_le_bytes(self.read_ordered()?))
    }

    /// Read 4 bytes in the chunk's byte order as i32.
    pub fn read_i32(&mut self) -> Result<i32, Diagnostic> {
        Ok(i32::from_le_bytes(self.read_ordered()?))
    }

    /// Read 8 bytes in the chunk's byte order as i64.
    pub fn read_i64(&mut self) -> Result<i64, Diagnostic> {
        Ok(i64::from_le_bytes(self.read_ordered()?))
    }

    /// Read 8 bytes in the chunk's byte order as f64.
    pub fn read_f64(&mut self) -> Result<f64, Diagnostic> {
        Ok(f64::from_le_bytes(self.read_ordered()?))
    }

    /// Read a 4- or 8-byte `lua_Integer` constant.
    pub fn read_integer_constant(&mut self, width: u8) -> Result<ConstantValue, Diagnostic> {
        let (val, raw_hex) = if width == 4 {
            let value = self.read_i32()?;
            (i64::from(value), self.hex(&value.to_le_bytes())?)
        } else {
            let value = self.read_i64()?;
            (value, self.hex(&value.to_le_bytes())?)
        };
        Ok(ConstantValue::Integer { val, raw_hex })
    }

    /// Read a 4- or 8-byte IEEE-754 `lua_Number` constant.
    pub fn read_float_constant(&mut self, width: u8) -> Result<ConstantValue, Diagnostic> {
        let (val, raw_hex) = if width == 4 {
            let bits = self.read_u32()?;
            (
                f64::from(f32::from_bits(bits)),
                self.hex(&bits.to_le_bytes())?,
            )
        } else {
            let value = self.read_f64()?;
            (value, self.hex(&value.to_le_bytes())?)
        };
        Ok(ConstantValue::Float {
            val,
            raw_hex,
            is_nan: val.is_nan(),
            is_inf: val.is_infinite(),
        })
    }

    /// Read Lua 5.4 variable-length integer (`loadUnsigned` / MSB-first 7-bit chunks terminated by bit 7 set).
    pub fn read_varint_lua54(&mut self) -> Result<(u64, SourceLocation), Diagnostic> {
        let start_pos = self.position();
        let start_cursor = self.cursor;
        let mut value: u64 = 0;

        loop {
            let byte = self.read_u8()?;
            if value >= (u64::MAX >> 7) {
                let diag = Diagnostic::error(
                    "L54-VARINT-001",
                    DiagnosticCategory::Parse,
                    StableId::Proto(self.current_proto_path.clone()),
                    "Variable-length integer overflow",
                );
                self.record_diagnostic(diag.clone())?;
                return Err(diag);
            }

            value = (value << 7) | ((byte & 0x7F) as u64);

            if (byte & 0x80) != 0 {
                break;
            }
        }

        let raw_bytes = self.slice_from_cursor(start_cursor)?;
        let loc = SourceLocation::new(start_pos, raw_bytes);
        Ok((value, loc))
    }

    /// Read Lua 5.5 variable-length integer (MSB continuation bit: (b & 0x80) != 0 continues).
    pub fn read_varint_lua55(&mut self) -> Result<(u64, SourceLocation), Diagnostic> {
        let start_pos = self.position();
        let start_cursor = self.cursor;
        let mut value: u64 = 0;

        loop {
            let byte = self.read_u8()?;
            if value > (u64::MAX >> 7) {
                let diag = Diagnostic::error(
                    "L55-VARINT-001",
                    DiagnosticCategory::Parse,
                    StableId::Proto(self.current_proto_path.clone()),
                    "Variable-length integer overflow",
                );
                self.record_diagnostic(diag.clone())?;
                return Err(diag);
            }

            value = (value << 7) | ((byte & 0x7F) as u64);

            if (byte & 0x80) == 0 {
                break;
            }
        }

        let raw_bytes = self.slice_from_cursor(start_cursor)?;
        let loc = SourceLocation::new(start_pos, raw_bytes);
        Ok((value, loc))
    }

    /// Align to a power-of-two byte boundary counted from the start of the chunk, as the
    /// official loader does, consuming padding bytes.
    pub fn align_to(&mut self, align: usize) -> Result<(), Diagnostic> {
        let rem = self.cursor_offset() % align;
        if rem != 0 {
            let padding = align - rem;
            let _ = self.read_exact(padding)?;
        }
        Ok(())
    }

    /// Enforce `max_string_bytes` before reading or retaining a string payload.
    pub fn check_string_limit<F>(
        &mut self,
        content_len: u64,
        make_diagnostic: F,
    ) -> Result<(), Diagnostic>
    where
        F: FnOnce(StableId, String) -> Diagnostic,
    {
        if content_len > self.limits.max_string_bytes as u64 {
            let diagnostic = make_diagnostic(
                StableId::Proto(self.current_proto_path.clone()),
                format!(
                    "String length {content_len} exceeds limit of {} bytes",
                    self.limits.max_string_bytes
                ),
            );
            self.record_diagnostic(diagnostic.clone())?;
            return Err(diagnostic);
        }
        Ok(())
    }

    /// Read a size_t encoded integer in Lua 5.4 (used for string length, table sizes, etc.).
    pub fn read_size_lua54(&mut self) -> Result<(usize, SourceLocation), Diagnostic> {
        let (val, loc) = self.read_varint_lua54()?;
        let usize_val = usize::try_from(val).map_err(|_| {
            Diagnostic::error(
                "L54-SIZE-001",
                DiagnosticCategory::Parse,
                StableId::Proto(self.current_proto_path.clone()),
                format!("Size {val} exceeds host pointer width"),
            )
        })?;
        Ok((usize_val, loc))
    }

    /// Read a Lua 5.4 string with bounds and size limits.
    pub fn read_string_lua54(&mut self) -> Result<(Option<Vec<u8>>, SourceLocation), Diagnostic> {
        let start_pos = self.position();
        let start_cursor = self.cursor;
        let (size, size_loc) = self.read_size_lua54()?;

        if size == 0 {
            // In Lua 5.4, size 0 denotes a NULL string.
            let raw_bytes = &self.data[start_cursor..self.cursor];
            return Ok((None, SourceLocation::new(start_pos, raw_bytes)));
        }

        let content_len = size.saturating_sub(1);
        self.check_string_limit(content_len as u64, |target, message| {
            Diagnostic::error("L54-STR-001", DiagnosticCategory::Parse, target, message)
                .with_source(size_loc)
        })?;

        let content = self.read_exact(content_len)?;
        let raw_bytes = &self.data[start_cursor..self.cursor];
        Ok((
            Some(content.to_vec()),
            SourceLocation::new(start_pos, raw_bytes),
        ))
    }

    /// Enter a child prototype context, enforcing depth and prototype count limits.
    pub fn enter_proto(
        &mut self,
        child_index: usize,
    ) -> Result<ProtoPathGuard<'a, '_>, Diagnostic> {
        let child_path = self.current_proto_path.child(child_index);
        let depth = child_path.depth();
        let current_pos = self.position();

        if depth > self.limits.max_nesting_depth {
            let diag = Diagnostic::error(
                "CORE-LIMIT-001",
                DiagnosticCategory::Parse,
                StableId::Proto(child_path.clone()),
                format!(
                    "Prototype nesting depth {depth} exceeds configured limit of {}",
                    self.limits.max_nesting_depth
                ),
            )
            .with_source(SourceLocation::new(current_pos, &[]));
            self.record_diagnostic(diag.clone())?;
            return Err(diag);
        }

        self.total_prototypes += 1;
        if self.total_prototypes > self.limits.max_total_prototypes {
            let diag = Diagnostic::error(
                "CORE-LIMIT-002",
                DiagnosticCategory::Parse,
                StableId::Proto(child_path.clone()),
                format!(
                    "Total prototype count {} exceeds configured limit of {}",
                    self.total_prototypes, self.limits.max_total_prototypes
                ),
            )
            .with_source(SourceLocation::new(current_pos, &[]));
            self.record_diagnostic(diag.clone())?;
            return Err(diag);
        }

        // The part's own size is charged when its location is made.
        self.charge_memory(allocation(
            ARC_COUNTS + child_path.0.len() * size_of::<usize>(),
        ))?;
        let old_path = std::mem::replace(&mut self.current_proto_path, child_path);
        Ok(ProtoPathGuard {
            reader: self,
            previous_path: old_path,
        })
    }
}

/// RAII guard that restores parent prototype path on drop.
pub struct ProtoPathGuard<'a, 'r> {
    reader: &'r mut SafeReader<'a>,
    previous_path: ProtoPath,
}

impl<'a, 'r> Drop for ProtoPathGuard<'a, 'r> {
    fn drop(&mut self) {
        self.reader.current_proto_path =
            std::mem::replace(&mut self.previous_path, ProtoPath::root());
    }
}

impl<'a, 'r> std::ops::Deref for ProtoPathGuard<'a, 'r> {
    type Target = SafeReader<'a>;

    fn deref(&self) -> &Self::Target {
        self.reader
    }
}

impl<'a, 'r> std::ops::DerefMut for ProtoPathGuard<'a, 'r> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.reader
    }
}
