//! Deterministic JSON renderer.

use serde::Serialize;
use std::io;

/// Print serialized JSON value to writer.
pub fn print_json<T: Serialize, W: io::Write>(value: &T, writer: &mut W) -> io::Result<()> {
    // Written as it is encoded: the text can be far larger than the value it comes from.
    serde_json::to_writer_pretty(&mut *writer, value)?;
    writeln!(writer)
}
