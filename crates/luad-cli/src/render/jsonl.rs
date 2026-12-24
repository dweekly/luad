//! Streaming JSONL renderer.

use serde::Serialize;
use std::io;

/// Write one value as a line of JSON.
pub fn print_json_line<T: Serialize + ?Sized, W: io::Write>(
    value: &T,
    writer: &mut W,
) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value)?;
    writeln!(writer)
}

/// Print serialized objects line-by-line in JSON Lines format.
pub fn print_jsonl<T: Serialize, W: io::Write>(items: &[T], writer: &mut W) -> io::Result<()> {
    for item in items {
        print_json_line(item, writer)?;
    }
    Ok(())
}
