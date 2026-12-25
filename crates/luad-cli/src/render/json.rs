//! Deterministic JSON renderer.

use serde::Serialize;
use serde_json::ser::{Formatter, PrettyFormatter};
use std::io;

/// Print serialized JSON value to writer.
pub fn print_json<T: Serialize, W: io::Write>(value: &T, writer: &mut W) -> io::Result<()> {
    // Written as it is encoded: the text can be far larger than the value it comes from.
    let mut serializer = serde_json::Serializer::with_formatter(&mut *writer, Layout::default());
    value.serialize(&mut serializer)?;
    writeln!(writer)
}

/// Indented JSON that keeps the bytes of a string on one line. Each on a line of its own takes
/// ten times the space and is no easier to read.
#[derive(Default)]
struct Layout {
    pretty: PrettyFormatter<'static>,
    /// An array element whose value is not known yet, and whether it is the first one.
    pending: Option<bool>,
    wrote_byte_element: bool,
}

impl Layout {
    /// Start the line of an element that turned out not to be a byte.
    fn start_element<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        match self.pending.take() {
            Some(first) => self.pretty.begin_array_value(writer, first),
            None => Ok(()),
        }
    }
}

/// Methods that begin a value other than a byte.
macro_rules! begin_value {
    ($($method:ident($($value:ident: $type:ty)?);)*) => {
        $(fn $method<W: ?Sized + io::Write>(
            &mut self,
            writer: &mut W,
            $($value: $type)?
        ) -> io::Result<()> {
            self.start_element(writer)?;
            self.pretty.$method(writer, $($value)?)
        })*
    };
}

impl Formatter for Layout {
    begin_value! {
        write_null();
        write_bool(value: bool);
        write_i8(value: i8);
        write_i16(value: i16);
        write_i32(value: i32);
        write_i64(value: i64);
        write_i128(value: i128);
        write_u16(value: u16);
        write_u32(value: u32);
        write_u64(value: u64);
        write_u128(value: u128);
        write_f32(value: f32);
        write_f64(value: f64);
        write_number_str(value: &str);
        write_raw_fragment(value: &str);
        begin_string();
        begin_array();
        begin_object();
    }

    fn write_u8<W: ?Sized + io::Write>(&mut self, writer: &mut W, value: u8) -> io::Result<()> {
        if let Some(first) = self.pending.take() {
            self.wrote_byte_element = true;
            if !first {
                writer.write_all(b", ")?;
            }
        }
        self.pretty.write_u8(writer, value)
    }

    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        _writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pending = Some(first);
        Ok(())
    }

    fn end_array_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        // `pretty` ends an array on a new line if it was told of an element.
        match std::mem::take(&mut self.wrote_byte_element) {
            true => Ok(()),
            false => self.pretty.end_array_value(writer),
        }
    }

    fn end_array<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_array(writer)
    }

    fn end_object<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object(writer)
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.pretty.begin_object_key(writer, first)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.begin_object_value(writer)
    }

    fn end_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_object_value(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::print_json;
    use serde_json::{json, Value};

    #[test]
    fn test_only_bytes_share_a_line() {
        #[derive(serde::Serialize)]
        struct Sample {
            bytes: Vec<u8>,
            none: Vec<u8>,
            byte: u8,
            nested: Vec<Vec<u8>>,
            values: Value,
        }
        let sample = Sample {
            bytes: vec![1, 20, 255],
            none: vec![],
            byte: 7,
            nested: vec![vec![1, 2], vec![]],
            values: json!([1, -2, 1.5, "x", null, true, [], {}, [3], {"a": [4, 5]}]),
        };
        let mut printed = Vec::new();
        print_json(&sample, &mut printed).unwrap();
        let printed = String::from_utf8(printed).unwrap();
        let expected = serde_json::to_string_pretty(&sample)
            .unwrap()
            .replace("[\n    1,\n    20,\n    255\n  ]", "[1, 20, 255]")
            .replace("[\n      1,\n      2\n    ]", "[1, 2]");
        assert_eq!(printed, expected + "\n");
    }
}
