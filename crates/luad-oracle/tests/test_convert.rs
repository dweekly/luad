//! Standard-layout copies of firmware chunks, checked byte for byte against `luac`.

use std::process::{Command, Output};

use luad_dialect_lua51::TPLINK_STANDARD_OPCODES;
use luad_oracle::{compile_source_lua51, luad_binary_path, require_luac51};

const SOURCES: [&str; 3] = [
    include_str!("../../../tests/corpus/luci-23.05/libs/luci-lib-base/luasrc/util.lua"),
    include_str!("../../../tests/corpus/luci-22.03/libs/luci-lib-base/luasrc/util.lua"),
    // A SETLIST batch word, captures, negative and fractional numbers, bytes and nil.
    "local up = -7; local t = {nil, true, 0.5, 1e300, 'a\\0\\255', ''}
     function t.f(...) up = up % 3; return function(...) return up, ... == nil end end
     return t, {f(), LIST}",
];

/// Rewrites a stock 64-bit chunk the way OpenWrt's or TP-Link's compiler stores it: 4-byte
/// sizes, whole numbers under tag 9 and, for TP-Link, renumbered opcodes. Written without
/// luad's model so that it can check luad's writer.
struct Vendor<'a> {
    input: &'a [u8],
    at: usize,
    out: Vec<u8>,
    renumber: bool,
    batch_words: usize,
}

impl Vendor<'_> {
    fn take(&mut self, count: usize) -> &[u8] {
        self.at += count;
        &self.input[self.at - count..self.at]
    }

    fn copy(&mut self, count: usize) {
        let bytes = self.take(count).to_vec();
        self.out.extend(bytes);
    }

    fn count(&mut self) -> usize {
        self.copy(4);
        u32::from_le_bytes(self.out[self.out.len() - 4..].try_into().unwrap()) as usize
    }

    fn string(&mut self) {
        let size = u64::from_le_bytes(self.take(8).try_into().unwrap());
        self.out.extend((size as u32).to_le_bytes());
        self.copy(size as usize);
    }

    fn code(&mut self) {
        let mut is_batch_word = false;
        for _ in 0..self.count() {
            let word = u32::from_le_bytes(self.take(4).try_into().unwrap());
            let opcode = (word & 0x3f) as u8;
            let stored = if self.renumber && !is_batch_word {
                let map = TPLINK_STANDARD_OPCODES.iter();
                let number = map
                    .clone()
                    .position(|&standard| standard == opcode)
                    .unwrap();
                word & !0x3f | number as u32
            } else {
                word
            };
            self.out.extend(stored.to_le_bytes());
            is_batch_word = !is_batch_word && opcode == 34 && word >> 14 & 0x1ff == 0;
            self.batch_words += usize::from(is_batch_word);
        }
    }

    fn function(&mut self) {
        self.string();
        self.copy(12);
        self.code();
        for _ in 0..self.count() {
            let tag = self.take(1)[0];
            match tag {
                3 => {
                    let value = f64::from_le_bytes(self.take(8).try_into().unwrap());
                    if value == f64::from(value as i32) && value.to_bits() != (-0.0f64).to_bits() {
                        self.out.push(9);
                        self.out.extend((value as i32).to_le_bytes());
                    } else {
                        self.out.push(3);
                        self.out.extend(value.to_le_bytes());
                    }
                }
                4 => {
                    self.out.push(4);
                    self.string();
                }
                1 => {
                    self.out.push(1);
                    self.copy(1);
                }
                other => self.out.push(other),
            }
        }
        for _ in 0..self.count() {
            self.function();
        }
        let lines = self.count();
        self.copy(4 * lines);
        for _ in 0..self.count() {
            self.string();
            self.copy(8);
        }
        for _ in 0..self.count() {
            self.string();
        }
    }
}

fn vendor_build(stock: &[u8], renumber: bool) -> (Vec<u8>, usize) {
    assert_eq!(stock[..12], *b"\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00");
    let mut vendor = Vendor {
        input: stock,
        at: 12,
        out: b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04".to_vec(),
        renumber,
        batch_words: 0,
    };
    vendor.function();
    assert_eq!(vendor.at, stock.len());
    (vendor.out, vendor.batch_words)
}

fn convert(input: &std::path::Path, output: &std::path::Path, extra: &[&str]) -> Output {
    let mut command = Command::new(luad_binary_path());
    command
        .arg("convert")
        .arg(input)
        .arg("-o")
        .arg(output)
        .args(extra);
    command.env("NO_COLOR", "1").output().expect("run luad")
}

#[test]
fn a_vendor_build_converts_to_exactly_what_luac_writes() {
    let dir = tempfile::tempdir().unwrap();
    let mut batch_words = 0;
    for (index, source) in SOURCES.iter().enumerate() {
        let source = source.replace("LIST", &"1,".repeat(26_000));
        for strip in [false, true] {
            let stock = compile_source_lua51(&source, strip).expect("official Lua 5.1.5");
            for renumber in [false, true] {
                let (vendor, batches) = vendor_build(&stock, renumber);
                batch_words += batches;
                let name = format!("{index}-{strip}-{renumber}");
                let input = dir.path().join(format!("{name}.luac"));
                let output = dir.path().join(format!("{name}.stock.luac"));
                std::fs::write(&input, vendor).unwrap();
                let result = convert(&input, &output, &[]);
                assert!(result.status.success(), "{name}: {result:?}");
                assert!(std::fs::read(&output).unwrap() == stock, "{name}");
            }
        }
    }
    assert!(
        batch_words > 0,
        "one source must store a SETLIST batch word"
    );
}

#[test]
fn a_real_openwrt_build_becomes_listable_by_stock_luac() {
    let root = luad_oracle::find_workspace_root();
    let input = root.join("tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac");
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("copy.luac");
    let accepts = |path: &std::path::Path| {
        let mut list = Command::new(require_luac51());
        list.args(["-l", "-p"])
            .arg(path)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(!accepts(&input));
    assert!(convert(&input, &output, &[]).status.success());
    assert!(accepts(&output));
}

#[test]
fn nothing_is_written_when_there_is_no_faithful_copy() {
    let dir = tempfile::tempdir().unwrap();
    let stock = compile_source_lua51("return 7 / 2", true).unwrap();
    let input = dir.path().join("in.luac");
    let output = dir.path().join("out.luac");
    let refuse = |bytes: &[u8], extra: &[&str], code: i32| {
        std::fs::write(&input, bytes).unwrap();
        let result = convert(&input, &output, extra);
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        assert!(result.stdout.is_empty() && !result.stderr.is_empty());
    };
    let mut integer_machine = stock.clone();
    integer_machine[11] = 1;
    refuse(&integer_machine, &[], 4);
    let last = stock.len() - 1;
    refuse(&stock[..last], &[], 1);
    refuse(&stock, &["--size-t", "5"], 2);
    assert!(!output.exists());

    std::fs::write(&output, "keep").unwrap();
    refuse(&stock, &[], 3);
    assert_eq!(std::fs::read(&output).unwrap(), b"keep");
}

/// A disk that fills up must not leave half a file that looks like a result.
#[cfg(target_os = "linux")]
#[test]
fn a_failed_write_leaves_no_partial_file() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("in.luac");
    let output = dir.path().join("out.luac");
    let source = format!("return {{{}}}", "'x',".repeat(20_000));
    std::fs::write(&input, compile_source_lua51(&source, true).unwrap()).unwrap();
    // `ulimit -f 1` stops the write partway, and ignoring the signal turns that into an error.
    let result = Command::new("bash")
        .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$@\"", "bash"])
        .arg(luad_binary_path())
        .arg("convert")
        .args([&input, &std::path::PathBuf::from("-o"), &output])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    assert!(!output.exists());
}
