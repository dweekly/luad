//! Standard-layout copies of firmware chunks, checked byte for byte against `luac`.

use std::process::{Command, Output};

use luad_core::diagnostic::Verdict;
use luad_core::reader::SafeReader;
use luad_core::Dialect;
use luad_dialect_lua51::{
    validate_chunk_lua51, write_stock_chunk_lua51, Lua51Dialect, Opcode51, StockCopyError,
};
use luad_oracle::{compile_source_lua51, luad_binary_path, require_luac51};

#[path = "common/tplink_order.rs"]
mod tplink_order;
use tplink_order::PUBLISHED_ORDER;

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
    /// Leave every number a float, as a stock 32-bit compiler would.
    keep_numbers: bool,
    batch_words: usize,
    /// Offsets of each function's line numbers and code, and its instruction count.
    functions: Vec<(usize, usize, usize)>,
}

impl<'a> Vendor<'a> {
    fn new(input: &'a [u8], renumber: bool) -> Self {
        assert_eq!(input[..12], *b"\x1bLua\x51\x00\x01\x04\x08\x04\x08\x00");
        Self {
            input,
            at: 12,
            out: b"\x1bLua\x51\x00\x01\x04\x04\x04\x08\x04".to_vec(),
            renumber,
            keep_numbers: false,
            batch_words: 0,
            functions: Vec::new(),
        }
    }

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

    fn code(&mut self, declarations: usize) {
        let mut is_batch_word = false;
        let length = self.count();
        self.functions.push((declarations, self.at, length));
        for _ in 0..length {
            let word = u32::from_le_bytes(self.take(4).try_into().unwrap());
            let opcode = (word & 0x3f) as u8;
            let stored = if self.renumber && !is_batch_word {
                let name = Opcode51::from_u8(opcode).unwrap().name();
                let mut order = PUBLISHED_ORDER.iter();
                let number = order.position(|&published| published == name).unwrap();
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
        let declarations = self.at;
        self.copy(12);
        self.code(declarations);
        for _ in 0..self.count() {
            let tag = self.take(1)[0];
            match tag {
                3 => {
                    let value = f64::from_le_bytes(self.take(8).try_into().unwrap());
                    let whole = value == f64::from(value as i32);
                    let negative_zero = value.to_bits() == (-0.0f64).to_bits();
                    if whole && !negative_zero && !self.keep_numbers {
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
    let mut vendor = Vendor::new(stock, renumber);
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

/// The fixtures come from `luac` on s390x, a big-endian machine.
#[test]
fn a_big_endian_file_converts_to_exactly_what_luac_writes_here() {
    let root = luad_oracle::find_workspace_root();
    let luac = require_luac51();
    let dir = tempfile::tempdir().unwrap();
    for name in ["closures", "numerics"] {
        let here = dir.path().join(format!("{name}.here"));
        let copy = dir.path().join(format!("{name}.copy"));
        let status = Command::new(&luac)
            .current_dir(&root)
            .arg("-o")
            .arg(&here)
            .arg(format!("tests/fixtures/{name}.lua"))
            .status()
            .unwrap();
        assert!(status.success());
        let fixture = root.join(format!(
            "tests/fixtures/precompiled/lua51_big_endian/{name}.luac"
        ));
        let output = convert(&fixture, &copy, &[]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            std::fs::read(&copy).unwrap(),
            std::fs::read(&here).unwrap(),
            "{name}"
        );
    }
}

#[test]
fn a_real_openwrt_build_becomes_listable_by_stock_luac() {
    let root = luad_oracle::find_workspace_root();
    let input = root.join("tests/fixtures/authority/lua51-openwrt-lnum32/authority_lnum32.luac");
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("copy.luac");
    let list = |path: &std::path::Path| {
        let mut luac = Command::new(require_luac51());
        luac.args(["-l", "-p"]).arg(path).output().unwrap()
    };
    let refused = list(&input);
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("bad header"));
    assert!(convert(&input, &output, &[]).status.success());
    assert!(list(&output).status.success());
}

/// A chunk with a 4-byte `size_t`, written by moving a 64-bit one's string sizes.
#[test]
fn a_copy_can_use_32_bit_sizes() {
    let dir = tempfile::tempdir().unwrap();
    for (index, source) in SOURCES.iter().enumerate() {
        let source = source.replace("LIST", &"1,".repeat(26_000));
        let stock = compile_source_lua51(&source, false).unwrap();
        let mut expected = Vendor {
            keep_numbers: true,
            ..Vendor::new(&stock, false)
        };
        expected.function();
        expected.out[11] = 0;
        let input = dir.path().join(format!("{index}.luac"));
        let output = dir.path().join(format!("{index}.stock32.luac"));
        std::fs::write(&input, vendor_build(&stock, true).0).unwrap();
        let result = convert(&input, &output, &["--size-t", "4"]);
        assert!(result.status.success(), "{result:?}");
        assert!(std::fs::read(&output).unwrap() == expected.out);
    }
}

/// luad accepts some files that Lua's loader refuses. None of them may come out as a copy,
/// and no file may be turned away on the loader's account when the loader takes it.
#[test]
fn a_copy_is_refused_exactly_when_stock_lua_would_not_load_it() {
    const SOURCE: &str = "local a, b = ...
        local t = {1, 2, a, b, ...}
        for i = 1, 3 do t[i] = a and b or i .. 'x' .. b end
        for k, v in pairs(t) do print(k, v) end
        while b < 3 do b = b + 1; t[b] = function(x, ...) a = x; return x:y(...) end end
        return function(...) local p, q, r = ...; return (...), -r, a, {...} end, a == b, f(t)";
    let stock = compile_source_lua51(SOURCE, true).unwrap();
    let functions = {
        let mut walk = Vendor::new(&stock, false);
        walk.function();
        walk.functions
    };
    let file = tempfile::NamedTempFile::new().unwrap();
    // xorshift64: the same changes on every run.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut pick = |choices: &[u32]| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        choices[state as usize % choices.len()]
    };
    let operands = [0, 1, 2, 3, 4, 8, 255, 256, 257, 262, 300];
    let (mut accepted, mut refused) = (0, 0);
    for case in 0..1_500 {
        let mut bytes = stock.clone();
        let numbers: Vec<u32> = (0..functions.len() as u32).collect();
        let (declarations, code, length) = functions[pick(&numbers) as usize];
        if pick(&[0, 0, 0, 0, 1]) == 1 {
            let field = [3, 7, 8, 9, 10, 11][pick(&[0, 1, 2, 3, 4, 5]) as usize];
            let value = pick(&[0, 1, 2, 3, 4, 5, 6, 7, 128, 249, 250, 251, 255]);
            bytes[declarations + field] = value as u8;
        } else {
            let pcs: Vec<u32> = (0..length as u32).collect();
            let at = code + 4 * pick(&pcs) as usize;
            let word = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let opcodes: Vec<u32> = (0..38).collect();
            let word = match pick(&[0, 1, 2, 3]) {
                0 => word & !0x3f | pick(&opcodes),
                1 => word & !(0xff << 6) | pick(&[0, 1, 2, 3, 5, 8, 12, 250]) << 6,
                2 => word & !(0x1ff << 14) | pick(&operands) << 14,
                _ => word & !(0x1ff << 23) | pick(&operands) << 23,
            };
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        let decoded = Lua51Dialect::default().decode_chunk(&mut SafeReader::new(&bytes));
        let Ok(chunk) = decoded else { continue };
        if validate_chunk_lua51(&chunk).0 != Verdict::ValidForParser {
            continue;
        }
        let copy = write_stock_chunk_lua51(chunk, 8);
        std::fs::write(file.path(), &bytes).unwrap();
        let loads = Command::new(require_luac51())
            .arg("-p")
            .arg(file.path())
            .output()
            .unwrap();
        if loads.status.success() {
            assert!(copy.as_deref() == Ok(&bytes), "case {case}");
            accepted += 1;
        } else {
            // Not a crash: Lua's loader gives every refusal this name.
            let message = String::from_utf8_lossy(&loads.stderr);
            assert_eq!(loads.status.code(), Some(1), "case {case}: {message}");
            assert!(
                message.contains("in precompiled chunk"),
                "case {case}: {message}"
            );
            assert!(
                matches!(copy, Err(StockCopyError::Refused(_))),
                "case {case}"
            );
            refused += 1;
        }
    }
    assert!(accepted > 100 && refused > 100, "{accepted} {refused}");
}

/// Lua keeps "no name" and a variable called `?` apart, so a copy has to as well.
#[test]
fn a_missing_variable_name_stays_missing() {
    let stock = compile_source_lua51("local name = 1", false).unwrap();
    let at = stock.windows(5).position(|w| w == b"name\0").unwrap();
    let named = [
        &stock[..at - 8],
        &[2, 0, 0, 0, 0, 0, 0, 0],
        b"?\0",
        &stock[at + 5..],
    ]
    .concat();
    let missing = [&stock[..at - 8], &[0; 8][..], &stock[at + 5..]].concat();
    for bytes in [named, missing] {
        let chunk = Lua51Dialect::default().decode_chunk(&mut SafeReader::new(&bytes));
        assert!(write_stock_chunk_lua51(chunk.unwrap(), 8).unwrap() == bytes);
    }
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
    // luad reads a function with 251 registers. Lua's loader doesn't.
    let mut registers = Vendor::new(&stock, false);
    registers.function();
    let mut too_many = stock.clone();
    too_many[registers.functions[0].0 + 11] = 251;
    refuse(&too_many, &[], 4);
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

/// 4,000 functions that share a source name of 1 MB took minutes when each one read it again.
#[test]
fn a_long_source_name_is_not_read_again_for_every_function() {
    let root = "f = nil ".to_string() + &"function f() end ".repeat(4_000);
    let stock = compile_source_lua51(&root, false).unwrap();
    let size = u64::from_le_bytes(stock[12..20].try_into().unwrap()) as usize;
    let name = "n".repeat(1 << 20);
    let long = [
        &stock[..12],
        &(name.len() as u64 + 1).to_le_bytes(),
        name.as_bytes(),
        &stock[20 + size - 1..],
    ]
    .concat();
    let chunk = Lua51Dialect::default().decode_chunk(&mut SafeReader::new(&long));
    let start = std::time::Instant::now();
    assert!(write_stock_chunk_lua51(chunk.unwrap(), 8).unwrap() == long);
    let elapsed = start.elapsed();
    assert!(elapsed.as_secs() < 20, "{elapsed:?}");
}

/// Every compiled file gets a copy in the same place, whatever happens to the others.
#[test]
fn a_folder_is_converted_file_by_file() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("rootfs");
    // Inside the input, to check that copies are not converted again.
    let to = from.join("standard");
    std::fs::create_dir_all(from.join("usr/lib/lua")).unwrap();
    let mut stock = Vec::new();
    // The first line, if any, is longer than one read.
    let script_line = format!("#!{}\n", "x".repeat(20_000));
    for (name, before, renumber) in [
        ("usr/lib/lua/a.lua", "", true),
        ("usr/lib/lua/b.luac", "", false),
        ("script", &*script_line, true),
    ] {
        let copy = compile_source_lua51(&format!("print('{name}')"), true).unwrap();
        let (vendor, _) = vendor_build(&copy, renumber);
        std::fs::write(from.join(name), [before.as_bytes(), &vendor].concat()).unwrap();
        stock.push((name, copy));
    }
    std::fs::write(from.join("source.lua"), "print('a')").unwrap();
    std::fs::write(from.join("empty"), "").unwrap();
    std::fs::write(from.join("jit.lua"), b"\x1bLJ\x02\x02\x00").unwrap();
    let result = convert(&from, &to, &[]);
    let text = String::from_utf8(result.stdout).unwrap();
    assert_eq!(result.status.code(), Some(0), "{text}");
    assert!(text.contains("Converted 2 files from lua5.1-lnum32-tplink"));
    assert!(text.contains("Converted 1 file from lua5.1-lnum32 "));
    assert!(text.contains("Skipped 3 files without compiled Lua, 2 named .lua"));
    assert!(text.contains("1 file is LuaJIT bytecode, which luad doesn't read"));
    for (name, copy) in &stock {
        assert_eq!(std::fs::read(to.join(name)).unwrap(), *copy, "{name}");
    }
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2);

    // An existing folder is left alone.
    let lua = from.join("usr");
    let result = convert(&lua, &to, &[]);
    assert_eq!(result.status.code(), Some(3), "{result:?}");
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2);

    // Options apply to every file.
    let narrow = dir.path().join("narrow");
    assert!(convert(&lua, &narrow, &["--size-t", "4"]).status.success());
    assert_eq!(std::fs::read(narrow.join("lib/lua/a.lua")).unwrap()[8], 4);

    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let output = dir.path().join("nothing");
    assert_eq!(convert(&empty, &output, &[]).status.code(), Some(1));
    assert!(!output.exists());
}

/// Damaged files come first and nothing reads the messages about them, as in
/// `luad convert … 2>&1 | head -1`.
#[cfg(unix)]
#[test]
fn a_folder_with_damaged_files_still_converts_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("in");
    std::fs::create_dir(&from).unwrap();
    let stock = compile_source_lua51("print('a')", true).unwrap();
    let (vendor, _) = vendor_build(&stock, true);
    for index in 0..300 {
        let damaged = &vendor[..vendor.len() / 2];
        std::fs::write(from.join(format!("{index:03}")), damaged).unwrap();
    }
    // Good files before and after the damaged ones, whose names sort between them.
    std::fs::write(from.join("-first"), &vendor).unwrap();
    std::fs::write(from.join("good"), &vendor).unwrap();
    for (name, script) in [
        ("both", "\"$@\" 2>&1 | true; exit ${PIPESTATUS[0]}"),
        ("out", "\"$@\" 2>/dev/null | true; exit ${PIPESTATUS[0]}"),
    ] {
        let to = dir.path().join(name);
        let status = Command::new("bash")
            .args(["-c", script, "bash"])
            .arg(luad_binary_path())
            .arg("convert")
            .args([&from, &std::path::PathBuf::from("-o"), &to])
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(1), "{name}");
        assert_eq!(std::fs::read(to.join("good")).unwrap(), stock, "{name}");
        assert!(to.join("-first").exists(), "{name}");
        assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2, "{name}");
    }
    let named = convert(&from, &dir.path().join("named"), &[]);
    let errors = String::from_utf8(named.stderr).unwrap();
    assert_eq!(errors.lines().count(), 300);
    assert!(errors.contains("299"), "{errors}");

    // The named format is used for every file, and none of these has it.
    let stock_only = dir.path().join("stock");
    let result = convert(&from, &stock_only, &["--dialect", "lua5.1"]);
    assert_ne!(result.status.code(), Some(0));
    assert_eq!(std::fs::read_dir(&stock_only).unwrap().count(), 0);
}

/// `-o out/` must not create the folder that a dangling link named `out` points to.
#[cfg(unix)]
#[test]
fn a_folder_is_not_written_through_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("in");
    std::fs::create_dir(&from).unwrap();
    let stock = compile_source_lua51("print('a')", true).unwrap();
    std::fs::write(from.join("a"), stock).unwrap();
    std::os::unix::fs::symlink("elsewhere", dir.path().join("out")).unwrap();
    std::os::unix::fs::symlink(&from, from.join("loop")).unwrap();
    for name in ["out", "out/", "out//."] {
        let result = convert(&from, &dir.path().join(name), &[]);
        assert_eq!(result.status.code(), Some(3), "{name}: {result:?}");
        assert!(!dir.path().join("elsewhere").exists(), "{name}");
    }
    let to = dir.path().join("copies");
    assert!(convert(&from, &to, &[]).status.success());
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 1);
}

/// `luad convert … 2>&1 | head` can leave nobody reading either stream. The note that says
/// which format was found must not stop the copy.
#[cfg(unix)]
#[test]
fn a_file_is_converted_when_nothing_reads_the_messages() {
    let dir = tempfile::tempdir().unwrap();
    let stock = compile_source_lua51("print('a')", true).unwrap();
    let input = dir.path().join("in");
    std::fs::write(&input, vendor_build(&stock, true).0).unwrap();
    let output = dir.path().join("out");
    let script = "(sleep 0.5; exec \"$@\") 2>&1 | true; exit ${PIPESTATUS[0]}";
    let status = Command::new("bash")
        .args(["-c", script, "bash"])
        .arg(luad_binary_path())
        .arg("convert")
        .args([&input, &std::path::PathBuf::from("-o"), &output])
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(0));
    assert_eq!(std::fs::read(&output).unwrap(), stock);
}

#[cfg(unix)]
#[test]
fn a_folder_reports_an_unknown_format_once_and_an_endless_script_line() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("in");
    std::fs::create_dir(&from).unwrap();
    let stock = compile_source_lua51("print('a')", true).unwrap();
    std::fs::write(from.join("a"), &stock).unwrap();
    std::fs::write(from.join("b"), &stock).unwrap();

    let to = dir.path().join("unknown");
    let result = convert(&from, &to, &["--dialect", "lua5.9"]);
    let errors = String::from_utf8(result.stderr).unwrap();
    assert_eq!(result.status.code(), Some(4), "{errors}");
    assert_eq!(errors.matches("lua5.9").count(), 1, "{errors}");
    assert!(!to.exists());

    // Compiled Lua after a `#` line that fills the 64 MiB limit, as a file on its own exits 5.
    let long = std::fs::File::create(from.join("long")).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&long, b"#", 0).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&long, b"\n", 64 << 20).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&long, &stock, (64 << 20) + 1).unwrap();
    let to = dir.path().join("long");
    let result = convert(&from, &to, &[]);
    assert_eq!(result.status.code(), Some(5), "{result:?}");
    assert_eq!(std::fs::read_dir(&to).unwrap().count(), 2);
}

/// On a disk that ignores case, two folders whose names differ only in case can't both be
/// copied. The second is refused rather than mixed into the first.
#[cfg(target_os = "linux")]
#[test]
fn folders_that_differ_in_case_stay_apart() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("in");
    let stock = compile_source_lua51("print('a')", true).unwrap();
    for folder in ["A", "a"] {
        std::fs::create_dir_all(from.join(folder)).unwrap();
        std::fs::write(from.join(folder).join("x"), &stock).unwrap();
    }
    let to = dir.path().join("out");
    assert!(convert(&from, &to, &[]).status.success());
    assert!(to.join("A/x").exists() && to.join("a/x").exists());
}

/// OpenWrt's compiler keeps `1.0` apart from `1`, and the standard format cannot.
#[test]
fn whole_numbers_stored_as_floats_are_mentioned() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("files");
    std::fs::create_dir(&from).unwrap();
    let stock = compile_source_lua51("return 1.5, 2, 4294967296", true).unwrap();
    let (vendor, _) = vendor_build(&stock, false);
    let at = vendor.windows(8).position(|w| w == 1.5f64.to_le_bytes());
    let mut whole = vendor.clone();
    whole[at.unwrap()..][..8].copy_from_slice(&1f64.to_le_bytes());
    std::fs::write(from.join("whole"), whole).unwrap();
    let mut other = vendor;
    other[at.unwrap()..][..8].copy_from_slice(&(-0f64).to_le_bytes());
    std::fs::write(from.join("other"), other).unwrap();
    for (name, expected) in [
        (
            "files/whole",
            Some("Whole numbers stored as floats though they fit an integer, like 1.0: 1."),
        ),
        ("files/other", None),
        (
            "files",
            Some("Whole numbers stored as floats though they fit an integer, like 1.0, are in 1 file."),
        ),
    ] {
        let to = dir.path().join(name.replace('/', "-") + ".out");
        let result = convert(&dir.path().join(name), &to, &[]);
        let text = String::from_utf8(result.stdout).unwrap();
        assert_eq!(result.status.code(), Some(0), "{text}");
        match expected {
            Some(expected) => assert!(text.contains(expected), "{text}"),
            None => assert!(!text.contains("1.0"), "{text}"),
        }
    }
}
