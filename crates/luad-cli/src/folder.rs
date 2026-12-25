//! Finding and reading the compiled Lua files in a folder.

use std::fmt::Display;
use std::fs;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};

use colored::Colorize;
use luad_core::model::Chunk;

use crate::exit_codes::ExitCode;

/// Name a problem on stderr.
pub(crate) fn report(problem: impl Display) {
    eprintln!("{}: {problem}", "error".red());
}

/// Most files and folders that one run looks at, as for `--input-list`.
pub(crate) const MAX_PATHS: usize = 1_000_000;

/// Something to read, or a path that could not be opened to find out what it is.
pub(crate) enum Input {
    Found(PathBuf),
    Unreadable(PathBuf, String),
}

/// Files in a folder that do not start like compiled Lua.
#[derive(Default)]
pub(crate) struct OtherFiles {
    pub(crate) count: usize,
    /// How many are named `.lua`, and so may be source text or another format.
    pub(crate) named_lua: usize,
    pub(crate) luajit: usize,
}

pub(crate) fn file_count(files: usize) -> String {
    match files {
        1 => "1 file".to_string(),
        _ => format!("{files} files"),
    }
}

pub(crate) fn luajit_count(files: usize) -> String {
    let verb = if files == 1 { "is" } else { "are" };
    format!(
        "{} {verb} LuaJIT bytecode, which luad doesn't read",
        file_count(files)
    )
}

/// What the start of a file says it is.
enum Kind {
    Bytecode,
    LuaJit,
    Other,
}

/// What a file starts like, with or without a `#!` line before it. A line that reaches the
/// size limit counts as bytecode, so that reading the file reports the limit.
fn kind_of(path: &Path) -> io::Result<Kind> {
    let limit = luad_core::limits::ResourceLimits::default().max_input_bytes as u64;
    let mut file = io::BufReader::new(fs::File::open(path)?.take(limit));
    if file.fill_buf()?.first() == Some(&b'#') {
        file.skip_until(b'\n')?;
    }
    let mut start = Vec::new();
    file.by_ref().take(4).read_to_end(&mut start)?;
    let at_limit = start.len() < 4 && file.get_ref().limit() == 0;
    Ok(if start == b"\x1bLua" || at_limit {
        Kind::Bytecode
    } else if start.starts_with(b"\x1bLJ") {
        Kind::LuaJit
    } else {
        Kind::Other
    })
}

/// What a folder holds, in reverse name order. Takes as many entries as there is `room` for,
/// and one more to show that there were too many.
fn entries(folder: &Path, room: usize) -> io::Result<Vec<PathBuf>> {
    let mut entries = fs::read_dir(folder)?
        .take(room + 1)
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by(|a, b| b.cmp(a));
    Ok(entries)
}

/// Add the compiled files below `folder` in name order. Links inside it are not followed,
/// because in an unpacked firmware image they can point outside it. `room` is how many more
/// paths this run may look at.
///
/// Returns whether everything was looked at.
pub(crate) fn collect(
    folder: &Path,
    room: &mut usize,
    inputs: &mut Vec<Input>,
    others: &mut OtherFiles,
) -> bool {
    let mut pending = match entries(folder, *room) {
        Ok(entries) => entries,
        Err(error) => {
            inputs.push(Input::Unreadable(folder.to_path_buf(), error.to_string()));
            return true;
        }
    };
    let mut added = pending.len();
    loop {
        match room.checked_sub(added) {
            Some(left) => *room = left,
            None => return false,
        }
        added = 0;
        let Some(path) = pending.pop() else {
            return true;
        };
        let found = fs::symlink_metadata(&path).and_then(|found| {
            let kind = found.file_type();
            if kind.is_dir() {
                let inside = entries(&path, *room)?;
                added = inside.len();
                pending.extend(inside);
            } else if kind.is_file() {
                let kind = kind_of(&path)?;
                if matches!(kind, Kind::Bytecode) {
                    inputs.push(Input::Found(path.clone()));
                    return Ok(());
                }
                others.count += 1;
                others.named_lua +=
                    usize::from(path.extension().is_some_and(|extension| extension == "lua"));
                others.luajit += usize::from(matches!(kind, Kind::LuaJit));
            }
            Ok(())
        });
        if let Err(error) = found {
            inputs.push(Input::Unreadable(path, error.to_string()));
        }
    }
}

pub(crate) type Failure = (ExitCode, String);

pub(crate) fn unreadable(error: &str) -> Failure {
    (ExitCode::IoError, format!("could not be read: {error}"))
}

/// Read a file as valid Lua 5.1 for the named command.
pub(crate) fn read(path: &Path, dialect: Option<&str>, command: &str) -> Result<Chunk, Failure> {
    let max_bytes = luad_core::limits::ResourceLimits::default().max_input_bytes;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| unreadable(&error.to_string()))?;
    let shown = path.to_string_lossy();
    let (chunk, ..) = super::parse_chunk_detailed(&shown, &bytes, false, dialect, false).map_err(
        |(code, diagnostic)| {
            let message = match (diagnostic, code) {
                (Some(diagnostic), _) => diagnostic.message,
                (None, ExitCode::LimitExceeded) => "is too large".to_string(),
                (None, _) => super::unread_reason(&bytes)
                    .unwrap_or("not a compiled Lua file luad can read")
                    .to_string(),
            };
            (code, message)
        },
    )?;
    if !luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
        let message = format!("{command} needs a Lua 5.1 file; this is {}", chunk.dialect);
        return Err((ExitCode::UnsupportedFormat, message));
    }
    if let Err(diagnostics) = luad_analysis::validate_for_analysis(&chunk) {
        let limit = diagnostics
            .iter()
            .any(|d| super::classify_diagnostic(d) == ExitCode::LimitExceeded);
        let (code, problem) = if limit {
            (ExitCode::LimitExceeded, "reached a limit in validation")
        } else {
            (ExitCode::InvalidInput, "failed validation")
        };
        let message = format!("{problem} as {}; run luad validate", chunk.dialect);
        return Err((code, message));
    }
    Ok(chunk)
}
