//! Finding and reading the compiled Lua files in a folder.

use std::fmt::Display;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};

use colored::Colorize;
use luad_core::envelope::JsonlRecordContext;

use crate::exit_codes::ExitCode;

/// Name a problem on stderr. The run goes on when nothing reads it, as after `2>&1 | head`,
/// because the other files still matter.
pub(crate) fn report(problem: impl Display) {
    let _ = writeln!(io::stderr(), "{}: {problem}", "error".red());
}

/// Most files and folders that one run looks at, as for `--input-list`.
pub(crate) const MAX_PATHS: usize = 1_000_000;

/// Something to read, or a path that could not be opened to find out what it is.
pub(crate) enum Input {
    /// A path from the command line or an input list. `-` is standard input.
    Named(String),
    Found(PathBuf),
    Unreadable(PathBuf, String),
}

/// Files in a folder that do not start like compiled Lua.
#[derive(Default)]
pub(crate) struct OtherFiles {
    pub(crate) count: usize,
    /// How many are named `.lua`, and so may be source text or another format.
    pub(crate) named_lua: usize,
}

/// Whether a file starts like a compiled chunk, with or without a `#!` line before it.
fn starts_like_bytecode(path: &Path) -> io::Result<bool> {
    let limit = luad_core::limits::ResourceLimits::default().max_input_bytes as u64;
    let mut file = io::BufReader::new(fs::File::open(path)?.take(limit));
    if file.fill_buf()?.first() == Some(&b'#') {
        file.skip_until(b'\n')?;
    }
    let mut start = Vec::new();
    file.take(4).read_to_end(&mut start)?;
    Ok(start == b"\x1bLua")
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
            } else if kind.is_file() && starts_like_bytecode(&path)? {
                inputs.push(Input::Found(path.clone()));
            } else if kind.is_file() {
                others.count += 1;
                others.named_lua +=
                    usize::from(path.extension().is_some_and(|extension| extension == "lua"));
            }
            Ok(())
        });
        if let Err(error) = found {
            inputs.push(Input::Unreadable(path, error.to_string()));
        }
    }
}

pub(crate) type Failure = (ExitCode, String, Box<JsonlRecordContext>);

pub(crate) fn unreadable(error: &str) -> Failure {
    let context = Box::new(JsonlRecordContext::failed_read());
    (
        ExitCode::IoError,
        format!("could not be read: {error}"),
        context,
    )
}

/// Read `found`, or what `path` names when it was given by the user, as valid Lua 5.1 for
/// the named command.
pub(crate) fn read(
    path: &str,
    found: Option<&Path>,
    dialect: Option<&str>,
    command: &str,
) -> Result<(luad_core::model::Chunk, JsonlRecordContext), Failure> {
    let max_bytes = luad_core::limits::ResourceLimits::default().max_input_bytes;
    let failed = || Box::new(JsonlRecordContext::failed_read());
    let bytes = match found {
        // The shown path can differ from the real one when a name is not UTF-8.
        Some(found) => {
            let mut bytes = Vec::new();
            fs::File::open(found)
                .and_then(|file| file.take(max_bytes as u64 + 1).read_to_end(&mut bytes))
                .map_err(|error| unreadable(&error.to_string()))?;
            bytes
        }
        None => super::read_input_bytes_with_reporting(path, false).map_err(|code| match code {
            ExitCode::LimitExceeded => (code, "is too large".to_string(), failed()),
            _ => (code, "could not be read".to_string(), failed()),
        })?,
    };
    let (chunk, identity, _, interpretation) = super::parse_chunk_detailed(
        path, &bytes, false, dialect, false,
    )
    .map_err(|(code, diagnostic)| {
        let message = match (diagnostic, code) {
            (Some(diagnostic), _) => diagnostic.message,
            (None, ExitCode::LimitExceeded) => "is too large".to_string(),
            (None, _) => "not a compiled Lua file luad can read".to_string(),
        };
        (code, message, failed())
    })?;
    let context = JsonlRecordContext::successful(identity, interpretation);
    if !luad_dialect_lua51::is_lua51_profile(&chunk.dialect) {
        let message = format!("{command} needs a Lua 5.1 file; this is {}", chunk.dialect);
        return Err((ExitCode::UnsupportedFormat, message, Box::new(context)));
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
        return Err((code, message, Box::new(context)));
    }
    Ok((chunk, context))
}
