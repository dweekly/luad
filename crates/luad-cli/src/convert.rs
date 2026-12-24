//! `luad convert` for a whole folder of Lua 5.1 files.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::args::ConvertArgs;
use crate::exit_codes::ExitCode;
use crate::folder::{collect, read, report, unreadable, Failure, Input, OtherFiles, MAX_PATHS};

/// Writes a standard copy of every compiled file below `args.file` to the same place below
/// `args.output`, which must not exist yet. A file that can't be converted is reported and
/// the others are still written.
pub(crate) fn convert_folder(args: &ConvertArgs, writer: &mut impl Write) -> io::Result<ExitCode> {
    let from = Path::new(&args.file);
    // Without a final `/`, which would create the folder that a dangling link points to.
    let to = &Path::new(&args.output).components().collect::<PathBuf>();
    let mut inputs = Vec::new();
    let mut others = OtherFiles::default();
    // Everything is found first, so an output folder inside the input is not converted again.
    if !collect(from, &mut MAX_PATHS.clone(), &mut inputs, &mut others) {
        report(format_args!(
            "{} holds more than {MAX_PATHS} files and folders",
            args.file
        ));
        return Ok(ExitCode::LimitExceeded);
    }
    if inputs.is_empty() {
        report(format_args!(
            "{} holds no compiled Lua, only {} other files, {} of them named .lua",
            args.file, others.count, others.named_lua
        ));
        return Ok(ExitCode::InvalidInput);
    }
    if let Err(error) = fs::create_dir(to) {
        report(format_args!(
            "could not create the folder '{}': {error}",
            args.output
        ));
        return Ok(ExitCode::IoError);
    }

    let mut converted: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_failure = None;
    let mut failed = 0;
    let mut with_trailing_bytes = 0;
    for input in inputs {
        let (path, result) = match input {
            Input::Found(path) => {
                let result = convert_one(args, &path, from, to);
                (path, result)
            }
            Input::Unreadable(path, error) => (path, Err(unreadable(&error))),
            Input::Named(path) => {
                let result = convert_one(args, Path::new(&path), from, to);
                (path.into(), result)
            }
        };
        match result {
            Ok((dialect, has_trailing_bytes)) => {
                *converted.entry(dialect).or_default() += 1;
                with_trailing_bytes += usize::from(has_trailing_bytes);
            }
            Err((code, message, _)) => {
                report(format_args!("{}: {message}", path.display()));
                first_failure.get_or_insert(code);
                failed += 1;
            }
        }
    }

    let code = first_failure.unwrap_or(ExitCode::Success);
    let summary = Summary {
        converted,
        with_trailing_bytes,
        failed,
        others,
    };
    match summary.write(args, writer) {
        // Nothing reads the summary, but the exit code still says whether a file failed.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(code),
        written => written.map(|()| code),
    }
}

struct Summary {
    /// Files converted, by the profile they were read as.
    converted: BTreeMap<String, usize>,
    with_trailing_bytes: usize,
    failed: usize,
    others: OtherFiles,
}

impl Summary {
    fn write(&self, args: &ConvertArgs, writer: &mut impl Write) -> io::Result<()> {
        for (dialect, files) in &self.converted {
            writeln!(
                writer,
                "Converted {files} files from {dialect} to lua5.1, {}-byte size_t.",
                args.size_t
            )?;
        }
        if !self.converted.is_empty() {
            writeln!(
                writer,
                "The copies are in {}. Instructions, constants and debug data match the originals.",
                args.output
            )?;
        }
        if self.with_trailing_bytes > 0 {
            writeln!(
                writer,
                "Left out the bytes after the end of the chunk in {} files.",
                self.with_trailing_bytes
            )?;
        }
        if self.failed > 0 {
            writeln!(writer, "{} files could not be converted.", self.failed)?;
        }
        if self.others.count > 0 {
            writeln!(
                writer,
                "Skipped {} files that aren't compiled Lua, {} of them named .lua.",
                self.others.count, self.others.named_lua
            )?;
        }
        writer.flush()
    }
}

/// Returns the profile the file was read as, and whether bytes after the chunk were left out.
fn convert_one(
    args: &ConvertArgs,
    path: &Path,
    from: &Path,
    to: &Path,
) -> Result<(String, bool), Failure> {
    let shown = path.to_string_lossy();
    let (chunk, context) = read(&shown, Some(path), args.dialect.as_deref(), "convert")?;
    let dialect = chunk.dialect.clone();
    let has_trailing_bytes = chunk.trailing_bytes.is_some();
    let failure = |code, message| (code, message, Box::new(context));
    let copy = match luad_dialect_lua51::write_stock_chunk_lua51(chunk, args.size_t) {
        Ok(copy) => copy,
        Err(error) => return Err(failure(ExitCode::UnsupportedFormat, error.to_string())),
    };
    let output = to.join(path.strip_prefix(from).unwrap_or(path));
    output
        .parent()
        .map_or(Ok(()), fs::create_dir_all)
        .and_then(|()| super::write_new_file(&output, &copy))
        .map_err(|error| {
            let message = format!("could not write '{}': {error}", output.display());
            failure(ExitCode::IoError, message)
        })?;
    Ok((dialect, has_trailing_bytes))
}
