//! `luad convert` for a whole folder of Lua 5.1 files.

use std::collections::{BTreeMap, BTreeSet};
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
    // A format luad doesn't know is one mistake, not one for every file.
    let unknown_format = |report_errors| {
        let named = args.dialect.as_deref();
        match super::parse_chunk_detailed(&args.file, &[], false, named, report_errors) {
            // Every known format goes on to find that the input is too short.
            Err((code @ (ExitCode::UsageError | ExitCode::UnsupportedFormat), None))
                if named.is_some() =>
            {
                Some(code)
            }
            _ => None,
        }
    };
    if let Some(code) = unknown_format(false) {
        unknown_format(true);
        return Ok(code);
    }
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
            "{} holds no compiled Lua. It has {}, {} named .lua{}",
            args.file,
            file_count(others.count),
            others.named_lua,
            match others.luajit {
                0 => String::new(),
                files => format!(". {}", luajit_count(files)),
            }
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

    let mut made = BTreeSet::from([to.clone()]);
    let mut converted: BTreeMap<String, usize> = BTreeMap::new();
    let mut first_failure = None;
    let mut failed = 0;
    let mut with_trailing_bytes = 0;
    let mut with_whole_floats = 0;
    for input in inputs {
        let (path, result) = match input {
            Input::Found(path) => {
                let result = convert_one(args, &path, from, to, &mut made);
                (path, result)
            }
            Input::Unreadable(path, error) => (path, Err(unreadable(&error))),
        };
        match result {
            Ok(done) => {
                *converted.entry(done.dialect).or_default() += 1;
                with_trailing_bytes += usize::from(done.has_trailing_bytes);
                with_whole_floats += usize::from(done.has_whole_floats);
            }
            Err((code, message)) => {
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
        with_whole_floats,
        failed,
        others,
    };
    match summary.write(args, writer) {
        // Nothing reads the summary, but the exit code still says whether a file failed.
        Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(code),
        written => written.map(|()| code),
    }
}

fn file_count(files: usize) -> String {
    match files {
        1 => "1 file".to_string(),
        _ => format!("{files} files"),
    }
}

fn luajit_count(files: usize) -> String {
    let verb = if files == 1 { "is" } else { "are" };
    format!(
        "{} {verb} LuaJIT bytecode, which luad doesn't read",
        file_count(files)
    )
}

struct Summary {
    /// Files converted, by the profile they were read as.
    converted: BTreeMap<String, usize>,
    with_trailing_bytes: usize,
    with_whole_floats: usize,
    failed: usize,
    others: OtherFiles,
}

impl Summary {
    fn write(&self, args: &ConvertArgs, writer: &mut impl Write) -> io::Result<()> {
        for (dialect, files) in &self.converted {
            writeln!(
                writer,
                "Converted {} from {dialect} to lua5.1, {}-byte size_t.",
                file_count(*files),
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
                "Left out the bytes after the end of the chunk in {}.",
                file_count(self.with_trailing_bytes)
            )?;
        }
        if self.with_whole_floats > 0 {
            writeln!(
                writer,
                "Whole numbers stored as floats though they fit an integer, like 1.0, are in {}. A decompiler can leave out the .0, because stock Lua 5.1 stores 1 and 1.0 alike.",
                file_count(self.with_whole_floats)
            )?;
        }
        if self.failed > 0 {
            writeln!(
                writer,
                "{} could not be converted.",
                file_count(self.failed)
            )?;
        }
        if self.others.count > 0 {
            writeln!(
                writer,
                "Skipped {} without compiled Lua, {} named .lua.",
                file_count(self.others.count),
                self.others.named_lua
            )?;
        }
        if self.others.luajit > 0 {
            writeln!(writer, "{}.", luajit_count(self.others.luajit))?;
        }
        writer.flush()
    }
}

/// Create `folder` and the folders above it that this run has not made. One that is already
/// there was made under another name, which a disk that ignores case takes for the same, and
/// sharing it would mix the files of two folders.
fn make_folder(folder: &Path, made: &mut BTreeSet<PathBuf>) -> io::Result<()> {
    if made.contains(folder) {
        return Ok(());
    }
    if let Some(above) = folder.parent() {
        make_folder(above, made)?;
    }
    fs::create_dir(folder).map_err(|error| match error.kind() {
        io::ErrorKind::AlreadyExists => io::Error::new(
            error.kind(),
            format!(
                "'{}' already exists; this disk may treat two of the folder names as the same",
                folder.display()
            ),
        ),
        _ => error,
    })?;
    made.insert(folder.to_path_buf());
    Ok(())
}

/// What there is to say about a converted file.
struct Converted {
    /// The profile it was read as.
    dialect: String,
    /// Whether bytes after the chunk were left out.
    has_trailing_bytes: bool,
    has_whole_floats: bool,
}

fn convert_one(
    args: &ConvertArgs,
    path: &Path,
    from: &Path,
    to: &Path,
    made: &mut BTreeSet<PathBuf>,
) -> Result<Converted, Failure> {
    let chunk = read(path, args.dialect.as_deref(), "convert")?;
    let dialect = chunk.dialect.clone();
    let has_trailing_bytes = chunk.trailing_bytes.is_some();
    let has_whole_floats = luad_dialect_lua51::whole_number_floats(&chunk) > 0;
    let copy = match luad_dialect_lua51::write_stock_chunk_lua51(chunk, args.size_t) {
        Ok(copy) => copy,
        Err(error) => return Err((ExitCode::UnsupportedFormat, error.to_string())),
    };
    let output = to.join(path.strip_prefix(from).unwrap_or(path));
    output
        .parent()
        .map_or(Ok(()), |folder| make_folder(folder, made))
        .and_then(|()| super::write_new_file(&output, &copy))
        .map_err(|error| {
            let message = format!("could not write '{}': {error}", output.display());
            (ExitCode::IoError, message)
        })?;
    Ok(Converted {
        dialect,
        has_trailing_bytes,
        has_whole_floats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a disk that ignores case, `a` is already there once `A` was made.
    #[test]
    fn a_folder_this_run_did_not_make_is_refused() {
        let dir = std::env::temp_dir().join(format!("luad-make-folder-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let mut made = BTreeSet::from([dir.clone()]);
        make_folder(&dir.join("A/b"), &mut made).unwrap();
        make_folder(&dir.join("A/c"), &mut made).unwrap();
        fs::create_dir(dir.join("there")).unwrap();
        let errors = ["there", "there/b"].map(|folder| {
            make_folder(&dir.join(folder), &mut made)
                .unwrap_err()
                .kind()
        });
        let inside = dir.join("there/b").exists();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(errors, [io::ErrorKind::AlreadyExists; 2]);
        assert!(!inside);
    }
}
