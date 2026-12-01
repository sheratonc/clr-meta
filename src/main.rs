use std::io::{IsTerminal, Write};
use std::process::ExitCode;

use clr_meta::Assembly;
use clr_meta::output::{self, Style, TypeFilter};

const USAGE: &str = "\
Read .NET assembly metadata straight from the bytes: no .NET runtime needed.

Usage: clr-meta [OPTIONS] <FILE>

Views (default: --summary and --types):
  -s, --summary            CLR header, metadata root, streams and table row counts
      --types              Every type with its fields, methods, properties and events
  -r, --refs               Assembly, module and member references, grouped by target
  -u, --strings            User strings from the #US heap
      --il <TYPE::METHOD>  Method body header and IL disassembly (every overload)
      --canonical          One line per row, in the format ci/checker prints
                           from System.Reflection.Metadata

Options:
  -t, --type <NAME>        Only list types whose full name contains NAME
      --color <WHEN>       Color output: auto (default), always, never
  -h, --help               Print this help
  -V, --version            Print the version";

#[derive(Default)]
struct Args {
    file: String,
    summary: bool,
    types: bool,
    refs: bool,
    strings: bool,
    il: Option<String>,
    canonical: bool,
    canonical_il: bool,
    type_filter: Option<String>,
    color: Color,
}

#[derive(Clone, Copy, Default)]
enum Color {
    #[default]
    Auto,
    Always,
    Never,
}

impl Color {
    /// `auto` colors only an interactive terminal, honouring NO_COLOR.
    fn enabled(self) -> bool {
        match self {
            Color::Always => true,
            Color::Never => false,
            Color::Auto => {
                std::io::stdout().is_terminal()
                    && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
                    && (cfg!(not(windows))
                        || std::env::var_os("WT_SESSION").is_some()
                        || std::env::var_os("TERM").is_some()
                        || enable_windows_vt())
            }
        }
    }
}

/// Turns on ANSI escape processing for the Windows console.
#[cfg(windows)]
fn enable_windows_vt() -> bool {
    use std::os::windows::io::AsRawHandle;
    unsafe extern "system" {
        fn GetConsoleMode(handle: *mut core::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(handle: *mut core::ffi::c_void, mode: u32) -> i32;
    }
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
    let handle = std::io::stdout().as_raw_handle();
    let mut mode = 0u32;
    // SAFETY: plain Win32 calls on this process's stdout handle.
    unsafe {
        GetConsoleMode(handle.cast(), &mut mode) != 0
            && (mode & ENABLE_VIRTUAL_TERMINAL_PROCESSING != 0
                || SetConsoleMode(handle.cast(), mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0)
    }
}

#[cfg(not(windows))]
fn enable_windows_vt() -> bool {
    false
}

enum Parsed {
    Run(Args),
    Exit(String),
}

fn parse_args(raw: impl Iterator<Item = String>) -> Result<Parsed, String> {
    let mut args = Args::default();
    let mut file = None;
    let mut raw = raw.peekable();

    while let Some(arg) = raw.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<String, String> {
            inline
                .clone()
                .or_else(|| raw.next())
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match flag.as_str() {
            "-h" | "--help" => return Ok(Parsed::Exit(USAGE.to_string())),
            "-V" | "--version" => {
                return Ok(Parsed::Exit(format!(
                    "clr-meta {}",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            // Undocumented: the opcode table, for ci/compare.py.
            "--canonical-opcodes" => {
                let mut out = String::new();
                for op in clr_meta::il::OPCODES {
                    out.push_str(&format!(
                        "{:04x} {} {}
",
                        op.value,
                        op.name,
                        op.operand.name()
                    ));
                }
                return Ok(Parsed::Exit(out.trim_end().to_string()));
            }
            "-s" | "--summary" => args.summary = true,
            "--types" => args.types = true,
            "-r" | "--refs" => args.refs = true,
            "-u" | "--strings" => args.strings = true,
            "--canonical" => args.canonical = true,
            // Undocumented: method bodies and raw IL, for ci/compare.py.
            "--canonical-il" => args.canonical_il = true,
            "--il" => {
                let v = value("--il")?;
                if !v.contains("::") {
                    return Err(format!("--il needs TYPE::METHOD, got '{v}'"));
                }
                args.il = Some(v);
            }
            "-t" | "--type" => args.type_filter = Some(value("--type")?),
            "--color" => {
                args.color = match value("--color")?.as_str() {
                    "auto" => Color::Auto,
                    "always" => Color::Always,
                    "never" => Color::Never,
                    v => {
                        return Err(format!(
                            "invalid --color '{v}' (expected auto, always or never)"
                        ));
                    }
                };
            }
            s if s.starts_with('-') && s.len() > 1 => return Err(format!("unknown option '{s}'")),
            _ if file.is_none() => file = Some(arg),
            _ => return Err(format!("unexpected argument '{arg}'")),
        }
    }

    args.file = file.ok_or("missing input file")?;
    let any_view = args.summary
        || args.types
        || args.refs
        || args.strings
        || args.il.is_some()
        || args.canonical
        || args.canonical_il;
    if !any_view {
        if args.type_filter.is_some() {
            args.types = true;
        } else {
            args.summary = true;
            args.types = true;
        }
    }
    Ok(Parsed::Run(args))
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(Parsed::Run(args)) => args,
        Ok(Parsed::Exit(text)) => {
            println!("{text}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("clr-meta: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("clr-meta: {}: {e}", args.file);
            ExitCode::from(1)
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let data = std::fs::read(&args.file).map_err(|e| e.to_string())?;
    let asm = Assembly::parse(&data).map_err(|e| e.to_string())?;
    let style = Style {
        color: !args.canonical && !args.canonical_il && args.color.enabled(),
    };
    let filter = TypeFilter {
        pattern: args.type_filter.as_deref(),
    };
    output::ensure_types_exist(&asm, &filter).map_err(|e| e.to_string())?;

    let mut sections: Vec<String> = Vec::new();
    if args.summary {
        let name = std::path::Path::new(&args.file)
            .file_name()
            .map_or_else(|| args.file.clone(), |n| n.to_string_lossy().into_owned());
        sections.push(output::summary(&asm, &name, style));
    }
    if args.types {
        let (text, counts) = output::types(&asm, &filter, style);
        let mut text = text;
        if !text.is_empty() {
            text.push('\n');
        }
        let n = |count: usize, one: &str, many: &str| {
            format!("{count} {}", if count == 1 { one } else { many })
        };
        text.push_str(&style.paint(
            &format!(
                "{}, {}, {}",
                n(counts.types, "type", "types"),
                n(counts.methods, "method", "methods"),
                n(counts.fields, "field", "fields")
            ),
            output::DIM,
        ));
        text.push('\n');
        sections.push(text);
    }
    if args.refs {
        sections.push(output::refs(&asm, style));
    }
    if args.strings {
        sections.push(output::strings(&asm, style));
    }
    if let Some(target) = &args.il {
        sections.push(clr_meta::il::render(&asm, target, style).map_err(|e| e.to_string())?);
    }
    if args.canonical {
        sections.push(clr_meta::canonical::render(&asm));
    }
    if args.canonical_il {
        sections.push(clr_meta::il::canonical(&asm));
    }

    let text = sections.join("\n");
    let mut stdout = std::io::stdout().lock();
    match stdout.write_all(text.as_bytes()) {
        // Piping into `head` closes stdout early; that is not an error.
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other.map_err(|e| e.to_string()),
    }
}
