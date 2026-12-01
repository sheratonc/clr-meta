//! Command-line behaviour: views, filters, colors and exit codes.

use std::path::PathBuf;
use std::process::{Command, Output};

fn fixture(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn run_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_clr-meta"));
    cmd.args(args).env_remove("NO_COLOR");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run(args: &[&str]) -> Output {
    run_env(args, &[])
}

fn stdout(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn default_view_is_summary_then_types() {
    let text = stdout(&[&fixture("sample.dll")]);
    let summary = text.find("CLR header").expect("summary");
    let types = text
        .find("public abstract sealed class Sample.Calculator")
        .expect("types");
    assert!(summary < types, "{text}");
    assert!(
        text.ends_with("26 types, 63 methods, 40 fields\n"),
        "{text}"
    );
}

#[test]
fn summary_reports_the_cli_header_and_every_table() {
    let text = stdout(&["--summary", &fixture("sample.dll")]);
    assert!(text.contains("flags            : 0x00000009 (IL-only, strong-name signed)"));
    assert!(text.contains("Version=1.2.0.0, Culture=neutral, PublicKeyToken=929b54a689e39587"));
    assert!(text.contains("signature        : BSJB at file offset 0x804"));
    for stream in ["#~ ", "#Strings", "#US", "#GUID", "#Blob"] {
        assert!(text.contains(&format!("  {stream}")), "{stream}: {text}");
    }
    assert!(
        text.contains("  02  TypeDef                      27        14"),
        "{text}"
    );
    assert!(text.contains("467 rows in 30 tables"), "{text}");
}

#[test]
fn exe_fixture_has_an_entry_point_and_32_bit_preferred() {
    let text = stdout(&["-s", &fixture("sample.exe")]);
    assert!(
        text.contains("(IL-only, 32-bit required, strong-name signed, 32-bit preferred)"),
        "{text}"
    );
    assert!(
        text.contains("entry point      : 0x0600001b (Sample.App.Program::Main)"),
        "{text}"
    );
}

#[test]
fn type_filter_selects_types_by_substring() {
    let text = stdout(&["--type", "Sample.Collections", &fixture("sample.dll")]);
    assert!(text.contains("Sample.Collections.Registry`1<T>"), "{text}");
    assert!(!text.contains("Sample.Calculator"), "{text}");
    assert!(
        !text.contains("CLR header"),
        "--type alone shows only types"
    );
    assert!(text.ends_with("6 types, 22 methods, 10 fields\n"), "{text}");

    let missing = run(&["-t", "NoSuchType", &fixture("sample.dll")]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(stderr(&missing).contains("no type matches 'NoSuchType'"));
}

#[test]
fn signatures_are_decoded_with_parameter_names() {
    let text = stdout(&["-t", "Sample.Calculator", &fixture("sample.dll")]);
    assert!(
        text.contains("public static int32 Add(int32 a, int32 b)"),
        "{text}"
    );
    assert!(
        text.contains("public static vararg int32 Sum(int32 count)"),
        "{text}"
    );
    let text = stdout(&["-t", "Registry`1", &fixture("sample.dll")]);
    assert!(
        text.contains("public class [mscorlib]System.Collections.Generic.List`1<!T> Get()"),
        "{text}"
    );
    assert!(
        text.contains("public !!TOut Convert<TOut>(class [mscorlib]System.Func`2<!T,!!TOut> convert, int32 index)"),
        "{text}"
    );
}

#[test]
fn refs_group_member_references_by_target() {
    let text = stdout(&["--refs", &fixture("sample.dll")]);
    assert!(text.contains("  mscorlib 4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089"));
    assert!(text.contains("  [mscorlib] (54 references)"), "{text}");
    assert!(text.contains("  this module (15 references)"), "{text}");
    assert!(text.contains("method vararg int32 Sum(int32, ..., int32, int32, int32)"));
    assert!(text.contains("  kernel32.dll (1 P/Invoke import)"));
}

#[test]
fn strings_lists_the_user_string_heap() {
    let text = stdout(&["--strings", &fixture("sample.dll")]);
    assert!(
        text.starts_with("User strings (#US, 11 strings, 176 bytes)\n"),
        "{text}"
    );
    assert!(text.contains("  0x70000001  \"zero\"\n"), "{text}");
    assert!(
        text.contains("\"done ✓ \\\"quoted\\\"\\ttabbed\""),
        "{text}"
    );
}

#[test]
fn il_disassembles_every_overload() {
    let text = stdout(&[
        "--il",
        "Sample.Native.Errors::Guard",
        &fixture("sample.dll"),
    ]);
    assert!(text.contains("fat header (12 bytes)"), "{text}");
    assert!(text.contains(".try IL_0000 to IL_0011 filter IL_0011 handler IL_0031 to IL_0045"));
    assert!(text.contains("catch [mscorlib]System.InvalidOperationException"));
    assert!(text.contains("ldstr        \"filtered: \""), "{text}");

    let text = stdout(&["--il", "Sample.Circle::.ctor", &fixture("sample.dll")]);
    assert_eq!(text.matches(".method ").count(), 1);

    let abs = stdout(&["--il", "Sample.Shape::get_Area", &fixture("sample.dll")]);
    assert!(
        abs.contains("no body (abstract, extern or runtime-provided)"),
        "{abs}"
    );

    for (target, msg) in [
        ("Nope::M", "no type named 'Nope'"),
        ("Sample.Calculator::Nope", "has no method named 'Nope'"),
    ] {
        let out = run(&["--il", target, &fixture("sample.dll")]);
        assert_eq!(out.status.code(), Some(1), "{target}");
        assert!(stderr(&out).contains(msg), "{target}: {}", stderr(&out));
    }
    assert_eq!(
        run(&["--il", "NoColons", &fixture("sample.dll")])
            .status
            .code(),
        Some(2)
    );
}

#[test]
fn errors_use_distinct_exit_codes() {
    assert_eq!(
        run(&[]).status.code(),
        Some(2),
        "missing file is a usage error"
    );
    assert_eq!(run(&["--bogus", "x"]).status.code(), Some(2));
    assert_eq!(run(&["a", "b"]).status.code(), Some(2));
    assert_eq!(run(&["--type"]).status.code(), Some(2));

    let missing = run(&["no-such-file.dll"]);
    assert_eq!(missing.status.code(), Some(1));

    let not_pe = run(&[file!()]);
    assert_eq!(not_pe.status.code(), Some(1));
    assert!(
        stderr(&not_pe).contains("not a PE file"),
        "{}",
        stderr(&not_pe)
    );
}

#[test]
fn native_pe_files_are_not_dotnet_assemblies() {
    // The test binary itself is a native executable on every platform; on
    // Windows it is a PE file without a CLI header.
    let exe = env!("CARGO_BIN_EXE_clr-meta");
    let out = run(&[exe]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    if cfg!(windows) {
        assert!(
            err.contains("not a .NET assembly (no CLR runtime header in data directory 14)"),
            "{err}"
        );
    } else {
        assert!(err.contains("not a PE file"), "{err}");
    }
}

#[test]
fn help_and_version() {
    assert!(stdout(&["--help"]).contains("Usage: clr-meta [OPTIONS] <FILE>"));
    assert_eq!(
        stdout(&["--version"]),
        format!("clr-meta {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn color_is_opt_in_outside_a_terminal() {
    let file = fixture("sample.dll");
    assert!(
        !stdout(&[&file]).contains('\x1b'),
        "piped output must stay plain"
    );
    let colored = stdout(&["--color", "always", "-t", "Calculator", &file]);
    assert!(colored.contains("\x1b[32mAdd\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[36m0x0000206f\x1b[0m"), "{colored}");
    assert!(!stdout(&["--color", "never", &file]).contains('\x1b'));
    assert!(!stdout(&["--color=never", &file]).contains('\x1b'));
    assert_eq!(run(&["--color", "rainbow", &file]).status.code(), Some(2));

    // NO_COLOR only affects auto; output to a pipe is plain either way.
    let out = run_env(&["--color", "auto", &file], &[("NO_COLOR", "1")]);
    assert!(!String::from_utf8_lossy(&out.stdout).contains('\x1b'));
    // --canonical never colors.
    assert!(!stdout(&["--canonical", "--color", "always", &file]).contains('\x1b'));
}

#[test]
fn views_combine_in_a_fixed_order() {
    let text = stdout(&["--strings", "--refs", &fixture("sample.dll")]);
    let refs = text.find("Assembly references").unwrap();
    let strings = text.find("User strings").unwrap();
    assert!(refs < strings);
}
