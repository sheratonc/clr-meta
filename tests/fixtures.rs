//! End-to-end golden tests: the output for the fixtures in tests/fixtures
//! (sample.dll and sample.exe from sample.cs, edge.dll from edge.il, all
//! rebuilt by build.cmd) is compared byte for byte with tests/expected.
//! Run with BLESS=1 to rewrite the expected files after a deliberate change.

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

const CASES: &[(&str, &[&str])] = &[
    ("summary.txt", &["--summary", "sample.dll"]),
    ("summary-exe.txt", &["--summary", "sample.exe"]),
    ("types.txt", &["--types", "sample.dll"]),
    (
        "types-filter.txt",
        &["--type", "Sample.Collections", "sample.dll"],
    ),
    (
        "types-color.txt",
        &["--color", "always", "-t", "Sample.Calculator", "sample.dll"],
    ),
    (
        "summary-color.txt",
        &["--color", "always", "--summary", "sample.dll"],
    ),
    ("refs.txt", &["--refs", "sample.dll"]),
    ("strings.txt", &["--strings", "sample.dll"]),
    (
        "il-add.txt",
        &["--il", "Sample.Calculator::Add", "sample.dll"],
    ),
    (
        "il-guard.txt",
        &["--il", "Sample.Native.Errors::Guard", "sample.dll"],
    ),
    (
        "il-classify.txt",
        &["--il", "Sample.Calculator::Classify", "sample.dll"],
    ),
    (
        "il-pinned.txt",
        &["--il", "Sample.Native.Interop::Pinned", "sample.dll"],
    ),
    (
        "il-vararg.txt",
        &["--il", "Sample.Calculator::SumOfThree", "sample.dll"],
    ),
    (
        "il-generic.txt",
        &[
            "--il",
            "Sample.Collections.Algorithms::MaxOfInts",
            "sample.dll",
        ],
    ),
    (
        "il-ctor.txt",
        &["--il", "Sample.Circle::.ctor", "sample.dll"],
    ),
    ("canonical.txt", &["--canonical", "sample.dll"]),
    ("canonical-il.txt", &["--canonical-il", "sample.dll"]),
    ("canonical-exe.txt", &["--canonical", "sample.exe"]),
    ("edge-types.txt", &["--types", "edge.dll"]),
    ("edge-refs.txt", &["--refs", "edge.dll"]),
    ("edge-canonical.txt", &["--canonical", "edge.dll"]),
    ("edge-canonical-il.txt", &["--canonical-il", "edge.dll"]),
    (
        "edge-il-protected.txt",
        &["--il", "Edge.Shapes::Protected", "edge.dll"],
    ),
    (
        "edge-il-pinned.txt",
        &["--il", "Edge.Shapes::Pinned", "edge.dll"],
    ),
    (
        "edge-il-vararg.txt",
        &["--il", "<Module>::CallTotal", "edge.dll"],
    ),
];

#[test]
fn outputs_match_the_expected_files() {
    let bless = std::env::var_os("BLESS").is_some();
    let mut failures = Vec::new();
    for (expected_name, args) in CASES {
        let args: Vec<String> = args
            .iter()
            .map(|a| {
                if a.ends_with(".dll") || a.ends_with(".exe") {
                    root()
                        .join("tests/fixtures")
                        .join(a)
                        .to_string_lossy()
                        .into_owned()
                } else {
                    a.to_string()
                }
            })
            .collect();
        let out = Command::new(env!("CARGO_BIN_EXE_clr-meta"))
            .args(&args)
            .env_remove("NO_COLOR")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let path = root().join("tests/expected").join(expected_name);
        if bless {
            std::fs::write(&path, &out.stdout).unwrap();
            continue;
        }
        let expected = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: {e} (run with BLESS=1 to create it)", path.display()));
        if expected != out.stdout {
            let got = String::from_utf8_lossy(&out.stdout);
            let want = String::from_utf8_lossy(&expected);
            let line = got
                .lines()
                .zip(want.lines())
                .position(|(a, b)| a != b)
                .unwrap_or(got.lines().count().min(want.lines().count()));
            failures.push(format!(
                "{expected_name}: first difference at line {}\n  expected: {:?}\n  got:      {:?}",
                line + 1,
                want.lines().nth(line).unwrap_or("<end>"),
                got.lines().nth(line).unwrap_or("<end>")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
