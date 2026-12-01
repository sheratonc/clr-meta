//! Signature decoding against System.Reflection.Metadata: every line of
//! tests/vectors/signatures.txt holds a hand-written blob and the text (or
//! "error") that SRM's SignatureDecoder produced for it, with clr-meta's
//! type provider, in the context of tests/fixtures/sample.dll.
//! `python ci/compare.py vectors` re-derives the expectations from SRM.

use std::path::PathBuf;

use clr_meta::Assembly;

fn path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel)
}

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn signatures_decode_like_system_reflection_metadata() {
    let data = std::fs::read(path("tests/fixtures/sample.dll")).unwrap();
    let asm = Assembly::parse(&data).unwrap();
    let text = std::fs::read_to_string(path("tests/vectors/signatures.txt")).unwrap();

    let mut checked = 0;
    let mut failures = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') {
            continue;
        }
        let Some((input, expected)) = line.split_once(" => ") else {
            continue;
        };
        let (kind, blob) = input.split_once(' ').unwrap();
        let got = match asm.signature_blob_text(kind, &hex(blob)) {
            Ok(s) => s,
            Err(_) => "error".to_string(),
        };
        if got != expected {
            failures.push(format!(
                "{input}\n    srm:      {expected}\n    clr-meta: {got}"
            ));
        }
        checked += 1;
    }
    assert!(checked >= 130, "only {checked} vectors");
    assert!(
        failures.is_empty(),
        "{} of {checked} vectors differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
