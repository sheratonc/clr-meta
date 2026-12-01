//! Table stream layouts that compilers rarely emit, produced by re-encoding
//! the fixture: 4-byte heap indexes, the extra-data flag, the uncompressed
//! `#-` stream, `#JTD` minimal deltas and the `*Ptr` indirection tables.
//!
//! Set CLR_META_SYNTHETIC_OUT=<dir> to also write the rewritten files there,
//! so `ci/compare.py run <dir>` can check them against System.Reflection.Metadata.

mod common;

use clr_meta::Assembly;
use clr_meta::output::{Style, TypeFilter};
use common::{Layout, load, rewrite};

fn canonical(data: &[u8]) -> String {
    clr_meta::canonical::render(&Assembly::parse(data).unwrap())
}

fn canonical_il(data: &[u8]) -> String {
    clr_meta::il::canonical(&Assembly::parse(data).unwrap())
}

fn summary(data: &[u8]) -> String {
    clr_meta::output::summary(
        &Assembly::parse(data).unwrap(),
        "x.dll",
        Style { color: false },
    )
}

fn keep(name: &str, data: &[u8]) {
    if let Some(dir) = std::env::var_os("CLR_META_SYNTHETIC_OUT") {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), data).unwrap();
    }
}

#[test]
fn the_rewriter_reproduces_the_original_layout() {
    let orig = load("sample.dll");
    let same = rewrite(&orig, &Layout::default());
    keep("same.dll", &same);
    assert_eq!(canonical(&same), canonical(&orig));
    assert_eq!(canonical_il(&same), canonical_il(&orig));
}

#[test]
fn wide_heap_indexes_only_change_row_sizes() {
    let orig = load("sample.dll");
    let wide = rewrite(
        &orig,
        &Layout {
            heap_sizes: 0x07,
            ..Default::default()
        },
    );
    keep("wide-heaps.dll", &wide);
    assert_eq!(canonical(&wide), canonical(&orig));
    assert_eq!(canonical_il(&wide), canonical_il(&orig));
    let s = summary(&wide);
    assert!(
        s.contains("heap sizes 0x07: 4-byte #Strings, 4-byte #GUID, 4-byte #Blob indexes"),
        "{s}"
    );
    // TypeDef: flags 4, two names 4 + 4, Extends 2, two lists 2 + 2.
    assert!(
        s.contains("  02  TypeDef                      27        18"),
        "{s}"
    );
}

#[test]
fn extra_data_after_the_row_counts_is_skipped() {
    let orig = load("sample.dll");
    let extra = rewrite(
        &orig,
        &Layout {
            extra: Some(0x1234_5678),
            ..Default::default()
        },
    );
    keep("extra-data.dll", &extra);
    assert_eq!(canonical(&extra), canonical(&orig));
    assert!(summary(&extra).contains("heap sizes 0x40"));
    assert!(summary(&extra).contains(", extra data 0x12345678)"));
}

#[test]
fn the_uncompressed_stream_reads_the_same() {
    let orig = load("sample.dll");
    let raw = rewrite(
        &orig,
        &Layout {
            uncompressed: true,
            ..Default::default()
        },
    );
    keep("uncompressed.dll", &raw);
    assert_eq!(canonical(&raw), canonical(&orig));
    let s = summary(&raw);
    assert!(s.contains("Tables (#- 2.0"), "{s}");
    assert!(s.contains("  #-  "), "{s}");
}

#[test]
fn minimal_deltas_use_four_byte_table_indexes() {
    let orig = load("sample.dll");
    // A real EnC delta sets the large-heap flags as well; both forms read.
    for (heap_sizes, name, typedef_row) in [
        (
            0x07,
            "minimal-delta.dll",
            "  02  TypeDef                      27        24",
        ),
        (
            0x00,
            "minimal-delta-small-heaps.dll",
            "  02  TypeDef                      27        20",
        ),
    ] {
        let jtd = rewrite(
            &orig,
            &Layout {
                jtd: true,
                heap_sizes,
                ..Default::default()
            },
        );
        keep(name, &jtd);
        assert_eq!(canonical(&jtd), canonical(&orig), "{name}");
        let s = summary(&jtd);
        assert!(s.contains("  #JTD "), "{s}");
        assert!(s.contains(typedef_row), "{name}: {s}");
    }
}

/// What the canonical form looks like when every member list is read
/// through a pointer table that reverses it: the extra row counts, and the
/// members of each type in reverse order.
fn reversed_members(canonical: &str, ptr_rows: &[(u8, &str, u32)]) -> String {
    let mut rows: Vec<String> = canonical
        .lines()
        .filter(|l| l.starts_with("rows "))
        .map(str::to_string)
        .collect();
    rows.extend(
        ptr_rows
            .iter()
            .map(|(id, name, n)| format!("rows {id:02x} {name} {n}")),
    );
    rows.sort();

    let mut out = Vec::new();
    let mut rows_done = false;
    let lines: Vec<&str> = canonical.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        if line.starts_with("rows ") {
            if !rows_done {
                out.extend(rows.iter().cloned());
                rows_done = true;
            }
            i += 1;
            continue;
        }
        let kind = ["  field ", "  method ", "  property ", "  event "]
            .into_iter()
            .find(|k| line.starts_with(k));
        let Some(kind) = kind else {
            out.push(line.to_string());
            i += 1;
            continue;
        };
        // Collect the run of members of this kind (with their indented
        // detail lines), then emit it reversed.
        let mut items: Vec<Vec<String>> = Vec::new();
        while i < lines.len() && lines[i].starts_with(kind) {
            let mut item = vec![lines[i].to_string()];
            i += 1;
            while i < lines.len() && lines[i].starts_with("    ") {
                item.push(lines[i].to_string());
                i += 1;
            }
            items.push(item);
        }
        items.reverse();
        out.extend(items.into_iter().flatten());
    }
    out.join("\n") + "\n"
}

#[test]
fn pointer_tables_redirect_member_lists() {
    let orig = load("sample.dll");
    let ptr = rewrite(
        &orig,
        &Layout {
            ptr: true,
            ..Default::default()
        },
    );
    keep("pointer-tables.dll", &ptr);
    let expected = reversed_members(
        &canonical(&orig),
        &[
            (0x03, "FieldPtr", 40),
            (0x05, "MethodPtr", 63),
            (0x07, "ParamPtr", 49),
            (0x13, "EventPtr", 1),
            (0x16, "PropertyPtr", 9),
        ],
    );
    assert_eq!(canonical(&ptr), expected);
    // Parameter names come from Param.Sequence, so reversing ParamPtr does
    // not move them; method bodies are untouched.
    assert_eq!(canonical_il(&ptr), canonical_il(&orig));

    let asm = Assembly::parse(&ptr).unwrap();
    let (text, _) = clr_meta::output::types(
        &asm,
        &TypeFilter {
            pattern: Some("Sample.Calculator"),
        },
        Style { color: false },
    );
    let first = text.lines().find(|l| l.contains("method")).unwrap();
    assert!(
        first.ends_with("public static string Classify(int32 n)"),
        "{text}"
    );
}
