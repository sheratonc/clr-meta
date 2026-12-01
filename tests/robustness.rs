//! Hostile input: truncated files, cut-off streams, inflated row counts and
//! random byte flips must produce an error or some output, never a panic.
//! Every mutant is run through every view (summary, types, refs, strings,
//! canonical, IL), in-process under catch_unwind so a panic names the
//! mutation that caused it.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use clr_meta::Assembly;
use clr_meta::output::{Style, TypeFilter};
use common::{load, offsets, put_u32, u32_at};

const IL_TARGETS: &[&str] = &[
    "Sample.Native.Errors::Guard",
    "Sample.Calculator::Classify",
    "Sample.Collections.Algorithms::MaxOfInts",
    "Sample.Calculator::SumOfThree",
];

/// Runs every view: `Some(true)` if the file parsed, `Some(false)` if it
/// was rejected with an error, `None` if anything panicked.
fn exercise(data: &[u8]) -> Option<bool> {
    catch_unwind(AssertUnwindSafe(|| {
        let Ok(asm) = Assembly::parse(data) else {
            return false;
        };
        let style = Style { color: true };
        let _ = clr_meta::output::summary(&asm, "x.dll", style);
        let _ = clr_meta::output::types(&asm, &TypeFilter { pattern: None }, style);
        let _ = clr_meta::output::refs(&asm, style);
        let _ = clr_meta::output::strings(&asm, style);
        let _ = clr_meta::canonical::render(&asm);
        let _ = clr_meta::il::canonical(&asm);
        for target in IL_TARGETS {
            let _ = clr_meta::il::render(&asm, target, style);
        }
        true
    }))
    .ok()
}

struct Report {
    failures: Vec<String>,
    parsed: usize,
    rejected: usize,
}

/// Runs `make(i)` for every `i` in `cases` on all cores, collecting the
/// descriptions of mutants that panicked.
fn run_all<F>(label: &str, cases: usize, make: F) -> Report
where
    F: Fn(usize) -> (String, Vec<u8>) + Sync,
{
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let next = AtomicUsize::new(0);
    let failures = std::sync::Mutex::new(Vec::new());
    let parsed = AtomicUsize::new(0);
    let rejected = AtomicUsize::new(0);
    // Panics are expected to be caught; keep their messages out of the log.
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= cases {
                        break;
                    }
                    let (what, data) = make(i);
                    match exercise(&data) {
                        Some(true) => parsed.fetch_add(1, Ordering::Relaxed),
                        Some(false) => rejected.fetch_add(1, Ordering::Relaxed),
                        None => {
                            failures.lock().unwrap().push(what);
                            0
                        }
                    };
                }
            });
        }
    });
    std::panic::set_hook(hook);
    let r = Report {
        failures: failures.into_inner().unwrap(),
        parsed: parsed.into_inner(),
        rejected: rejected.into_inner(),
    };
    eprintln!(
        "{label}: {cases} inputs, {} parsed and fully rendered, {} rejected with an error, {} panicked",
        r.parsed,
        r.rejected,
        r.failures.len()
    );
    r
}

/// xorshift64*: deterministic, so a failure is reproducible.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn every_truncation_of_the_file_is_handled() {
    let data = load("sample.dll");
    let r = run_all("truncation", data.len() + 1, |len| {
        (format!("truncated to {len} bytes"), data[..len].to_vec())
    });
    assert!(r.failures.is_empty(), "{:?}", r.failures);
}

#[test]
fn cut_off_metadata_and_streams_are_handled() {
    let data = load("sample.dll");
    let o = offsets(&data);
    let md_size = u32_at(&data, o.metadata_dir + 4) as usize;

    // 1. The metadata directory claims every size from 0 to the real one.
    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();
    for size in 0..=md_size {
        let mut d = data.clone();
        put_u32(&mut d, o.metadata_dir + 4, size as u32);
        cases.push((format!("metadata size {size}"), d));
    }
    // 2. Each stream is cut to every length (the table stream included),
    //    and moved to the edge of or past the metadata.
    for (at, name) in &o.stream_headers {
        let size = u32_at(&data, at + 4) as usize;
        for cut in 0..size {
            let mut d = data.clone();
            put_u32(&mut d, at + 4, cut as u32);
            cases.push((format!("{name} cut to {cut} bytes"), d));
        }
        for offset in [md_size as u32, md_size as u32 - 1, u32::MAX, u32::MAX - 3] {
            let mut d = data.clone();
            put_u32(&mut d, *at, offset);
            cases.push((format!("{name} moved to {offset:#x}"), d));
        }
    }
    // 3. Every row count of the table stream is inflated.
    let tables = o.metadata + u32_at(&data, o.stream_headers[0].0) as usize;
    let valid = u64::from_le_bytes(data[tables + 8..tables + 16].try_into().unwrap());
    for i in 0..valid.count_ones() as usize {
        for value in [0xffff, 0x1_0000, 0x00ff_ffff, u32::MAX] {
            let mut d = data.clone();
            put_u32(&mut d, tables + 24 + 4 * i, value);
            cases.push((format!("row count {i} = {value:#x}"), d));
        }
    }
    // 4. Heap size flags and the extra-data flag, without the data.
    for flags in 0..=0xffu8 {
        let mut d = data.clone();
        d[tables + 6] = flags;
        cases.push((format!("heap sizes {flags:#04x}"), d));
    }
    let n = cases.len();
    let r = run_all("cut-off streams", n, |i| cases[i].clone());
    assert!(
        r.failures.is_empty(),
        "{} of {n} panicked: {:?}",
        r.failures.len(),
        r.failures
    );
    assert!(r.parsed > 0 && r.rejected > 0);
}

/// CLR_META_mutants and CLR_META_FUZZ_FILE (any managed PE) scale this up
/// for longer runs; the defaults keep `cargo test` quick.
#[test]
fn random_byte_flips_are_handled() {
    let data = match std::env::var_os("CLR_META_FUZZ_FILE") {
        Some(path) => std::fs::read(path).unwrap(),
        None => load("sample.dll"),
    };
    let o = offsets(&data);
    let md = o.metadata;
    let md_size = u32_at(&data, o.metadata_dir + 4) as usize;
    let text_end = data.len();
    let mutants: usize = std::env::var("CLR_META_mutants")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let r = run_all("random flips", mutants, |i| {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ (i as u64).wrapping_mul(0x1000_0001));
        let mut d = data.clone();
        let flips = 1 + rng.below(8);
        let mut what = Vec::new();
        for _ in 0..flips {
            // Most flips land in the metadata, where the parsing is; the
            // rest anywhere in the file (headers, IL bodies, padding).
            let at = if rng.below(10) < 8 {
                md + rng.below(md_size)
            } else {
                rng.below(text_end)
            };
            let value = match rng.below(4) {
                0 => 0x00,
                1 => 0xff,
                2 => d[at] ^ (1 << rng.below(8)),
                _ => rng.next() as u8,
            };
            d[at] = value;
            what.push(format!("{at:#x}={value:#04x}"));
        }
        (format!("mutant {i}: {}", what.join(" ")), d)
    });
    assert!(
        r.failures.is_empty(),
        "{} of {mutants} panicked: {:?}",
        r.failures.len(),
        &r.failures[..r.failures.len().min(10)]
    );
    // Most flips leave a parseable file, so rendering of damaged data is
    // exercised, not just rejection.
    assert!(r.parsed > mutants / 2, "only {} parsed", r.parsed);
}

#[test]
fn the_binary_exits_with_an_error_instead_of_crashing() {
    let data = load("sample.dll");
    let o = offsets(&data);
    let dir = std::env::temp_dir().join(format!("clr-meta-robust-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cases = vec![
        ("empty", Vec::new()),
        ("truncated-headers", data[..0x100].to_vec()),
        ("truncated-metadata", data[..o.metadata + 64].to_vec()),
    ];
    let mut bad_sig = data.clone();
    bad_sig[o.metadata] = b'X';
    cases.push(("bad-bsjb", bad_sig));
    let mut bad_tables = data.clone();
    put_u32(&mut bad_tables, o.stream_headers[0].0 + 4, 40);
    cases.push(("cut-tables", bad_tables));
    for (name, bytes) in cases {
        let path = dir.join(format!("{name}.dll"));
        std::fs::write(&path, &bytes).unwrap();
        for view in [
            "--summary",
            "--types",
            "--refs",
            "--strings",
            "--canonical",
            "--canonical-il",
        ] {
            let out = Command::new(env!("CARGO_BIN_EXE_clr-meta"))
                .args([view, path.to_str().unwrap()])
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1), "{name} {view}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.starts_with("clr-meta: "), "{name}: {err}");
        }
    }
    std::fs::remove_dir_all(&dir).ok();
}
