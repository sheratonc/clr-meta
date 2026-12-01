//! Shared helpers: fixture loading and a metadata rewriter that re-encodes
//! the fixture's tables in layouts that compilers rarely or never emit.

#![allow(dead_code)]

use std::collections::HashMap;
use std::path::PathBuf;

use clr_meta::Assembly;
use clr_meta::tables::{Coded, Col, Table, schema};

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

pub fn load(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).unwrap()
}

pub fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

pub fn u32_at(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap())
}

pub fn put_u32(d: &mut [u8], at: usize, v: u32) {
    d[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// File offsets of the PE structures the tests patch.
pub struct Offsets {
    /// The CLI header's MetaData directory: RVA at `+0`, size at `+4`.
    pub metadata_dir: usize,
    pub metadata: usize,
    /// Each stream header: (offset of its Offset field, name).
    pub stream_headers: Vec<(usize, String)>,
    pub last_section_header: usize,
    pub size_of_image: usize,
    pub section_alignment: u32,
}

pub fn offsets(data: &[u8]) -> Offsets {
    let asm = Assembly::parse(data).unwrap();
    let clr = asm.pe.directory(14);
    let (cli, _) = asm.pe.rva_to_offset(clr.rva).unwrap();
    let md = asm.metadata_offset;
    let version_len = u32_at(data, md + 12) as usize;
    let mut at = md + 16 + version_len + 2;
    let count = u16_at(data, at);
    at += 2;
    let mut stream_headers = Vec::new();
    for _ in 0..count {
        let name_at = at + 8;
        let len = data[name_at..].iter().position(|&b| b == 0).unwrap();
        let name = String::from_utf8(data[name_at..name_at + len].to_vec()).unwrap();
        stream_headers.push((at, name));
        at = name_at + ((len + 4) & !3);
    }
    let lfanew = u32_at(data, 0x3c) as usize;
    let sections = u16_at(data, lfanew + 6) as usize;
    let opt_size = u16_at(data, lfanew + 20) as usize;
    let opt = lfanew + 24;
    Offsets {
        metadata_dir: cli + 8,
        metadata: md,
        stream_headers,
        last_section_header: opt + opt_size + (sections - 1) * 40,
        size_of_image: opt + 56,
        section_alignment: u32_at(data, opt + 32),
    }
}

#[derive(Default, Clone)]
pub struct Layout {
    /// HeapSizes flags (0x01 #Strings, 0x02 #GUID, 0x04 #Blob).
    pub heap_sizes: u8,
    /// Set the extra-data flag and store this value after the row counts.
    pub extra: Option<u32>,
    /// Name the table stream `#-` instead of `#~`.
    pub uncompressed: bool,
    /// Add a `#JTD` stream: a minimal EnC delta where every table index is
    /// 4 bytes (heap indexes still follow `heap_sizes`).
    pub jtd: bool,
    /// Add FieldPtr, MethodPtr, ParamPtr, EventPtr and PropertyPtr tables
    /// that list each owner's members in reverse order.
    pub ptr: bool,
}

const PTRS: [(Table, Table, Table, usize); 5] = [
    (Table::FieldPtr, Table::TypeDef, Table::Field, 4),
    (Table::MethodPtr, Table::TypeDef, Table::MethodDef, 5),
    (Table::ParamPtr, Table::MethodDef, Table::Param, 5),
    (Table::EventPtr, Table::EventMap, Table::Event, 1),
    (Table::PropertyPtr, Table::PropertyMap, Table::Property, 1),
];

/// Re-encodes the tables of `data` in `layout` and splices the new metadata
/// into a copy of the file (appended to the last section).
pub fn rewrite(data: &[u8], layout: &Layout) -> Vec<u8> {
    let asm = Assembly::parse(data).unwrap();
    let t = &asm.tables;

    let mut rows = [0u32; 0x2d];
    for &tb in Table::ALL {
        rows[tb as usize] = t.rows(tb);
    }
    let mut valid = t.valid;
    let mut ptr_values: HashMap<Table, Vec<u32>> = HashMap::new();
    if layout.ptr {
        for (ptr, owner, target, col) in PTRS {
            let n = t.rows(target);
            let mut values: Vec<u32> = (1..=n).collect();
            let owners = t.rows(owner);
            for o in 1..=owners {
                let start = t.get(owner, o, col);
                let end = if o == owners {
                    n + 1
                } else {
                    t.get(owner, o + 1, col)
                };
                if start == 0 || end <= start {
                    continue;
                }
                for k in start..end {
                    values[(k - 1) as usize] = start + end - 1 - k;
                }
            }
            assert_eq!(t.rows(ptr), 0, "fixture already has {}", ptr.name());
            rows[ptr as usize] = n;
            if n > 0 {
                valid |= 1u64 << ptr as u8;
            }
            ptr_values.insert(ptr, values);
        }
    }

    let jtd = layout.jtd;
    let heap = |flag: u8| if layout.heap_sizes & flag != 0 { 4 } else { 2 };
    let index = |tb: Table| {
        if jtd || rows[tb as usize] >= 0x1_0000 {
            4
        } else {
            2
        }
    };
    let coded = |c: Coded| {
        if jtd {
            return 4;
        }
        let max = c
            .tables()
            .iter()
            .flatten()
            .map(|&tb| rows[tb as usize])
            .max()
            .unwrap_or(0);
        if max < 1 << (16 - c.tag_bits()) { 2 } else { 4 }
    };
    let width = |col: Col| -> usize {
        match col {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => heap(0x01),
            Col::Guid => heap(0x02),
            Col::Blob => heap(0x04),
            Col::Index(tb) => index(tb),
            Col::List(p, tb) => index(p).max(index(tb)),
            Col::Coded(c) => coded(c),
        }
    };

    let mut stream = Vec::new();
    stream.extend_from_slice(&0u32.to_le_bytes());
    stream.push(t.major_version);
    stream.push(t.minor_version);
    stream.push(layout.heap_sizes | if layout.extra.is_some() { 0x40 } else { 0 });
    stream.push(1);
    stream.extend_from_slice(&valid.to_le_bytes());
    stream.extend_from_slice(&t.sorted.to_le_bytes());
    for id in 0..64u8 {
        if valid & (1u64 << id) != 0 {
            let n = if (id as usize) < rows.len() {
                rows[id as usize]
            } else {
                0
            };
            stream.extend_from_slice(&n.to_le_bytes());
        }
    }
    if let Some(extra) = layout.extra {
        stream.extend_from_slice(&extra.to_le_bytes());
    }
    for &tb in Table::ALL {
        for r in 1..=rows[tb as usize] {
            for (ci, &col) in schema(tb).iter().enumerate() {
                let v = match ptr_values.get(&tb) {
                    Some(values) => values[(r - 1) as usize],
                    None => t.get(tb, r, ci),
                };
                let w = width(col);
                stream.extend_from_slice(&v.to_le_bytes()[..w]);
            }
        }
    }
    while !stream.len().is_multiple_of(4) {
        stream.push(0);
    }

    // New metadata root with the same header and heaps.
    let root = &asm.root;
    let md = root.data;
    let version_len = u32_at(md, 12) as usize;
    let header_len = 16 + version_len + 2;
    let mut streams: Vec<(String, Vec<u8>)> = root
        .streams
        .iter()
        .map(|s| {
            let bytes = &md[s.offset as usize..(s.offset + s.size) as usize];
            match s.name.as_str() {
                "#~" | "#-" => (
                    if layout.uncompressed || jtd || layout.ptr {
                        "#-"
                    } else {
                        "#~"
                    }
                    .to_string(),
                    stream.clone(),
                ),
                _ => (s.name.clone(), bytes.to_vec()),
            }
        })
        .collect();
    if jtd {
        streams.push(("#JTD".to_string(), Vec::new()));
    }
    let headers_len: usize = streams.iter().map(|(n, _)| 8 + ((n.len() + 4) & !3)).sum();
    let mut out_md = md[..header_len].to_vec();
    out_md.extend_from_slice(&(streams.len() as u16).to_le_bytes());
    let mut offset = header_len + 2 + headers_len;
    let mut body = Vec::new();
    for (name, bytes) in &streams {
        out_md.extend_from_slice(&(offset as u32).to_le_bytes());
        out_md.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        let mut n = name.as_bytes().to_vec();
        n.push(0);
        while !n.len().is_multiple_of(4) {
            n.push(0);
        }
        out_md.extend_from_slice(&n);
        body.extend_from_slice(bytes);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }
        offset = header_len + 2 + headers_len + body.len();
    }
    out_md.extend_from_slice(&body);
    splice_metadata(data, &out_md)
}

/// Appends `metadata` to the last section of a copy of `data` and points
/// the CLI header at it.
pub fn splice_metadata(data: &[u8], metadata: &[u8]) -> Vec<u8> {
    let o = offsets(data);
    let mut out = data.to_vec();
    let sh = o.last_section_header;
    let vsize = u32_at(&out, sh + 8);
    let va = u32_at(&out, sh + 12);
    let raw_size = u32_at(&out, sh + 16);
    let raw_off = u32_at(&out, sh + 20);
    assert_eq!(
        (raw_off + raw_size) as usize,
        out.len(),
        "the last section must end the file"
    );
    let md_at = out.len();
    out.extend_from_slice(metadata);
    while !out.len().is_multiple_of(512) {
        out.push(0);
    }
    let new_raw = (out.len() - raw_off as usize) as u32;
    put_u32(&mut out, sh + 16, new_raw);
    put_u32(&mut out, sh + 8, vsize.max(new_raw));
    let align = o.section_alignment;
    let image = (va + vsize.max(new_raw)).div_ceil(align) * align;
    put_u32(&mut out, o.size_of_image, image);
    let rva = va + (md_at as u32 - raw_off);
    put_u32(&mut out, o.metadata_dir, rva);
    put_u32(&mut out, o.metadata_dir + 4, metadata.len() as u32);
    out
}
