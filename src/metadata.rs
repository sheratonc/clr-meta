//! The metadata root (`BSJB`), its stream headers and the four heaps
//! (ECMA-335 II.24.2).

use crate::Result;
use crate::reader::Reader;

pub const METADATA_SIGNATURE: u32 = 0x424a_5342; // "BSJB"

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeader {
    pub name: String,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TablesKind {
    /// `#~`: the optimized layout every compiler emits.
    Compressed,
    /// `#-`: the unoptimized layout used for Edit and Continue, which may
    /// contain the `*Ptr` indirection tables and unsorted tables.
    Uncompressed,
}

#[derive(Debug, Clone)]
pub struct Root<'a> {
    pub data: &'a [u8],
    pub major_version: u16,
    pub minor_version: u16,
    pub version: String,
    pub flags: u16,
    pub streams: Vec<StreamHeader>,
    pub tables_kind: TablesKind,
    pub tables: &'a [u8],
    /// `#JTD` is present: an Edit-and-Continue delta where every table
    /// index is four bytes wide.
    pub minimal_delta: bool,
    pub strings: Heap<'a>,
    pub user_strings: Heap<'a>,
    pub guids: Heap<'a>,
    pub blobs: Heap<'a>,
}

impl<'a> Root<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let mut r = Reader::new(data);
        let signature = r
            .u32()
            .map_err(|_| crate::Error::new("metadata is too small for its root header"))?;
        if signature != METADATA_SIGNATURE {
            bail!("metadata root has signature {signature:#010x}, expected 0x424a5342 ('BSJB')");
        }
        let major_version = r.u16()?;
        let minor_version = r.u16()?;
        let _reserved = r.u32()?;
        let version_len = r.u32()? as usize;
        if version_len > 255 + 4 {
            bail!("metadata version string length {version_len} is out of range");
        }
        let raw = r.bytes(version_len)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let version = String::from_utf8_lossy(&raw[..end]).into_owned();
        let flags = r.u16()?;
        let stream_count = r.u16()?;

        let mut streams = Vec::with_capacity(usize::from(stream_count));
        for _ in 0..stream_count {
            let offset = r.u32()?;
            let size = r.u32()?;
            let start = r.pos();
            let rest = &data[start..];
            let Some(len) = rest.iter().take(32).position(|&b| b == 0) else {
                bail!("stream header name at offset {start:#x} is not terminated");
            };
            let name = String::from_utf8_lossy(&rest[..len]).into_owned();
            r.skip((len + 4) & !3)?;
            if u64::from(offset) + u64::from(size) > data.len() as u64 {
                bail!(
                    "stream {name} ({size:#x} bytes at {offset:#x}) runs past the end of the metadata ({:#x} bytes)",
                    data.len()
                );
            }
            streams.push(StreamHeader { name, offset, size });
        }

        let mut tables = None;
        let mut minimal_delta = false;
        let (mut strings, mut user_strings, mut guids, mut blobs) =
            (Heap::EMPTY, Heap::EMPTY, Heap::EMPTY, Heap::EMPTY);
        for s in &streams {
            let bytes = &data[s.offset as usize..(s.offset + s.size) as usize];
            match s.name.as_str() {
                "#~" => tables = Some((TablesKind::Compressed, bytes)),
                "#-" => tables = Some((TablesKind::Uncompressed, bytes)),
                "#Strings" => strings = Heap(bytes),
                "#US" => user_strings = Heap(bytes),
                "#GUID" => guids = Heap(bytes),
                "#Blob" => blobs = Heap(bytes),
                "#JTD" => minimal_delta = true,
                _ => {}
            }
        }
        let Some((tables_kind, tables)) = tables else {
            bail!("metadata has no #~ or #- table stream");
        };

        Ok(Root {
            data,
            major_version,
            minor_version,
            version,
            flags,
            streams,
            tables_kind,
            tables,
            minimal_delta,
            strings,
            user_strings,
            guids,
            blobs,
        })
    }
}

/// One of the metadata heaps.
#[derive(Debug, Clone, Copy)]
pub struct Heap<'a>(pub &'a [u8]);

impl<'a> Heap<'a> {
    pub const EMPTY: Heap<'static> = Heap(&[]);

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// A NUL-terminated UTF-8 string from `#Strings`. Index 0 is the empty
    /// string.
    pub fn string_bytes(&self, offset: u32) -> Result<&'a [u8]> {
        let offset = offset as usize;
        if offset == 0 {
            return Ok(&[]);
        }
        let Some(rest) = self.0.get(offset..) else {
            bail!("#Strings offset {offset:#x} is past the end of the heap");
        };
        let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Ok(&rest[..end])
    }

    pub fn string(&self, offset: u32) -> Result<String> {
        Ok(String::from_utf8_lossy(self.string_bytes(offset)?).into_owned())
    }

    /// A length-prefixed entry from `#Blob` or `#US`.
    pub fn blob(&self, offset: u32) -> Result<&'a [u8]> {
        let offset = offset as usize;
        if offset == 0 && self.0.is_empty() {
            return Ok(&[]);
        }
        if offset >= self.0.len() {
            bail!("blob offset {offset:#x} is past the end of the heap");
        }
        let mut r = Reader::at(self.0, offset);
        let len = r.compressed()? as usize;
        r.bytes(len).map_err(|_| {
            crate::Error::new(format!("blob at {offset:#x} runs past the end of the heap"))
        })
    }

    /// A 1-based entry from `#GUID`; index 0 is the nil GUID.
    pub fn guid(&self, index: u32) -> Result<Option<[u8; 16]>> {
        if index == 0 {
            return Ok(None);
        }
        let start = (index as usize - 1) * 16;
        match self.0.get(start..start + 16) {
            Some(b) => {
                let mut g = [0u8; 16];
                g.copy_from_slice(b);
                Ok(Some(g))
            }
            None => bail!("#GUID index {index} is past the end of the heap"),
        }
    }

    /// A user string from `#US`, as UTF-16 code units. The final byte of
    /// each entry is a flag (set when any character needs special handling),
    /// not part of the string.
    pub fn user_string(&self, offset: u32) -> Result<Vec<u16>> {
        let bytes = self.blob(offset)?;
        let (units, _) = bytes.as_chunks::<2>();
        Ok(units.iter().map(|&c| u16::from_le_bytes(c)).collect())
    }

    /// Walks `#US` entry by entry the way the runtime does: starting from
    /// the empty entry at offset 0 and stepping over each length prefix.
    /// Returns `(offset, entry size)` pairs.
    pub fn user_string_entries(&self) -> Vec<(u32, usize)> {
        let mut out = Vec::new();
        let mut offset = 0usize;
        loop {
            let mut r = Reader::at(self.0, offset);
            let Ok((size, prefix)) = r.compressed_with_len() else {
                break;
            };
            let next = offset + prefix + size as usize;
            if next >= self.0.len() {
                break;
            }
            let mut n = Reader::at(self.0, next);
            match n.compressed_with_len() {
                Ok((size, _)) => out.push((next as u32, size as usize)),
                Err(_) => {
                    out.push((next as u32, 0));
                }
            }
            offset = next;
        }
        out
    }
}

pub fn format_guid(g: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}
