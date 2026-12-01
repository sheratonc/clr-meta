//! Portable PE/COFF parsing: just enough to find the CLI header (data
//! directory 14) and translate RVAs into file offsets.

use crate::Result;
use crate::reader::Reader;

/// Index of the CLR runtime header in the optional header's data directory.
pub const CLR_DIRECTORY: usize = 14;

#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Directory {
    pub rva: u32,
    pub size: u32,
}

/// `IMAGE_COR20_HEADER` (ECMA-335 II.25.3.3).
#[derive(Debug, Clone, Default)]
pub struct CliHeader {
    pub cb: u32,
    pub major_runtime_version: u16,
    pub minor_runtime_version: u16,
    pub metadata: Directory,
    pub flags: u32,
    pub entry_point: u32,
    pub resources: Directory,
    pub strong_name_signature: Directory,
    pub code_manager_table: Directory,
    pub vtable_fixups: Directory,
    pub export_address_table_jumps: Directory,
    pub managed_native_header: Directory,
}

pub const COMIMAGE_FLAGS_ILONLY: u32 = 0x0000_0001;
pub const COMIMAGE_FLAGS_32BITREQUIRED: u32 = 0x0000_0002;
pub const COMIMAGE_FLAGS_IL_LIBRARY: u32 = 0x0000_0004;
pub const COMIMAGE_FLAGS_STRONGNAMESIGNED: u32 = 0x0000_0008;
pub const COMIMAGE_FLAGS_NATIVE_ENTRYPOINT: u32 = 0x0000_0010;
pub const COMIMAGE_FLAGS_TRACKDEBUGDATA: u32 = 0x0001_0000;
pub const COMIMAGE_FLAGS_32BITPREFERRED: u32 = 0x0002_0000;

impl CliHeader {
    /// Names of the set `COMIMAGE_FLAGS_*` bits, in bit order.
    pub fn flag_names(&self) -> Vec<String> {
        const NAMES: &[(u32, &str)] = &[
            (COMIMAGE_FLAGS_ILONLY, "IL-only"),
            (COMIMAGE_FLAGS_32BITREQUIRED, "32-bit required"),
            (COMIMAGE_FLAGS_IL_LIBRARY, "IL library"),
            (COMIMAGE_FLAGS_STRONGNAMESIGNED, "strong-name signed"),
            (COMIMAGE_FLAGS_NATIVE_ENTRYPOINT, "native entry point"),
            (COMIMAGE_FLAGS_TRACKDEBUGDATA, "track debug data"),
            (COMIMAGE_FLAGS_32BITPREFERRED, "32-bit preferred"),
        ];
        let mut out: Vec<String> = NAMES
            .iter()
            .filter(|(bit, _)| self.flags & bit != 0)
            .map(|(_, name)| name.to_string())
            .collect();
        let known: u32 = NAMES.iter().map(|(bit, _)| bit).sum();
        if self.flags & !known != 0 {
            out.push(format!("unknown {:#x}", self.flags & !known));
        }
        out
    }
}

#[derive(Debug, Clone)]
pub struct Pe<'a> {
    pub data: &'a [u8],
    pub machine: u16,
    pub characteristics: u16,
    pub pe32_plus: bool,
    pub subsystem: u16,
    pub size_of_headers: u32,
    pub directories: Vec<Directory>,
    pub sections: Vec<Section>,
}

impl<'a> Pe<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            bail!("not a PE file (no MZ signature)");
        }
        let lfanew = Reader::at(data, 0x3c).u32()? as usize;
        let mut r = Reader::at(data, lfanew);
        if r.bytes(4).ok() != Some(b"PE\0\0") {
            bail!("not a PE file (no PE signature at {lfanew:#x})");
        }
        let machine = r.u16()?;
        let section_count = r.u16()?;
        r.skip(12)?; // TimeDateStamp, PointerToSymbolTable, NumberOfSymbols
        let optional_size = r.u16()? as usize;
        let characteristics = r.u16()?;

        let optional_start = r.pos();
        let opt = r
            .bytes(optional_size)
            .map_err(|_| crate::Error::new("truncated PE optional header".to_string()))?;
        let mut o = Reader::new(opt);
        let magic = o.u16()?;
        let pe32_plus = match magic {
            0x10b => false,
            0x20b => true,
            _ => bail!("unknown PE optional header magic {magic:#06x}"),
        };
        let mut o = Reader::at(opt, 56);
        let _size_of_image = o.u32()?;
        let size_of_headers = o.u32()?;
        let _checksum = o.u32()?;
        let subsystem = o.u16()?;
        let (count_at, dirs_at) = if pe32_plus { (108, 112) } else { (92, 96) };
        let dir_count = Reader::at(opt, count_at).u32()? as usize;
        let mut directories = Vec::new();
        let mut o = Reader::at(opt, dirs_at);
        for _ in 0..dir_count.min(16) {
            let (Ok(rva), Ok(size)) = (o.u32(), o.u32()) else {
                break;
            };
            directories.push(Directory { rva, size });
        }

        let mut r = Reader::at(data, optional_start + optional_size);
        let mut sections = Vec::with_capacity(usize::from(section_count));
        for _ in 0..section_count {
            let raw_name = r.bytes(8)?;
            let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let name = String::from_utf8_lossy(&raw_name[..end]).into_owned();
            sections.push(Section {
                name,
                virtual_size: r.u32()?,
                virtual_address: r.u32()?,
                raw_size: r.u32()?,
                raw_offset: r.u32()?,
                characteristics: {
                    r.skip(12)?;
                    r.u32()?
                },
            });
        }

        Ok(Pe {
            data,
            machine,
            characteristics,
            pe32_plus,
            subsystem,
            size_of_headers,
            directories,
            sections,
        })
    }

    pub fn directory(&self, index: usize) -> Directory {
        self.directories.get(index).copied().unwrap_or_default()
    }

    /// Maps an RVA to a file offset and the number of file bytes available
    /// from there to the end of its section.
    pub fn rva_to_offset(&self, rva: u32) -> Option<(usize, usize)> {
        for s in &self.sections {
            let span = if s.virtual_size == 0 {
                s.raw_size
            } else {
                s.virtual_size
            };
            let delta = rva.wrapping_sub(s.virtual_address);
            if rva >= s.virtual_address && delta < span {
                if delta >= s.raw_size {
                    return None;
                }
                let offset = s.raw_offset as usize + delta as usize;
                let avail = (s.raw_size - delta) as usize;
                if offset >= self.data.len() {
                    return None;
                }
                return Some((offset, avail.min(self.data.len() - offset)));
            }
        }
        if rva < self.size_of_headers && (rva as usize) < self.data.len() {
            let end = (self.size_of_headers as usize).min(self.data.len());
            return Some((rva as usize, end - rva as usize));
        }
        None
    }

    /// The file bytes for `size` bytes at `rva`, which must not cross the
    /// end of the section.
    pub fn slice(&self, rva: u32, size: u32) -> Result<&'a [u8]> {
        match self.rva_to_offset(rva) {
            Some((offset, avail)) if size as usize <= avail => {
                Ok(&self.data[offset..offset + size as usize])
            }
            Some(_) => bail!("{size:#x} bytes at RVA {rva:#x} run past the end of the section"),
            None => bail!("RVA {rva:#x} is not backed by file data"),
        }
    }

    /// Everything from `rva` to the end of its section in the file.
    pub fn slice_from(&self, rva: u32) -> Result<&'a [u8]> {
        match self.rva_to_offset(rva) {
            Some((offset, avail)) => Ok(&self.data[offset..offset + avail]),
            None => bail!("RVA {rva:#x} is not backed by file data"),
        }
    }

    pub fn section_name(&self, rva: u32) -> Option<&str> {
        self.sections
            .iter()
            .find(|s| {
                let span = s.virtual_size.max(s.raw_size);
                rva >= s.virtual_address && rva - s.virtual_address < span
            })
            .map(|s| s.name.as_str())
    }

    /// Reads the CLI header, or explains why the file is not managed.
    pub fn cli_header(&self) -> Result<CliHeader> {
        let dir = self.directory(CLR_DIRECTORY);
        if dir.rva == 0 || dir.size == 0 {
            bail!("not a .NET assembly (no CLR runtime header in data directory 14)");
        }
        let bytes = self
            .slice(dir.rva, dir.size.min(72))
            .map_err(|e| crate::Error::new(format!("CLR runtime header: {e}")))?;
        let mut r = Reader::new(bytes);
        let dir = |r: &mut Reader| -> Result<Directory> {
            Ok(Directory {
                rva: r.u32()?,
                size: r.u32()?,
            })
        };
        let header = (|| -> Result<CliHeader> {
            Ok(CliHeader {
                cb: r.u32()?,
                major_runtime_version: r.u16()?,
                minor_runtime_version: r.u16()?,
                metadata: dir(&mut r)?,
                flags: r.u32()?,
                entry_point: r.u32()?,
                resources: dir(&mut r)?,
                strong_name_signature: dir(&mut r)?,
                code_manager_table: dir(&mut r)?,
                vtable_fixups: dir(&mut r)?,
                export_address_table_jumps: dir(&mut r)?,
                managed_native_header: dir(&mut r)?,
            })
        })()
        .map_err(|e| crate::Error::new(format!("truncated CLR runtime header: {e}")))?;
        if header.metadata.rva == 0 || header.metadata.size == 0 {
            bail!("CLR runtime header has no metadata directory");
        }
        Ok(header)
    }

    pub fn machine_name(&self) -> String {
        machine_name(self.machine)
    }
}

fn base_machine(machine: u16) -> Option<&'static str> {
    Some(match machine {
        0x014c => "x86",
        0x8664 => "x64",
        0xaa64 => "ARM64",
        0x01c4 => "ARMv7",
        0x01c0 => "ARM",
        0x0200 => "Itanium",
        0x5064 => "RISC-V 64",
        0x6264 => "LoongArch64",
        _ => return None,
    })
}

/// ReadyToRun images built for other operating systems store the machine
/// XOR-ed with an OS-specific value, so the Windows loader rejects them.
pub fn machine_name(machine: u16) -> String {
    if let Some(name) = base_machine(machine) {
        return name.to_string();
    }
    for (xor, os) in [
        (0x4644u16, "macOS"),
        (0xadc4, "FreeBSD"),
        (0x7b79, "Linux"),
        (0x1993, "NetBSD"),
        (0x1992, "SunOS"),
    ] {
        if let Some(name) = base_machine(machine ^ xor) {
            return format!("{name} ({os} ReadyToRun)");
        }
    }
    format!("unknown ({machine:#06x})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_names_include_readytorun_targets() {
        assert_eq!(machine_name(0x014c), "x86");
        assert_eq!(machine_name(0x8664), "x64");
        assert_eq!(machine_name(0x8664 ^ 0x7b79), "x64 (Linux ReadyToRun)");
        assert_eq!(machine_name(0xaa64 ^ 0x4644), "ARM64 (macOS ReadyToRun)");
        assert_eq!(machine_name(0x1234), "unknown (0x1234)");
    }

    #[test]
    fn non_pe_input_is_rejected_with_a_reason() {
        assert!(
            Pe::parse(b"")
                .unwrap_err()
                .to_string()
                .contains("no MZ signature")
        );
        let mut d = vec![0u8; 0x80];
        d[..2].copy_from_slice(b"MZ");
        d[0x3c] = 0x40;
        assert!(
            Pe::parse(&d)
                .unwrap_err()
                .to_string()
                .contains("no PE signature")
        );
    }
}
