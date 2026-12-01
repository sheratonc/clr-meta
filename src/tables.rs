//! The `#~` / `#-` table stream (ECMA-335 II.24.2.6): the header, the row
//! counts, and the schema of every table 0x00 to 0x2C with column widths
//! computed from the row counts and heap sizes.

use crate::Result;
use crate::metadata::TablesKind;
use crate::reader::Reader;

macro_rules! tables {
    ($($name:ident = $id:literal),* $(,)?) => {
        /// Metadata table identifiers (II.22).
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum Table { $($name = $id),* }

        impl Table {
            pub const ALL: &'static [Table] = &[$(Table::$name),*];

            pub fn name(self) -> &'static str {
                match self { $(Table::$name => stringify!($name)),* }
            }

            pub fn from_id(id: u8) -> Option<Table> {
                match id { $($id => Some(Table::$name),)* _ => None }
            }
        }
    };
}

tables! {
    Module = 0x00, TypeRef = 0x01, TypeDef = 0x02, FieldPtr = 0x03, Field = 0x04,
    MethodPtr = 0x05, MethodDef = 0x06, ParamPtr = 0x07, Param = 0x08,
    InterfaceImpl = 0x09, MemberRef = 0x0a, Constant = 0x0b, CustomAttribute = 0x0c,
    FieldMarshal = 0x0d, DeclSecurity = 0x0e, ClassLayout = 0x0f, FieldLayout = 0x10,
    StandAloneSig = 0x11, EventMap = 0x12, EventPtr = 0x13, Event = 0x14,
    PropertyMap = 0x15, PropertyPtr = 0x16, Property = 0x17, MethodSemantics = 0x18,
    MethodImpl = 0x19, ModuleRef = 0x1a, TypeSpec = 0x1b, ImplMap = 0x1c,
    FieldRva = 0x1d, EncLog = 0x1e, EncMap = 0x1f, Assembly = 0x20,
    AssemblyProcessor = 0x21, AssemblyOs = 0x22, AssemblyRef = 0x23,
    AssemblyRefProcessor = 0x24, AssemblyRefOs = 0x25, File = 0x26,
    ExportedType = 0x27, ManifestResource = 0x28, NestedClass = 0x29,
    GenericParam = 0x2a, MethodSpec = 0x2b, GenericParamConstraint = 0x2c,
}

impl Table {
    /// The table's name as ECMA-335 spells it (`FieldRVA`, `AssemblyOS`).
    pub fn ecma_name(self) -> &'static str {
        match self {
            Table::FieldRva => "FieldRVA",
            Table::AssemblyOs => "AssemblyOS",
            Table::AssemblyRefOs => "AssemblyRefOS",
            t => t.name(),
        }
    }

    /// Token type byte: table id in the top 8 bits of a metadata token.
    pub fn token(self, row: u32) -> u32 {
        (u32::from(self as u8) << 24) | row
    }
}

/// Coded index kinds (II.24.2.6): a tag in the low bits picks the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coded {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

impl Coded {
    /// The tables a tag selects, in tag order. `None` marks tags that are
    /// reserved (CustomAttributeType's 0, 1 and 4).
    pub fn tables(self) -> &'static [Option<Table>] {
        use Table as T;
        match self {
            Coded::TypeDefOrRef => &[Some(T::TypeDef), Some(T::TypeRef), Some(T::TypeSpec)],
            Coded::HasConstant => &[Some(T::Field), Some(T::Param), Some(T::Property)],
            Coded::HasCustomAttribute => &[
                Some(T::MethodDef),
                Some(T::Field),
                Some(T::TypeRef),
                Some(T::TypeDef),
                Some(T::Param),
                Some(T::InterfaceImpl),
                Some(T::MemberRef),
                Some(T::Module),
                Some(T::DeclSecurity),
                Some(T::Property),
                Some(T::Event),
                Some(T::StandAloneSig),
                Some(T::ModuleRef),
                Some(T::TypeSpec),
                Some(T::Assembly),
                Some(T::AssemblyRef),
                Some(T::File),
                Some(T::ExportedType),
                Some(T::ManifestResource),
                Some(T::GenericParam),
                Some(T::GenericParamConstraint),
                Some(T::MethodSpec),
            ],
            Coded::HasFieldMarshal => &[Some(T::Field), Some(T::Param)],
            Coded::HasDeclSecurity => &[Some(T::TypeDef), Some(T::MethodDef), Some(T::Assembly)],
            Coded::MemberRefParent => &[
                Some(T::TypeDef),
                Some(T::TypeRef),
                Some(T::ModuleRef),
                Some(T::MethodDef),
                Some(T::TypeSpec),
            ],
            Coded::HasSemantics => &[Some(T::Event), Some(T::Property)],
            Coded::MethodDefOrRef => &[Some(T::MethodDef), Some(T::MemberRef)],
            Coded::MemberForwarded => &[Some(T::Field), Some(T::MethodDef)],
            Coded::Implementation => &[Some(T::File), Some(T::AssemblyRef), Some(T::ExportedType)],
            Coded::CustomAttributeType => {
                &[None, None, Some(T::MethodDef), Some(T::MemberRef), None]
            }
            Coded::ResolutionScope => &[
                Some(T::Module),
                Some(T::ModuleRef),
                Some(T::AssemblyRef),
                Some(T::TypeRef),
            ],
            Coded::TypeOrMethodDef => &[Some(T::TypeDef), Some(T::MethodDef)],
        }
    }

    /// Number of tag bits: enough to number every table in the list.
    pub fn tag_bits(self) -> u32 {
        let n = self.tables().len() as u32;
        32 - (n - 1).leading_zeros()
    }

    /// Splits a raw coded value into its table and row. Row 0 is null.
    pub fn decode(self, value: u32) -> Option<(Table, u32)> {
        let bits = self.tag_bits();
        let tag = (value & ((1 << bits) - 1)) as usize;
        let table = (*self.tables().get(tag)?)?;
        Some((table, value >> bits))
    }
}

/// Column kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Col {
    U16,
    U32,
    Str,
    Guid,
    Blob,
    Index(Table),
    /// A list column (TypeDef.FieldList and friends): it indexes the
    /// `*Ptr` table when one is present, so it is as wide as the wider of
    /// the two.
    List(Table, Table),
    Coded(Coded),
}

/// The schema of a table: its columns in order (II.22.2 – II.22.39).
pub fn schema(table: Table) -> &'static [Col] {
    use Col::*;
    use Table as T;
    match table {
        T::Module => &[U16, Str, Guid, Guid, Guid],
        T::TypeRef => &[Coded(self::Coded::ResolutionScope), Str, Str],
        T::TypeDef => &[
            U32,
            Str,
            Str,
            Coded(self::Coded::TypeDefOrRef),
            List(T::FieldPtr, T::Field),
            List(T::MethodPtr, T::MethodDef),
        ],
        T::FieldPtr => &[Index(T::Field)],
        T::Field => &[U16, Str, Blob],
        T::MethodPtr => &[Index(T::MethodDef)],
        T::MethodDef => &[U32, U16, U16, Str, Blob, List(T::ParamPtr, T::Param)],
        T::ParamPtr => &[Index(T::Param)],
        T::Param => &[U16, U16, Str],
        T::InterfaceImpl => &[Index(T::TypeDef), Coded(self::Coded::TypeDefOrRef)],
        T::MemberRef => &[Coded(self::Coded::MemberRefParent), Str, Blob],
        // Type is one byte followed by one byte of padding.
        T::Constant => &[U16, Coded(self::Coded::HasConstant), Blob],
        T::CustomAttribute => &[
            Coded(self::Coded::HasCustomAttribute),
            Coded(self::Coded::CustomAttributeType),
            Blob,
        ],
        T::FieldMarshal => &[Coded(self::Coded::HasFieldMarshal), Blob],
        T::DeclSecurity => &[U16, Coded(self::Coded::HasDeclSecurity), Blob],
        T::ClassLayout => &[U16, U32, Index(T::TypeDef)],
        T::FieldLayout => &[U32, Index(T::Field)],
        T::StandAloneSig => &[Blob],
        T::EventMap => &[Index(T::TypeDef), List(T::EventPtr, T::Event)],
        T::EventPtr => &[Index(T::Event)],
        T::Event => &[U16, Str, Coded(self::Coded::TypeDefOrRef)],
        T::PropertyMap => &[Index(T::TypeDef), List(T::PropertyPtr, T::Property)],
        T::PropertyPtr => &[Index(T::Property)],
        T::Property => &[U16, Str, Blob],
        T::MethodSemantics => &[U16, Index(T::MethodDef), Coded(self::Coded::HasSemantics)],
        T::MethodImpl => &[
            Index(T::TypeDef),
            Coded(self::Coded::MethodDefOrRef),
            Coded(self::Coded::MethodDefOrRef),
        ],
        T::ModuleRef => &[Str],
        T::TypeSpec => &[Blob],
        T::ImplMap => &[
            U16,
            Coded(self::Coded::MemberForwarded),
            Str,
            Index(T::ModuleRef),
        ],
        T::FieldRva => &[U32, Index(T::Field)],
        T::EncLog => &[U32, U32],
        T::EncMap => &[U32],
        T::Assembly => &[U32, U16, U16, U16, U16, U32, Blob, Str, Str],
        T::AssemblyProcessor => &[U32],
        T::AssemblyOs => &[U32, U32, U32],
        T::AssemblyRef => &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        T::AssemblyRefProcessor => &[U32, Index(T::AssemblyRef)],
        T::AssemblyRefOs => &[U32, U32, U32, Index(T::AssemblyRef)],
        T::File => &[U32, Str, Blob],
        T::ExportedType => &[U32, U32, Str, Str, Coded(self::Coded::Implementation)],
        T::ManifestResource => &[U32, U32, Str, Coded(self::Coded::Implementation)],
        T::NestedClass => &[Index(T::TypeDef), Index(T::TypeDef)],
        T::GenericParam => &[U16, U16, Coded(self::Coded::TypeOrMethodDef), Str],
        T::MethodSpec => &[Coded(self::Coded::MethodDefOrRef), Blob],
        T::GenericParamConstraint => &[Index(T::GenericParam), Coded(self::Coded::TypeDefOrRef)],
    }
}

pub const HEAP_STRINGS_LARGE: u8 = 0x01;
pub const HEAP_GUID_LARGE: u8 = 0x02;
pub const HEAP_BLOB_LARGE: u8 = 0x04;
/// Set by Edit-and-Continue deltas ("padding bit" in older documents).
pub const HEAP_ENC_DELTA: u8 = 0x20;
/// Four extra bytes follow the row counts.
pub const HEAP_EXTRA_DATA: u8 = 0x40;
/// The heaps may contain entries marked as deleted (EnC).
pub const HEAP_DELETED_MARKS: u8 = 0x80;

#[derive(Debug, Clone, Copy, Default)]
pub struct TableInfo {
    pub rows: u32,
    pub row_size: usize,
    /// Offset of the first row within the table stream.
    pub offset: usize,
}

#[derive(Debug, Clone)]
pub struct Tables<'a> {
    pub data: &'a [u8],
    pub kind: TablesKind,
    pub major_version: u8,
    pub minor_version: u8,
    pub heap_sizes: u8,
    pub valid: u64,
    pub sorted: u64,
    /// Row counts for tables beyond 0x2C, which this parser cannot size.
    pub unknown: Vec<(u8, u32)>,
    /// The extra 4-byte value present when `HEAP_EXTRA_DATA` is set.
    pub extra_data: Option<u32>,
    /// Offset of the first table row within the stream.
    pub rows_start: usize,
    pub info: [TableInfo; 0x2d],
    /// Byte width of each column of each table.
    pub widths: [[u8; 9]; 0x2d],
    pub str_size: u8,
    pub guid_size: u8,
    pub blob_size: u8,
}

impl<'a> Tables<'a> {
    pub fn parse(data: &'a [u8], kind: TablesKind, minimal_delta: bool) -> Result<Self> {
        let mut r = Reader::new(data);
        let _reserved = r.u32()?;
        let major_version = r.u8()?;
        let minor_version = r.u8()?;
        let heap_sizes = r.u8()?;
        let _reserved2 = r.u8()?;
        let valid = r.u64()?;
        let sorted = r.u64()?;

        let mut rows = [0u32; 64];
        for (id, count) in rows.iter_mut().enumerate() {
            if valid & (1u64 << id) != 0 {
                *count = r.u32().map_err(|_| {
                    crate::Error::new("table stream is truncated inside the row counts")
                })?;
            }
        }
        let extra_data = if heap_sizes & HEAP_EXTRA_DATA != 0 {
            Some(r.u32()?)
        } else {
            None
        };
        let unknown: Vec<(u8, u32)> = (0x2du8..64)
            .filter(|&id| valid & (1u64 << id) != 0)
            .map(|id| (id, rows[id as usize]))
            .collect();

        // Heap index widths come from the flags alone, even in a minimal
        // delta (System.Reflection.Metadata reads them that way).
        let large = |flag: u8| if heap_sizes & flag != 0 { 4 } else { 2 };
        let str_size = large(HEAP_STRINGS_LARGE);
        let guid_size = large(HEAP_GUID_LARGE);
        let blob_size = large(HEAP_BLOB_LARGE);

        let index_size = |t: Table| -> u8 {
            if minimal_delta || rows[t as usize] >= 0x1_0000 {
                4
            } else {
                2
            }
        };
        let coded_size = |c: Coded| -> u8 {
            if minimal_delta {
                return 4;
            }
            let limit = 1u32 << (16 - c.tag_bits());
            let max = c
                .tables()
                .iter()
                .flatten()
                .map(|&t| rows[t as usize])
                .max()
                .unwrap_or(0);
            if max < limit { 2 } else { 4 }
        };

        let mut info = [TableInfo::default(); 0x2d];
        let mut widths = [[0u8; 9]; 0x2d];
        let rows_start = r.pos();
        let mut offset = rows_start;
        for &table in Table::ALL {
            let t = table as usize;
            let mut row_size = 0usize;
            for (i, col) in schema(table).iter().enumerate() {
                let w = match *col {
                    Col::U16 => 2,
                    Col::U32 => 4,
                    Col::Str => str_size,
                    Col::Guid => guid_size,
                    Col::Blob => blob_size,
                    Col::Index(target) => index_size(target),
                    Col::List(ptr, target) => index_size(ptr).max(index_size(target)),
                    Col::Coded(c) => coded_size(c),
                };
                widths[t][i] = w;
                row_size += usize::from(w);
            }
            let count = rows[t];
            info[t] = TableInfo {
                rows: count,
                row_size,
                offset,
            };
            offset = (count as usize)
                .checked_mul(row_size)
                .and_then(|n| n.checked_add(offset))
                .ok_or_else(|| crate::Error::new("table sizes overflow"))?;
        }
        if offset > data.len() {
            let short = Table::ALL
                .iter()
                .find(|&&t| {
                    let i = info[t as usize];
                    i.offset + i.rows as usize * i.row_size > data.len()
                })
                .copied()
                .unwrap_or(Table::Module);
            bail!(
                "table stream is truncated: the {} table needs bytes up to {offset:#x} of the stream, which is {:#x} bytes long",
                short.ecma_name(),
                data.len()
            );
        }

        Ok(Tables {
            data,
            kind,
            major_version,
            minor_version,
            heap_sizes,
            valid,
            sorted,
            unknown,
            extra_data,
            rows_start,
            info,
            widths,
            str_size,
            guid_size,
            blob_size,
        })
    }

    pub fn rows(&self, table: Table) -> u32 {
        self.info[table as usize].rows
    }

    pub fn is_sorted(&self, table: Table) -> bool {
        self.sorted & (1u64 << table as u8) != 0
    }

    /// Reads column `col` of 1-based row `row`. Out-of-range rows read as 0.
    pub fn get(&self, table: Table, row: u32, col: usize) -> u32 {
        let t = table as usize;
        let info = &self.info[t];
        if row == 0 || row > info.rows {
            return 0;
        }
        let widths = &self.widths[t];
        let mut at = info.offset + (row as usize - 1) * info.row_size;
        for w in &widths[..col] {
            at += usize::from(*w);
        }
        Reader::at(self.data, at).index(widths[col]).unwrap_or(0)
    }

    /// The width in bytes of one column, for the summary.
    pub fn width(&self, table: Table, col: usize) -> u8 {
        self.widths[table as usize][col]
    }

    /// Resolves a 1-based row of a `*Ptr`-indirected table: in `#-` streams
    /// the list columns of TypeDef, MethodDef, EventMap and PropertyMap index
    /// the pointer table, which in turn holds the real row.
    pub fn indirect(&self, ptr: Table, row: u32) -> u32 {
        if self.rows(ptr) == 0 {
            row
        } else {
            self.get(ptr, row, 0)
        }
    }

    /// Number of rows a list column can address: the pointer table when
    /// present, otherwise the target table.
    pub fn list_len(&self, ptr: Table, target: Table) -> u32 {
        if self.rows(ptr) > 0 {
            self.rows(ptr)
        } else {
            self.rows(target)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_bits_match_the_spec() {
        for (coded, bits) in [
            (Coded::TypeDefOrRef, 2),
            (Coded::HasConstant, 2),
            (Coded::HasCustomAttribute, 5),
            (Coded::HasFieldMarshal, 1),
            (Coded::HasDeclSecurity, 2),
            (Coded::MemberRefParent, 3),
            (Coded::HasSemantics, 1),
            (Coded::MethodDefOrRef, 1),
            (Coded::MemberForwarded, 1),
            (Coded::Implementation, 2),
            (Coded::CustomAttributeType, 3),
            (Coded::ResolutionScope, 2),
            (Coded::TypeOrMethodDef, 1),
        ] {
            assert_eq!(coded.tag_bits(), bits, "{coded:?}");
        }
    }

    #[test]
    fn coded_indexes_decode() {
        assert_eq!(Coded::TypeDefOrRef.decode(0x09), Some((Table::TypeRef, 2)));
        assert_eq!(
            Coded::ResolutionScope.decode(0x06),
            Some((Table::AssemblyRef, 1))
        );
        assert_eq!(
            Coded::CustomAttributeType.decode(0x0b),
            Some((Table::MemberRef, 1))
        );
        assert_eq!(Coded::CustomAttributeType.decode(0x09), None);
        assert_eq!(
            Coded::HasCustomAttribute.decode(0x2e),
            Some((Table::Assembly, 1))
        );
        assert_eq!(Coded::TypeDefOrRef.decode(0x03), None);
    }

    /// Builds a table stream with the given row counts and nothing else.
    fn stream(heap_sizes: u8, counts: &[(Table, u32)]) -> Vec<u8> {
        let mut valid = 0u64;
        for (t, _) in counts {
            valid |= 1 << *t as u8;
        }
        let mut out = vec![0, 0, 0, 0, 2, 0, heap_sizes, 1];
        out.extend_from_slice(&valid.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        let mut sorted: Vec<_> = counts.to_vec();
        sorted.sort();
        for (_, n) in &sorted {
            out.extend_from_slice(&n.to_le_bytes());
        }
        out
    }

    #[test]
    fn row_sizes_follow_row_counts_and_heap_flags() {
        // Small everything: TypeDef = 4 + 2 + 2 + 2 + 2 + 2.
        let data = [stream(0, &[(Table::TypeDef, 1)]), vec![0; 14]].concat();
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.info[Table::TypeDef as usize].row_size, 14);

        // Large #Strings: both name columns widen.
        let data = [
            stream(HEAP_STRINGS_LARGE, &[(Table::TypeDef, 1)]),
            vec![0; 18],
        ]
        .concat();
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.info[Table::TypeDef as usize].row_size, 18);

        // TypeDefOrRef has 2 tag bits, so 0x4000 TypeRefs force 4 bytes,
        // but 0x3fff do not.
        let short = stream(0, &[(Table::TypeRef, 0x3fff)]);
        let t = Tables::parse(&short, TablesKind::Compressed, false);
        assert!(t.is_err(), "rows are missing, so this must fail");
        let mut data = stream(0, &[(Table::TypeRef, 0x3fff), (Table::TypeDef, 1)]);
        data.resize(data.len() + 0x3fff * 6 + 14, 0);
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.info[Table::TypeDef as usize].row_size, 14);
        // (TypeRef's own ResolutionScope column widens too: 4 + 2 + 2.)
        let mut data = stream(0, &[(Table::TypeRef, 0x4000), (Table::TypeDef, 1)]);
        data.resize(data.len() + 0x4000 * 8 + 16, 0);
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.info[Table::TypeDef as usize].row_size, 16);

        // HasCustomAttribute has 5 tag bits: the limit is 0x800 rows.
        let mut data = stream(0, &[(Table::Param, 0x800), (Table::CustomAttribute, 1)]);
        data.resize(data.len() + 0x800 * 6 + 8, 0);
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.info[Table::CustomAttribute as usize].row_size, 8);
    }

    #[test]
    fn extra_data_shifts_the_rows() {
        let mut data = stream(HEAP_EXTRA_DATA, &[(Table::ModuleRef, 1)]);
        data.extend_from_slice(&0xdead_beefu32.to_le_bytes());
        data.extend_from_slice(&7u16.to_le_bytes());
        let t = Tables::parse(&data, TablesKind::Compressed, false).unwrap();
        assert_eq!(t.extra_data, Some(0xdead_beef));
        assert_eq!(t.get(Table::ModuleRef, 1, 0), 7);
    }

    #[test]
    fn minimal_delta_widens_every_table_index() {
        // Flags 4 bytes, names 2 + 2 (heap flags are still honoured),
        // Extends and both lists 4 each.
        let mut data = stream(0, &[(Table::TypeDef, 1)]);
        data.resize(data.len() + 20, 0);
        let t = Tables::parse(&data, TablesKind::Uncompressed, true).unwrap();
        assert_eq!(t.info[Table::TypeDef as usize].row_size, 20);
    }
}
