//! Signature blobs (ECMA-335 II.23.2): method, field, property, local
//! variable, type and method-instantiation signatures, decoded into a small
//! tree that the renderer in [`crate::assembly`] turns into IL-style text.
//!
//! The decoder accepts what System.Reflection.Metadata's decoder accepts
//! (the expected results in `tests/vectors/signatures.txt` come from it):
//! element type codes are read as compressed integers, `typedref` may
//! appear anywhere (the runtime's own CoreLib uses `typedref*`), TypeSpecs
//! are only allowed as custom modifiers, and a sentinel splits the fixed
//! parameters of a vararg call site from the variable ones.

use crate::Result;
use crate::reader::Reader;
use crate::tables::Table;

pub const ELEMENT_TYPE_VOID: u32 = 0x01;
pub const ELEMENT_TYPE_STRING: u32 = 0x0e;
pub const ELEMENT_TYPE_PTR: u32 = 0x0f;
pub const ELEMENT_TYPE_BYREF: u32 = 0x10;
pub const ELEMENT_TYPE_VALUETYPE: u32 = 0x11;
pub const ELEMENT_TYPE_CLASS: u32 = 0x12;
pub const ELEMENT_TYPE_VAR: u32 = 0x13;
pub const ELEMENT_TYPE_ARRAY: u32 = 0x14;
pub const ELEMENT_TYPE_GENERICINST: u32 = 0x15;
pub const ELEMENT_TYPE_TYPEDBYREF: u32 = 0x16;
pub const ELEMENT_TYPE_I: u32 = 0x18;
pub const ELEMENT_TYPE_U: u32 = 0x19;
pub const ELEMENT_TYPE_FNPTR: u32 = 0x1b;
pub const ELEMENT_TYPE_OBJECT: u32 = 0x1c;
pub const ELEMENT_TYPE_SZARRAY: u32 = 0x1d;
pub const ELEMENT_TYPE_MVAR: u32 = 0x1e;
pub const ELEMENT_TYPE_CMOD_REQD: u32 = 0x1f;
pub const ELEMENT_TYPE_CMOD_OPT: u32 = 0x20;
pub const ELEMENT_TYPE_SENTINEL: u32 = 0x41;
pub const ELEMENT_TYPE_PINNED: u32 = 0x45;

pub const SIG_HASTHIS: u8 = 0x20;
pub const SIG_EXPLICITTHIS: u8 = 0x40;
pub const SIG_GENERIC: u8 = 0x10;

/// Signature kinds, from the low nibble of the first byte.
pub const SIG_FIELD: u8 = 0x06;
pub const SIG_LOCAL: u8 = 0x07;
pub const SIG_PROPERTY: u8 = 0x08;
pub const SIG_GENERICINST: u8 = 0x0a;

/// Nesting limit for hostile signatures.
const MAX_DEPTH: u32 = 64;
/// The runtime's type loader caps array rank at 32 and SRM has no limit;
/// 64 keeps a three-byte hostile blob from rendering as megabytes of commas.
pub const MAX_RANK: u32 = 64;

/// Built-in types, by their ELEMENT_TYPE code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prim {
    Void,
    Bool,
    Char,
    I1,
    U1,
    I2,
    U2,
    I4,
    U4,
    I8,
    U8,
    R4,
    R8,
    String,
    TypedRef,
    I,
    U,
    Object,
}

impl Prim {
    fn from_code(code: u32) -> Option<Prim> {
        Some(match code {
            0x01 => Prim::Void,
            0x02 => Prim::Bool,
            0x03 => Prim::Char,
            0x04 => Prim::I1,
            0x05 => Prim::U1,
            0x06 => Prim::I2,
            0x07 => Prim::U2,
            0x08 => Prim::I4,
            0x09 => Prim::U4,
            0x0a => Prim::I8,
            0x0b => Prim::U8,
            0x0c => Prim::R4,
            0x0d => Prim::R8,
            0x0e => Prim::String,
            0x16 => Prim::TypedRef,
            0x18 => Prim::I,
            0x19 => Prim::U,
            0x1c => Prim::Object,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Prim::Void => "void",
            Prim::Bool => "bool",
            Prim::Char => "char",
            Prim::I1 => "int8",
            Prim::U1 => "uint8",
            Prim::I2 => "int16",
            Prim::U2 => "uint16",
            Prim::I4 => "int32",
            Prim::U4 => "uint32",
            Prim::I8 => "int64",
            Prim::U8 => "uint64",
            Prim::R4 => "float32",
            Prim::R8 => "float64",
            Prim::String => "string",
            Prim::TypedRef => "typedref",
            Prim::I => "native int",
            Prim::U => "native uint",
            Prim::Object => "object",
        }
    }
}

/// A TypeDef, TypeRef or TypeSpec reached from a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeHandle {
    pub table: Table,
    pub row: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypeSig {
    Prim(Prim),
    /// `kind` is the byte that introduced the handle: `0x12` (class),
    /// `0x11` (valuetype), or 0 for a custom modifier's type.
    Named {
        kind: u32,
        handle: TypeHandle,
    },
    GenericInst {
        generic: Box<TypeSig>,
        args: Vec<TypeSig>,
    },
    Var(u32),
    MVar(u32),
    SzArray(Box<TypeSig>),
    Array {
        elem: Box<TypeSig>,
        rank: u32,
        sizes: Vec<u32>,
        lo_bounds: Vec<i32>,
    },
    Ptr(Box<TypeSig>),
    ByRef(Box<TypeSig>),
    Pinned(Box<TypeSig>),
    FnPtr(Box<MethodSig>),
    Modified {
        modifier: Box<TypeSig>,
        required: bool,
        inner: Box<TypeSig>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MethodSig {
    pub header: u8,
    pub generic_count: u32,
    pub ret: TypeSig,
    pub params: Vec<TypeSig>,
    /// Number of parameters before the sentinel; equals `params.len()`
    /// when there is no sentinel.
    pub required: usize,
}

impl MethodSig {
    pub fn has_this(&self) -> bool {
        self.header & SIG_HASTHIS != 0
    }

    pub fn has_sentinel(&self) -> bool {
        self.required < self.params.len()
    }
}

/// Kind of a signature blob, judged by its first byte the way the runtime
/// does: calling conventions 0–5 and 9 are methods.
pub fn kind(header: u8) -> u8 {
    match header & 0x0f {
        0..=5 | 9 => 0,
        k => k,
    }
}

struct Decoder<'a> {
    r: Reader<'a>,
    depth: u32,
}

impl<'a> Decoder<'a> {
    fn new(blob: &'a [u8]) -> Self {
        Decoder {
            r: Reader::new(blob),
            depth: 0,
        }
    }

    fn header(&mut self) -> Result<u8> {
        self.r
            .u8()
            .map_err(|_| crate::Error::new("empty signature blob"))
    }

    fn type_handle(&mut self, kind: u32, allow_spec: bool) -> Result<TypeSig> {
        let value = self.r.compressed()?;
        let table = match value & 3 {
            0 => Table::TypeDef,
            1 => Table::TypeRef,
            2 => Table::TypeSpec,
            _ => bail!("invalid TypeDefOrRef tag in signature ({value:#x})"),
        };
        let row = value >> 2;
        if row == 0 {
            bail!("null type handle in signature");
        }
        if table == Table::TypeSpec && !allow_spec {
            bail!("TypeSpec where a TypeDef or TypeRef is required");
        }
        Ok(TypeSig::Named {
            kind,
            handle: TypeHandle { table, row },
        })
    }

    fn ty(&mut self) -> Result<TypeSig> {
        let code = self.r.compressed()?;
        self.ty_code(code)
    }

    fn ty_code(&mut self, code: u32) -> Result<TypeSig> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            bail!("signature is nested more than {MAX_DEPTH} levels deep");
        }
        let out = self.ty_inner(code);
        self.depth -= 1;
        out
    }

    fn ty_inner(&mut self, code: u32) -> Result<TypeSig> {
        if let Some(p) = Prim::from_code(code) {
            return Ok(TypeSig::Prim(p));
        }
        Ok(match code {
            ELEMENT_TYPE_PTR => TypeSig::Ptr(Box::new(self.ty()?)),
            ELEMENT_TYPE_BYREF => TypeSig::ByRef(Box::new(self.ty()?)),
            ELEMENT_TYPE_PINNED => TypeSig::Pinned(Box::new(self.ty()?)),
            ELEMENT_TYPE_SZARRAY => TypeSig::SzArray(Box::new(self.ty()?)),
            ELEMENT_TYPE_FNPTR => TypeSig::FnPtr(Box::new(self.method()?)),
            ELEMENT_TYPE_ARRAY => {
                let elem = self.ty()?;
                let rank = self.r.compressed()?;
                if rank > MAX_RANK {
                    bail!("array rank {rank} is larger than {MAX_RANK}");
                }
                let n = self.r.compressed()?;
                let mut sizes = Vec::new();
                for _ in 0..n {
                    sizes.push(self.r.compressed()?);
                }
                let n = self.r.compressed()?;
                let mut lo_bounds = Vec::new();
                for _ in 0..n {
                    lo_bounds.push(self.r.compressed_signed()?);
                }
                TypeSig::Array {
                    elem: Box::new(elem),
                    rank,
                    sizes,
                    lo_bounds,
                }
            }
            ELEMENT_TYPE_CMOD_REQD | ELEMENT_TYPE_CMOD_OPT => {
                let modifier = self.type_handle(0, true)?;
                let inner = self.ty()?;
                TypeSig::Modified {
                    modifier: Box::new(modifier),
                    required: code == ELEMENT_TYPE_CMOD_REQD,
                    inner: Box::new(inner),
                }
            }
            ELEMENT_TYPE_GENERICINST => {
                let kind = u32::from(self.r.u8()?);
                if kind != ELEMENT_TYPE_CLASS && kind != ELEMENT_TYPE_VALUETYPE {
                    bail!("generic instantiation of kind {kind:#x}, not class or valuetype");
                }
                let generic = self.type_handle(kind, false)?;
                let count = self.r.compressed()?;
                if count == 0 {
                    bail!("generic instantiation with no type arguments");
                }
                let mut args = Vec::new();
                for _ in 0..count {
                    args.push(self.ty()?);
                }
                TypeSig::GenericInst {
                    generic: Box::new(generic),
                    args,
                }
            }
            ELEMENT_TYPE_VAR => TypeSig::Var(self.r.compressed()?),
            ELEMENT_TYPE_MVAR => TypeSig::MVar(self.r.compressed()?),
            ELEMENT_TYPE_CLASS | ELEMENT_TYPE_VALUETYPE => self.type_handle(code, false)?,
            _ => bail!("unexpected element type {code:#x} in signature"),
        })
    }

    fn method(&mut self) -> Result<MethodSig> {
        let header = self.header()?;
        let k = kind(header);
        if k != 0 && k != SIG_PROPERTY {
            bail!("expected a method or property signature, found kind {k:#x}");
        }
        let generic_count = if header & SIG_GENERIC != 0 {
            self.r.compressed()?
        } else {
            0
        };
        let count = self.r.compressed()?;
        let ret = self.ty()?;
        let mut params = Vec::new();
        let mut required = None;
        for _ in 0..count {
            let code = self.r.compressed()?;
            if code == ELEMENT_TYPE_SENTINEL && required.is_none() {
                required = Some(params.len());
                params.push(self.ty()?);
            } else {
                params.push(self.ty_code(code)?);
            }
        }
        Ok(MethodSig {
            header,
            generic_count,
            ret,
            required: required.unwrap_or(params.len()),
            params,
        })
    }
}

/// Decodes a MethodDef, MemberRef, StandAloneSig (calli), property or
/// function pointer signature.
pub fn method_sig(blob: &[u8]) -> Result<MethodSig> {
    Decoder::new(blob).method()
}

/// Decodes a field signature (`FIELD` header, then one type).
pub fn field_sig(blob: &[u8]) -> Result<TypeSig> {
    let mut d = Decoder::new(blob);
    let header = d.header()?;
    if kind(header) != SIG_FIELD {
        bail!("expected a field signature, found header {header:#04x}");
    }
    d.ty()
}

/// Decodes a TypeSpec blob: a single type.
pub fn type_spec(blob: &[u8]) -> Result<TypeSig> {
    Decoder::new(blob).ty()
}

/// Decodes a local variable signature (`LOCAL_SIG`, count, types).
pub fn locals_sig(blob: &[u8]) -> Result<Vec<TypeSig>> {
    let mut d = Decoder::new(blob);
    let header = d.header()?;
    if kind(header) != SIG_LOCAL {
        bail!("expected a local variable signature, found header {header:#04x}");
    }
    let count = d.r.compressed()?;
    if count == 0 {
        bail!("local variable signature with no locals");
    }
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(d.ty()?);
    }
    Ok(out)
}

/// Decodes a MethodSpec instantiation (`GENERICINST`, count, types).
pub fn method_spec(blob: &[u8]) -> Result<Vec<TypeSig>> {
    let mut d = Decoder::new(blob);
    let header = d.header()?;
    if kind(header) != SIG_GENERICINST {
        bail!("expected a method instantiation, found header {header:#04x}");
    }
    let count = d.r.compressed()?;
    if count == 0 {
        bail!("method instantiation with no type arguments");
    }
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(d.ty()?);
    }
    Ok(out)
}

/// The calling-convention words that prefix a rendered method signature.
pub fn header_prefix(header: u8) -> String {
    let mut s = String::new();
    if header & SIG_HASTHIS != 0 {
        s.push_str("instance ");
    }
    if header & SIG_EXPLICITTHIS != 0 {
        s.push_str("explicit ");
    }
    match header & 0x0f {
        0 | SIG_PROPERTY => {}
        1 => s.push_str("unmanaged cdecl "),
        2 => s.push_str("unmanaged stdcall "),
        3 => s.push_str("unmanaged thiscall "),
        4 => s.push_str("unmanaged fastcall "),
        5 => s.push_str("vararg "),
        9 => s.push_str("unmanaged "),
        other => s.push_str(&format!("callconv({other:#x}) ")),
    }
    s
}

/// One dimension of an `ARRAY` shape: `""` when unbounded from zero,
/// `lo...` with only a lower bound, `lo...hi` with a size.
pub fn array_dims(rank: u32, sizes: &[u32], lo_bounds: &[i32]) -> String {
    let dims: Vec<String> = (0..rank as usize)
        .map(
            |i| match (lo_bounds.get(i).copied(), sizes.get(i).copied()) {
                (None | Some(0), None) => String::new(),
                (Some(lo), None) => format!("{lo}..."),
                (lo, Some(size)) => {
                    let lo = i64::from(lo.unwrap_or(0));
                    format!("{lo}...{}", lo + i64::from(size) - 1)
                }
            },
        )
        .collect();
    if rank == 1 && dims[0].is_empty() {
        "*".to_string()
    } else {
        dims.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_static_method() {
        // static int32 Add(int32, int32)
        let sig = method_sig(&[0x00, 0x02, 0x08, 0x08, 0x08]).unwrap();
        assert_eq!(sig.ret, TypeSig::Prim(Prim::I4));
        assert_eq!(sig.params.len(), 2);
        assert!(!sig.has_this() && !sig.has_sentinel());
    }

    #[test]
    fn decodes_generic_instances_and_parameters() {
        // instance class List`1<!0> Get<1>(!!0) with List`1 = TypeRef 1
        let sig = method_sig(&[
            0x30, 0x01, 0x01, 0x15, 0x12, 0x05, 0x01, 0x13, 0x00, 0x1e, 0x00,
        ])
        .unwrap();
        assert_eq!(sig.generic_count, 1);
        assert_eq!(
            sig.ret,
            TypeSig::GenericInst {
                generic: Box::new(TypeSig::Named {
                    kind: ELEMENT_TYPE_CLASS,
                    handle: TypeHandle {
                        table: Table::TypeRef,
                        row: 1
                    }
                }),
                args: vec![TypeSig::Var(0)],
            }
        );
        assert_eq!(sig.params, vec![TypeSig::MVar(0)]);
    }

    #[test]
    fn decodes_arrays_with_bounds() {
        // int32[2...5, 0...] : rank 2, one size (4), two lower bounds (2, 0)
        let t = type_spec(&[0x14, 0x08, 0x02, 0x01, 0x04, 0x02, 0x04, 0x00]).unwrap();
        let TypeSig::Array {
            rank,
            sizes,
            lo_bounds,
            ..
        } = &t
        else {
            panic!("{t:?}");
        };
        assert_eq!(
            (*rank, sizes.as_slice(), lo_bounds.as_slice()),
            (2, &[4][..], &[2, 0][..])
        );
        assert_eq!(array_dims(*rank, sizes, lo_bounds), "2...5,");
        assert_eq!(array_dims(2, &[], &[0, 0]), ",");
        assert_eq!(array_dims(1, &[], &[]), "*");
        assert_eq!(array_dims(3, &[3], &[-1, 7]), "-1...1,7...,");
    }

    #[test]
    fn decodes_vararg_call_sites() {
        // vararg void (int32, ..., string)
        let sig = method_sig(&[0x05, 0x02, 0x01, 0x08, 0x41, 0x0e]).unwrap();
        assert_eq!(sig.required, 1);
        assert_eq!(sig.params.len(), 2);
        assert!(sig.has_sentinel());
    }

    #[test]
    fn decodes_modifiers_pointers_and_function_pointers() {
        // int32 modreq(TypeRef 2) volatile field
        let t = field_sig(&[0x06, 0x1f, 0x09, 0x08]).unwrap();
        assert!(matches!(t, TypeSig::Modified { required: true, .. }));
        // method unmanaged cdecl int32 *(uint8*&)
        let t = field_sig(&[0x06, 0x1b, 0x01, 0x01, 0x08, 0x10, 0x0f, 0x05]).unwrap();
        let TypeSig::FnPtr(m) = t else { panic!() };
        assert_eq!(m.header, 1);
        assert_eq!(
            m.params,
            vec![TypeSig::ByRef(Box::new(TypeSig::Ptr(Box::new(
                TypeSig::Prim(Prim::U1)
            ))))]
        );
        // pinned locals and typedref
        let locals = locals_sig(&[0x07, 0x02, 0x45, 0x10, 0x08, 0x16]).unwrap();
        assert_eq!(locals.len(), 2);
        assert_eq!(locals[1], TypeSig::Prim(Prim::TypedRef));
    }

    #[test]
    fn rejects_what_the_runtime_rejects() {
        assert!(type_spec(&[]).is_err());
        assert!(
            field_sig(&[0x00, 0x08]).is_err(),
            "method header on a field"
        );
        assert!(type_spec(&[0x12, 0x0a]).is_err(), "class of a TypeSpec");
        assert!(type_spec(&[0x12, 0x00]).is_err(), "null handle");
        assert!(type_spec(&[0x12, 0x03]).is_err(), "bad tag");
        assert!(
            type_spec(&[0x15, 0x12, 0x05, 0x00]).is_err(),
            "no type arguments"
        );
        assert!(type_spec(&[0x41]).is_err(), "stray sentinel");
        assert!(method_spec(&[0x0a, 0x00]).is_err());
        assert!(locals_sig(&[0x07, 0x00]).is_err());
        // Deep nesting is cut off instead of overflowing the stack.
        let deep = vec![0x0f; 10_000];
        assert!(type_spec(&deep).is_err());
    }
}
