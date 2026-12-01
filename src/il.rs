//! Method bodies (ECMA-335 II.25.4) and IL disassembly with the full
//! Partition III opcode table, resolving tokens to names.

use std::fmt::Write as _;

use crate::assembly::{Assembly, GenericContext, col, escape};
use crate::canonical::{method_spec_args, standalone_sig};
use crate::output::{CYAN, DIM, GREEN, MAGENTA, Style, YELLOW, display_utf16};
use crate::reader::Reader;
use crate::sig;
use crate::tables::{Coded, Table};
use crate::{Error, Result};

/// Operand kinds, named as in Partition III and System.Reflection.Emit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    None,
    ShortI,
    I,
    I8,
    ShortR,
    R,
    ShortBrTarget,
    BrTarget,
    Switch,
    ShortVar,
    Var,
    Method,
    Field,
    Type,
    Tok,
    String,
    Sig,
}

impl Operand {
    pub fn name(self) -> &'static str {
        match self {
            Operand::None => "InlineNone",
            Operand::ShortI => "ShortInlineI",
            Operand::I => "InlineI",
            Operand::I8 => "InlineI8",
            Operand::ShortR => "ShortInlineR",
            Operand::R => "InlineR",
            Operand::ShortBrTarget => "ShortInlineBrTarget",
            Operand::BrTarget => "InlineBrTarget",
            Operand::Switch => "InlineSwitch",
            Operand::ShortVar => "ShortInlineVar",
            Operand::Var => "InlineVar",
            Operand::Method => "InlineMethod",
            Operand::Field => "InlineField",
            Operand::Type => "InlineType",
            Operand::Tok => "InlineTok",
            Operand::String => "InlineString",
            Operand::Sig => "InlineSig",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OpCode {
    /// One byte, or `0xfe00 | second byte` for two-byte opcodes.
    pub value: u16,
    pub name: &'static str,
    pub operand: Operand,
}

macro_rules! ops {
    ($($v:literal $n:literal $o:ident),* $(,)?) => {
        &[$(OpCode { value: $v, name: $n, operand: Operand::$o }),*]
    };
}

/// Every instruction defined by ECMA-335 Partition III, in opcode order.
pub const OPCODES: &[OpCode] = ops![
    0x00 "nop" None, 0x01 "break" None, 0x02 "ldarg.0" None, 0x03 "ldarg.1" None,
    0x04 "ldarg.2" None, 0x05 "ldarg.3" None, 0x06 "ldloc.0" None, 0x07 "ldloc.1" None,
    0x08 "ldloc.2" None, 0x09 "ldloc.3" None, 0x0a "stloc.0" None, 0x0b "stloc.1" None,
    0x0c "stloc.2" None, 0x0d "stloc.3" None, 0x0e "ldarg.s" ShortVar, 0x0f "ldarga.s" ShortVar,
    0x10 "starg.s" ShortVar, 0x11 "ldloc.s" ShortVar, 0x12 "ldloca.s" ShortVar,
    0x13 "stloc.s" ShortVar, 0x14 "ldnull" None, 0x15 "ldc.i4.m1" None, 0x16 "ldc.i4.0" None,
    0x17 "ldc.i4.1" None, 0x18 "ldc.i4.2" None, 0x19 "ldc.i4.3" None, 0x1a "ldc.i4.4" None,
    0x1b "ldc.i4.5" None, 0x1c "ldc.i4.6" None, 0x1d "ldc.i4.7" None, 0x1e "ldc.i4.8" None,
    0x1f "ldc.i4.s" ShortI, 0x20 "ldc.i4" I, 0x21 "ldc.i8" I8, 0x22 "ldc.r4" ShortR,
    0x23 "ldc.r8" R, 0x25 "dup" None, 0x26 "pop" None, 0x27 "jmp" Method, 0x28 "call" Method,
    0x29 "calli" Sig, 0x2a "ret" None, 0x2b "br.s" ShortBrTarget, 0x2c "brfalse.s" ShortBrTarget,
    0x2d "brtrue.s" ShortBrTarget, 0x2e "beq.s" ShortBrTarget, 0x2f "bge.s" ShortBrTarget,
    0x30 "bgt.s" ShortBrTarget, 0x31 "ble.s" ShortBrTarget, 0x32 "blt.s" ShortBrTarget,
    0x33 "bne.un.s" ShortBrTarget, 0x34 "bge.un.s" ShortBrTarget, 0x35 "bgt.un.s" ShortBrTarget,
    0x36 "ble.un.s" ShortBrTarget, 0x37 "blt.un.s" ShortBrTarget, 0x38 "br" BrTarget,
    0x39 "brfalse" BrTarget, 0x3a "brtrue" BrTarget, 0x3b "beq" BrTarget, 0x3c "bge" BrTarget,
    0x3d "bgt" BrTarget, 0x3e "ble" BrTarget, 0x3f "blt" BrTarget, 0x40 "bne.un" BrTarget,
    0x41 "bge.un" BrTarget, 0x42 "bgt.un" BrTarget, 0x43 "ble.un" BrTarget,
    0x44 "blt.un" BrTarget, 0x45 "switch" Switch, 0x46 "ldind.i1" None, 0x47 "ldind.u1" None,
    0x48 "ldind.i2" None, 0x49 "ldind.u2" None, 0x4a "ldind.i4" None, 0x4b "ldind.u4" None,
    0x4c "ldind.i8" None, 0x4d "ldind.i" None, 0x4e "ldind.r4" None, 0x4f "ldind.r8" None,
    0x50 "ldind.ref" None, 0x51 "stind.ref" None, 0x52 "stind.i1" None, 0x53 "stind.i2" None,
    0x54 "stind.i4" None, 0x55 "stind.i8" None, 0x56 "stind.r4" None, 0x57 "stind.r8" None,
    0x58 "add" None, 0x59 "sub" None, 0x5a "mul" None, 0x5b "div" None, 0x5c "div.un" None,
    0x5d "rem" None, 0x5e "rem.un" None, 0x5f "and" None, 0x60 "or" None, 0x61 "xor" None,
    0x62 "shl" None, 0x63 "shr" None, 0x64 "shr.un" None, 0x65 "neg" None, 0x66 "not" None,
    0x67 "conv.i1" None, 0x68 "conv.i2" None, 0x69 "conv.i4" None, 0x6a "conv.i8" None,
    0x6b "conv.r4" None, 0x6c "conv.r8" None, 0x6d "conv.u4" None, 0x6e "conv.u8" None,
    0x6f "callvirt" Method, 0x70 "cpobj" Type, 0x71 "ldobj" Type, 0x72 "ldstr" String,
    0x73 "newobj" Method, 0x74 "castclass" Type, 0x75 "isinst" Type, 0x76 "conv.r.un" None,
    0x79 "unbox" Type, 0x7a "throw" None, 0x7b "ldfld" Field, 0x7c "ldflda" Field,
    0x7d "stfld" Field, 0x7e "ldsfld" Field, 0x7f "ldsflda" Field, 0x80 "stsfld" Field,
    0x81 "stobj" Type, 0x82 "conv.ovf.i1.un" None, 0x83 "conv.ovf.i2.un" None,
    0x84 "conv.ovf.i4.un" None, 0x85 "conv.ovf.i8.un" None, 0x86 "conv.ovf.u1.un" None,
    0x87 "conv.ovf.u2.un" None, 0x88 "conv.ovf.u4.un" None, 0x89 "conv.ovf.u8.un" None,
    0x8a "conv.ovf.i.un" None, 0x8b "conv.ovf.u.un" None, 0x8c "box" Type, 0x8d "newarr" Type,
    0x8e "ldlen" None, 0x8f "ldelema" Type, 0x90 "ldelem.i1" None, 0x91 "ldelem.u1" None,
    0x92 "ldelem.i2" None, 0x93 "ldelem.u2" None, 0x94 "ldelem.i4" None, 0x95 "ldelem.u4" None,
    0x96 "ldelem.i8" None, 0x97 "ldelem.i" None, 0x98 "ldelem.r4" None, 0x99 "ldelem.r8" None,
    0x9a "ldelem.ref" None, 0x9b "stelem.i" None, 0x9c "stelem.i1" None, 0x9d "stelem.i2" None,
    0x9e "stelem.i4" None, 0x9f "stelem.i8" None, 0xa0 "stelem.r4" None, 0xa1 "stelem.r8" None,
    0xa2 "stelem.ref" None, 0xa3 "ldelem" Type, 0xa4 "stelem" Type, 0xa5 "unbox.any" Type,
    0xb3 "conv.ovf.i1" None, 0xb4 "conv.ovf.u1" None, 0xb5 "conv.ovf.i2" None,
    0xb6 "conv.ovf.u2" None, 0xb7 "conv.ovf.i4" None, 0xb8 "conv.ovf.u4" None,
    0xb9 "conv.ovf.i8" None, 0xba "conv.ovf.u8" None, 0xc2 "refanyval" Type, 0xc3 "ckfinite" None,
    0xc6 "mkrefany" Type, 0xd0 "ldtoken" Tok, 0xd1 "conv.u2" None, 0xd2 "conv.u1" None,
    0xd3 "conv.i" None, 0xd4 "conv.ovf.i" None, 0xd5 "conv.ovf.u" None, 0xd6 "add.ovf" None,
    0xd7 "add.ovf.un" None, 0xd8 "mul.ovf" None, 0xd9 "mul.ovf.un" None, 0xda "sub.ovf" None,
    0xdb "sub.ovf.un" None, 0xdc "endfinally" None, 0xdd "leave" BrTarget,
    0xde "leave.s" ShortBrTarget, 0xdf "stind.i" None, 0xe0 "conv.u" None,
    0xfe00 "arglist" None, 0xfe01 "ceq" None, 0xfe02 "cgt" None, 0xfe03 "cgt.un" None,
    0xfe04 "clt" None, 0xfe05 "clt.un" None, 0xfe06 "ldftn" Method, 0xfe07 "ldvirtftn" Method,
    0xfe09 "ldarg" Var, 0xfe0a "ldarga" Var, 0xfe0b "starg" Var, 0xfe0c "ldloc" Var,
    0xfe0d "ldloca" Var, 0xfe0e "stloc" Var, 0xfe0f "localloc" None, 0xfe11 "endfilter" None,
    0xfe12 "unaligned." ShortI, 0xfe13 "volatile." None, 0xfe14 "tail." None,
    0xfe15 "initobj" Type, 0xfe16 "constrained." Type, 0xfe17 "cpblk" None,
    0xfe18 "initblk" None, 0xfe19 "no." ShortI, 0xfe1a "rethrow" None, 0xfe1c "sizeof" Type,
    0xfe1d "refanytype" None, 0xfe1e "readonly." None,
];

/// Opcode lookup tables, indexed by the (last) opcode byte.
struct Lookup {
    one: [Option<&'static OpCode>; 256],
    two: [Option<&'static OpCode>; 256],
}

fn lookup() -> &'static Lookup {
    use std::sync::OnceLock;
    static TABLE: OnceLock<Lookup> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut l = Lookup {
            one: [None; 256],
            two: [None; 256],
        };
        for op in OPCODES {
            if op.value >= 0xfe00 {
                l.two[(op.value & 0xff) as usize] = Some(op);
            } else {
                l.one[op.value as usize] = Some(op);
            }
        }
        l
    })
}

#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    None,
    Int(i64),
    /// Raw IEEE bits, so printing never changes the value.
    F32(u32),
    F64(u64),
    Target(u32),
    Switch(Vec<u32>),
    Var(u32),
    Token(u32),
}

#[derive(Debug, Clone)]
pub struct Insn {
    pub offset: u32,
    pub op: &'static OpCode,
    pub arg: Arg,
}

/// Decodes an IL stream. On error returns the instructions decoded so
/// far together with the error.
pub fn decode(code: &[u8]) -> (Vec<Insn>, Option<Error>) {
    let mut out = Vec::new();
    let mut r = Reader::new(code);
    let table = lookup();
    while !r.is_empty() {
        let offset = r.pos() as u32;
        let step = (|| -> Result<Insn> {
            let b = r.u8()?;
            let op = if b == 0xfe {
                let b2 = r.u8()?;
                table.two[b2 as usize]
                    .ok_or_else(|| Error::new(format!("unknown opcode fe {b2:02x}")))?
            } else {
                table.one[b as usize]
                    .ok_or_else(|| Error::new(format!("unknown opcode {b:02x}")))?
            };
            let arg = match op.operand {
                Operand::None => Arg::None,
                Operand::ShortI => {
                    if op.value == 0x1f {
                        Arg::Int(i64::from(r.i8()?))
                    } else {
                        Arg::Int(i64::from(r.u8()?))
                    }
                }
                Operand::I => Arg::Int(i64::from(r.i32()?)),
                Operand::I8 => Arg::Int(r.u64()? as i64),
                Operand::ShortR => Arg::F32(r.u32()?),
                Operand::R => Arg::F64(r.u64()?),
                Operand::ShortBrTarget => {
                    let d = i64::from(r.i8()?);
                    Arg::Target((r.pos() as i64 + d) as u32)
                }
                Operand::BrTarget => {
                    let d = i64::from(r.i32()?);
                    Arg::Target((r.pos() as i64 + d) as u32)
                }
                Operand::Switch => {
                    let n = r.u32()? as usize;
                    if n > r.remaining() / 4 {
                        bail!("switch with {n} targets runs past the end of the method");
                    }
                    let mut deltas = Vec::with_capacity(n);
                    for _ in 0..n {
                        deltas.push(i64::from(r.i32()?));
                    }
                    let base = r.pos() as i64;
                    Arg::Switch(deltas.iter().map(|d| (base + d) as u32).collect())
                }
                Operand::ShortVar => Arg::Var(u32::from(r.u8()?)),
                Operand::Var => Arg::Var(u32::from(r.u16()?)),
                _ => Arg::Token(r.u32()?),
            };
            Ok(Insn { offset, op, arg })
        })();
        match step {
            Ok(insn) => out.push(insn),
            Err(e) => return (out, Some(Error::new(format!("IL_{offset:04x}: {e}")))),
        }
    }
    (out, None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clause {
    /// 0 catch, 1 filter, 2 finally, 4 fault.
    pub kind: u32,
    pub try_offset: u32,
    pub try_length: u32,
    pub handler_offset: u32,
    pub handler_length: u32,
    /// Catch type token, or the filter's start offset.
    pub extra: u32,
}

#[derive(Debug, Clone)]
pub struct Body<'a> {
    pub tiny: bool,
    pub header_size: usize,
    pub flags: u16,
    pub max_stack: u16,
    pub code_size: u32,
    pub local_sig: u32,
    pub code: &'a [u8],
    pub eh_fat: bool,
    pub clauses: Vec<Clause>,
}

impl Body<'_> {
    pub fn init_locals(&self) -> bool {
        !self.tiny && self.flags & 0x10 != 0
    }
}

/// Parses the method body at `rva`, as the runtime's reader does: one
/// exception-handling section is read when the header says there are more
/// sections.
pub fn body<'a>(asm: &Assembly<'a>, rva: u32) -> Result<Body<'a>> {
    let data = asm.pe.slice_from(rva)?;
    let mut r = Reader::new(data);
    let b0 = r.u8()?;
    match b0 & 3 {
        2 => {
            let size = u32::from(b0 >> 2);
            let code = r.bytes(size as usize)?;
            return Ok(Body {
                tiny: true,
                header_size: 1,
                flags: u16::from(b0 & 3),
                max_stack: 8,
                code_size: size,
                local_sig: 0,
                code,
                eh_fat: false,
                clauses: Vec::new(),
            });
        }
        3 => {}
        _ => bail!("invalid method header byte {b0:#04x} at RVA {rva:#x}"),
    }
    let b1 = r.u8()?;
    if b1 >> 4 != 3 {
        bail!(
            "fat method header at RVA {rva:#x} has size {} dwords, expected 3",
            b1 >> 4
        );
    }
    let flags = u16::from_le_bytes([b0, b1]) & 0x0fff;
    let max_stack = r.u16()?;
    let code_size = r.u32()?;
    let local_sig = r.u32()?;
    if local_sig != 0 && local_sig >> 24 != 0x11 {
        bail!("local signature token {local_sig:#010x} is not a StandAloneSig");
    }
    let code = r
        .bytes(code_size as usize)
        .map_err(|_| Error::new(format!("method body at RVA {rva:#x} is truncated")))?;
    let mut clauses = Vec::new();
    let mut eh_fat = false;
    if flags & 0x08 != 0 {
        let pad = (4 - r.pos() % 4) % 4;
        r.skip(pad)?;
        let kind = r.u8()?;
        if kind & 0x01 == 0 {
            bail!("method data section at RVA {rva:#x} is not an exception table ({kind:#04x})");
        }
        eh_fat = kind & 0x40 != 0;
        let mut size = usize::from(r.u8()?);
        if eh_fat {
            size += usize::from(r.u16()?) << 8;
            for _ in 0..size / 24 {
                clauses.push(Clause {
                    kind: r.u32()?,
                    try_offset: r.u32()?,
                    try_length: r.u32()?,
                    handler_offset: r.u32()?,
                    handler_length: r.u32()?,
                    extra: r.u32()?,
                });
            }
        } else {
            r.skip(2)?;
            for _ in 0..size / 12 {
                clauses.push(Clause {
                    kind: u32::from(r.u16()?),
                    try_offset: u32::from(r.u16()?),
                    try_length: u32::from(r.u8()?),
                    handler_offset: u32::from(r.u16()?),
                    handler_length: u32::from(r.u8()?),
                    extra: r.u32()?,
                });
            }
        }
    }
    Ok(Body {
        tiny: false,
        header_size: 12,
        flags,
        max_stack,
        code_size,
        local_sig,
        code,
        eh_fat,
        clauses,
    })
}

/// Whether a MethodDef has an IL body to read: a non-zero RVA and the IL
/// code type (not native or runtime-provided).
pub fn has_il_body(asm: &Assembly, row: u32) -> bool {
    asm.get(Table::MethodDef, row, col::METHOD_RVA) != 0
        && asm.get(Table::MethodDef, row, col::METHOD_IMPL_FLAGS) & 3 == 0
}

// ---- token names -------------------------------------------------------------

fn token_row(asm: &Assembly, token: u32) -> Option<(Table, u32)> {
    let table = Table::from_id((token >> 24) as u8)?;
    let row = token & 0x00ff_ffff;
    (row != 0 && row <= asm.tables.rows(table)).then_some((table, row))
}

/// `RET Type::Name(PARAMS)` for a MethodDef, MemberRef or MethodSpec token.
fn method_operand(asm: &Assembly, token: u32) -> Option<String> {
    let (table, row) = token_row(asm, token)?;
    let none = GenericContext::NONE;
    Some(match table {
        Table::MethodDef => {
            let name = format!(
                "{}::{}",
                asm.type_def_name(asm.method_owner(row)),
                escape(&asm.str_col(Table::MethodDef, row, col::METHOD_NAME))
            );
            match asm.method_sig(row) {
                Ok(m) => asm.method_text(&name, &m, None, None, &none, true),
                Err(_) => format!("{} {name}", crate::assembly::BAD_SIGNATURE),
            }
        }
        Table::MemberRef => member_ref_operand(asm, row, None),
        Table::MethodSpec => {
            let args = method_spec_args(asm, row);
            let inner = asm.get(Table::MethodSpec, row, 0);
            match Coded::MethodDefOrRef.decode(inner) {
                Some((Table::MethodDef, r)) if r != 0 && r <= asm.tables.rows(Table::MethodDef) => {
                    let name = format!(
                        "{}::{}",
                        asm.type_def_name(asm.method_owner(r)),
                        escape(&asm.str_col(Table::MethodDef, r, col::METHOD_NAME))
                    );
                    match asm.method_sig(r) {
                        Ok(m) => generic_method(asm, &name, &m, &args),
                        Err(_) => format!("{} {name}", crate::assembly::BAD_SIGNATURE),
                    }
                }
                Some((Table::MemberRef, r)) if r != 0 && r <= asm.tables.rows(Table::MemberRef) => {
                    member_ref_operand(asm, r, Some(&args))
                }
                _ => return None,
            }
        }
        _ => return None,
    })
}

fn generic_method(asm: &Assembly, name: &str, m: &sig::MethodSig, args: &str) -> String {
    let inner = args.trim_start_matches('<').trim_end_matches('>');
    let names: Vec<String> = split_top_level(inner);
    asm.method_text(name, m, None, Some(&names), &GenericContext::NONE, true)
}

/// Splits `a,b<c,d>,e` at the commas that are not inside brackets.
fn split_top_level(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for c in s.chars() {
        match c {
            '<' | '(' | '[' => depth += 1,
            '>' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

fn member_ref_operand(asm: &Assembly, row: u32, inst: Option<&str>) -> String {
    let parent = asm.get(Table::MemberRef, row, col::MEMBERREF_PARENT);
    // A vararg call site's parent is the MethodDef itself: Type::Name already.
    let name = if matches!(
        Coded::MemberRefParent.decode(parent),
        Some((Table::MethodDef, _))
    ) {
        asm.member_ref_parent(row)
    } else {
        format!(
            "{}::{}",
            asm.member_ref_parent(row),
            escape(&asm.str_col(Table::MemberRef, row, col::MEMBERREF_NAME))
        )
    };
    let Ok(blob) = asm.blob(asm.get(Table::MemberRef, row, col::MEMBERREF_SIG)) else {
        return format!("{} {name}", crate::assembly::BAD_SIGNATURE);
    };
    if blob.first().map(|&h| sig::kind(h)) == Some(sig::SIG_FIELD) {
        return match sig::field_sig(blob) {
            Ok(t) => format!("{} {name}", asm.type_text(&t, &GenericContext::NONE)),
            Err(_) => format!("{} {name}", crate::assembly::BAD_SIGNATURE),
        };
    }
    match sig::method_sig(blob) {
        Ok(m) => match inst {
            Some(args) => generic_method(asm, &name, &m, args),
            None => asm.method_text(&name, &m, None, None, &GenericContext::NONE, true),
        },
        Err(_) => format!("{} {name}", crate::assembly::BAD_SIGNATURE),
    }
}

fn field_operand(asm: &Assembly, token: u32) -> Option<String> {
    let (table, row) = token_row(asm, token)?;
    Some(match table {
        Table::Field => {
            let owner = asm.field_owner(row);
            let name = escape(&asm.str_col(Table::Field, row, col::FIELD_NAME));
            let ty = asm
                .field_sig(row)
                .map(|t| asm.type_text(&t, &GenericContext::NONE))
                .unwrap_or_else(|_| crate::assembly::BAD_SIGNATURE.to_string());
            format!("{ty} {}::{name}", asm.type_def_name(owner))
        }
        Table::MemberRef => member_ref_operand(asm, row, None),
        _ => return None,
    })
}

fn type_operand(asm: &Assembly, token: u32) -> Option<String> {
    let (table, row) = token_row(asm, token)?;
    Some(match table {
        Table::TypeDef => asm.type_def_name(row),
        Table::TypeRef => asm.type_ref_name(row),
        Table::TypeSpec => asm
            .type_spec_sig(row)
            .map(|t| asm.type_text(&t, &GenericContext::NONE))
            .unwrap_or_else(|_| crate::assembly::BAD_SIGNATURE.to_string()),
        _ => return None,
    })
}

fn string_operand(asm: &Assembly, token: u32) -> Option<String> {
    if token >> 24 != 0x70 {
        return None;
    }
    let units = asm
        .root
        .user_strings
        .user_string(token & 0x00ff_ffff)
        .ok()?;
    Some(format!("\"{}\"", display_utf16(&units)))
}

fn operand_text(asm: &Assembly, insn: &Insn, arg_names: &[String], s: Style) -> String {
    let bad = |t: u32| s.paint(&format!("{t:#010x} (invalid token)"), crate::output::RED);
    match &insn.arg {
        Arg::None => String::new(),
        Arg::Int(v) => {
            if (-0xffff..=0xffff).contains(v) {
                v.to_string()
            } else if insn.op.operand == Operand::I {
                format!("{:#x}", *v as i32 as u32)
            } else {
                format!("{:#x}", *v as u64)
            }
        }
        Arg::F32(bits) => float(f64::from(f32::from_bits(*bits))),
        Arg::F64(bits) => float(f64::from_bits(*bits)),
        Arg::Target(t) => s.paint(&format!("IL_{t:04x}"), CYAN),
        Arg::Switch(ts) => {
            let parts: Vec<String> = ts.iter().map(|t| format!("IL_{t:04x}")).collect();
            s.paint(&format!("({})", parts.join(", ")), CYAN)
        }
        Arg::Var(i) => {
            let is_arg = matches!(
                insn.op.name,
                "ldarg.s" | "ldarga.s" | "starg.s" | "ldarg" | "ldarga" | "starg"
            );
            if is_arg {
                match arg_names.get(*i as usize) {
                    Some(n) if !n.is_empty() => n.clone(),
                    _ => i.to_string(),
                }
            } else {
                format!("V_{i}")
            }
        }
        Arg::Token(t) => {
            let text = match insn.op.operand {
                Operand::Method => method_operand(asm, *t),
                Operand::Field => field_operand(asm, *t),
                Operand::Type => type_operand(asm, *t),
                Operand::String => string_operand(asm, *t).map(|v| s.paint(&v, GREEN)),
                Operand::Sig => token_row(asm, *t)
                    .filter(|(tb, _)| *tb == Table::StandAloneSig)
                    .map(|(_, r)| standalone_sig(asm, r)),
                Operand::Tok => token_row(asm, *t).and_then(|(tb, _)| match tb {
                    Table::MethodDef | Table::MethodSpec => {
                        method_operand(asm, *t).map(|m| format!("method {m}"))
                    }
                    Table::MemberRef if !is_field_ref(asm, *t) => {
                        method_operand(asm, *t).map(|m| format!("method {m}"))
                    }
                    Table::Field | Table::MemberRef => {
                        field_operand(asm, *t).map(|f| format!("field {f}"))
                    }
                    _ => type_operand(asm, *t),
                }),
                _ => None,
            };
            text.unwrap_or_else(|| bad(*t))
        }
    }
}

fn is_field_ref(asm: &Assembly, token: u32) -> bool {
    asm.is_field_ref(token & 0x00ff_ffff)
}

fn float(v: f64) -> String {
    if v.is_nan() {
        "NaN".to_string()
    } else if v.is_infinite() {
        if v > 0.0 { "inf" } else { "-inf" }.to_string()
    } else {
        format!("{v:?}")
    }
}

// ---- --il view -----------------------------------------------------------------

fn find_methods(asm: &Assembly, target: &str) -> Result<Vec<u32>> {
    let (ty, method) = target
        .rsplit_once("::")
        .ok_or_else(|| Error::new(format!("--il needs TYPE::METHOD, got '{target}'")))?;
    let types: Vec<u32> = (1..=asm.tables.rows(Table::TypeDef))
        .filter(|&r| asm.type_def_name(r) == ty)
        .collect();
    if types.is_empty() {
        bail!("no type named '{ty}' (use the full name, with '/' for nested types)");
    }
    let found: Vec<u32> = types
        .iter()
        .flat_map(|&t| asm.methods(t))
        .filter(|&m| escape(&asm.str_col(Table::MethodDef, m, col::METHOD_NAME)) == method)
        .collect();
    if found.is_empty() {
        bail!("type '{ty}' has no method named '{method}'");
    }
    Ok(found)
}

pub fn render(asm: &Assembly, target: &str, s: Style) -> Result<String> {
    let mut out = String::new();
    for (i, m) in find_methods(asm, target)?.into_iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        render_method(asm, m, s, &mut out);
    }
    Ok(out)
}

fn render_method(asm: &Assembly, m: u32, s: Style, out: &mut String) {
    let rva = asm.get(Table::MethodDef, m, col::METHOD_RVA);
    let sig_offset = asm.get(Table::MethodDef, m, col::METHOD_SIG);
    let _ = writeln!(
        out,
        "{} {} {}",
        s.paint(".method", MAGENTA),
        s.paint(&crate::output::method_flag_words(asm, m), YELLOW),
        asm.method_def_text(m, false)
    );
    let _ = writeln!(
        out,
        "{}",
        s.paint(
            &format!(
                "  // {}::{}, token {:#010x}, RVA {rva:#010x}",
                asm.type_def_name(asm.method_owner(m)),
                escape(&asm.str_col(Table::MethodDef, m, col::METHOD_NAME)),
                Table::MethodDef.token(m)
            ),
            DIM
        )
    );
    let blob = asm.blob(sig_offset).unwrap_or_default();
    let hex: Vec<String> = blob.iter().map(|b| format!("{b:02x}")).collect();
    let _ = writeln!(
        out,
        "{}",
        s.paint(
            &format!(
                "  // MethodDef row {m}: name #Strings[{:#x}], signature #Blob[{sig_offset:#x}] = {}, params from Param row {}",
                asm.get(Table::MethodDef, m, col::METHOD_NAME),
                hex.join(" "),
                asm.get(Table::MethodDef, m, col::METHOD_PARAMS)
            ),
            DIM
        )
    );
    if !has_il_body(asm, m) {
        let why = if rva == 0 {
            "no body (abstract, extern or runtime-provided)"
        } else {
            "the body is not IL (native or runtime code type)"
        };
        let _ = writeln!(out, "{}", s.paint(&format!("  // {why}"), DIM));
        return;
    }
    let b = match body(asm, rva) {
        Ok(b) => b,
        Err(e) => {
            let _ = writeln!(
                out,
                "{}",
                s.paint(
                    &format!("  // cannot read the body: {e}"),
                    crate::output::RED
                )
            );
            return;
        }
    };
    let header = if b.tiny {
        format!("tiny header (1 byte), {} bytes of IL", b.code_size)
    } else {
        format!(
            "fat header (12 bytes), flags {:#05x}, {} bytes of IL{}",
            b.flags,
            b.code_size,
            if b.clauses.is_empty() {
                String::new()
            } else {
                format!(
                    ", {} exception clause{} ({} format)",
                    b.clauses.len(),
                    if b.clauses.len() == 1 { "" } else { "s" },
                    if b.eh_fat { "fat" } else { "small" }
                )
            }
        )
    };
    let _ = writeln!(out, "{}", s.paint(&format!("  // {header}"), DIM));
    let _ = writeln!(out, "  {} {}", s.paint(".maxstack", MAGENTA), b.max_stack);
    if b.local_sig != 0 {
        let row = b.local_sig & 0x00ff_ffff;
        let locals = asm
            .blob(asm.get(Table::StandAloneSig, row, 0))
            .and_then(sig::locals_sig);
        let text = match locals {
            Ok(ls) => ls
                .iter()
                .enumerate()
                .map(|(i, l)| format!("{} V_{i}", asm.type_text(l, &asm.method_context(m))))
                .collect::<Vec<_>>()
                .join(", "),
            Err(e) => format!("<bad local signature: {e}>"),
        };
        let _ = writeln!(
            out,
            "  {}{}({text})  {}",
            s.paint(".locals ", MAGENTA),
            if b.init_locals() { "init " } else { "" },
            s.paint(&format!("// {:#010x}", b.local_sig), DIM)
        );
    }

    // Argument names for ldarg and friends: `this` first for instance methods.
    let mut arg_names = Vec::new();
    if let Ok(sig) = asm.method_sig(m) {
        if sig.has_this() {
            arg_names.push("this".to_string());
        }
        arg_names.extend(asm.param_names(m, sig.params.len()));
    }
    let (insns, err) = decode(b.code);
    for insn in &insns {
        let operand = operand_text(asm, insn, &arg_names, s);
        let _ = writeln!(
            out,
            "  {}  {}{}",
            s.paint(&format!("IL_{:04x}:", insn.offset), DIM),
            s.paint(&format!("{:<12}", insn.op.name), YELLOW),
            if operand.is_empty() {
                String::new()
            } else {
                format!(" {operand}")
            }
        );
        trim_trailing(out);
    }
    if let Some(e) = err {
        let _ = writeln!(
            out,
            "{}",
            s.paint(&format!("  // decoding stopped: {e}"), crate::output::RED)
        );
    }
    for c in &b.clauses {
        let kind = match c.kind {
            0 => {
                let ty = type_operand(asm, c.extra).unwrap_or_else(|| format!("{:#010x}", c.extra));
                format!("catch {ty}")
            }
            1 => format!("filter IL_{:04x}", c.extra),
            2 => "finally".to_string(),
            4 => "fault".to_string(),
            k => format!("kind {k:#x}"),
        };
        let _ = writeln!(
            out,
            "  {} IL_{:04x} to IL_{:04x} {kind} handler IL_{:04x} to IL_{:04x}",
            s.paint(".try", MAGENTA),
            c.try_offset,
            c.try_offset.wrapping_add(c.try_length),
            c.handler_offset,
            c.handler_offset.wrapping_add(c.handler_length)
        );
    }
}

/// Instructions without an operand are padded for alignment; drop the
/// padding at the end of the line.
fn trim_trailing(out: &mut String) {
    if out.ends_with(" \n") {
        let trimmed = out.trim_end_matches([' ', '\n']).len();
        out.truncate(trimmed);
        out.push('\n');
    }
}

// ---- canonical form ------------------------------------------------------------

/// `--canonical-il`: every IL method body's header, exception clauses and
/// instructions with raw operands, for comparison with the checker.
pub fn canonical(asm: &Assembly) -> String {
    let mut out = String::new();
    for m in 1..=asm.tables.rows(Table::MethodDef) {
        if !has_il_body(asm, m) {
            continue;
        }
        let rva = asm.get(Table::MethodDef, m, col::METHOD_RVA);
        let b = match body(asm, rva) {
            Ok(b) => b,
            Err(_) => {
                let _ = writeln!(out, "body {m} error");
                continue;
            }
        };
        let _ = writeln!(
            out,
            "body {m} {} maxstack {} size {} init {} locals {:#010x} clauses {}",
            if b.tiny { "tiny" } else { "fat" },
            b.max_stack,
            b.code_size,
            u8::from(b.init_locals()),
            b.local_sig,
            b.clauses.len()
        );
        for c in &b.clauses {
            // The last field only means something for catch (a type token)
            // and filter (an offset); compilers leave junk in it otherwise.
            let extra = if c.kind == 0 || c.kind == 1 {
                c.extra
            } else {
                0
            };
            let _ = writeln!(
                out,
                "  eh {} {:#x} {:#x} {:#x} {:#x} {extra:#x}",
                c.kind, c.try_offset, c.try_length, c.handler_offset, c.handler_length
            );
        }
        let (insns, err) = decode(b.code);
        for i in &insns {
            let _ = write!(out, "  {:04x} {}", i.offset, i.op.name);
            match &i.arg {
                Arg::None => {}
                Arg::Int(v) => {
                    let _ = write!(out, " {v}");
                }
                Arg::F32(v) => {
                    let _ = write!(out, " {v:#010x}");
                }
                Arg::F64(v) => {
                    let _ = write!(out, " {v:#018x}");
                }
                Arg::Target(t) => {
                    let _ = write!(out, " {t:04x}");
                }
                Arg::Switch(ts) => {
                    let parts: Vec<String> = ts.iter().map(|t| format!("{t:04x}")).collect();
                    let _ = write!(out, " ({})", parts.join(","));
                }
                Arg::Var(v) => {
                    let _ = write!(out, " {v}");
                }
                Arg::Token(t) => {
                    let _ = write!(out, " {t:#010x}");
                }
            }
            out.push('\n');
        }
        if err.is_some() {
            let _ = writeln!(out, "  error");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_table_has_no_duplicates() {
        let mut seen = std::collections::HashSet::new();
        for op in OPCODES {
            assert!(seen.insert(op.value), "{:#x} twice", op.value);
        }
        assert_eq!(OPCODES.len(), 219);
    }

    #[test]
    fn decodes_branches_switches_and_prefixes() {
        // br.s +0; switch (+1, -1); ldc.i4.s -1; volatile. ; ret
        let code = [
            0x2b, 0x00, 0x45, 0x02, 0, 0, 0, 0x01, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x1f, 0xff,
            0xfe, 0x13, 0x2a,
        ];
        let (insns, err) = decode(&code);
        assert!(err.is_none());
        assert_eq!(insns[0].arg, Arg::Target(2));
        // Targets are relative to the end of the jump table, at 15.
        assert_eq!(insns[1].arg, Arg::Switch(vec![16, 14]));
        assert_eq!(insns[2].arg, Arg::Int(-1));
        assert_eq!(insns[3].op.name, "volatile.");
        assert_eq!(insns[4].op.name, "ret");
    }

    #[test]
    fn bad_streams_stop_with_an_error() {
        let (insns, err) = decode(&[0x00, 0x24]);
        assert_eq!(insns.len(), 1);
        assert!(err.unwrap().to_string().contains("unknown opcode 24"));
        let (_, err) = decode(&[0x20, 0x01]);
        assert!(err.is_some(), "truncated ldc.i4");
        let (_, err) = decode(&[0x45, 0xff, 0xff, 0xff, 0x7f]);
        assert!(err.is_some(), "huge switch");
    }
}
