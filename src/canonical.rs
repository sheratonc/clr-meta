//! `--canonical`: a line-per-row dump in a fixed format, so the decoder can
//! be checked against an independent reader. `ci/checker` prints the same
//! format from System.Reflection.Metadata; `ci/compare.py` diffs the two.
//!
//! Every line starts with a keyword and the row number. Types list their
//! members indented below them, in the order the type's member lists give.

use std::fmt::Write as _;

use crate::assembly::{Assembly, BAD_SIGNATURE, GenericContext, col, escape};
use crate::sig;
use crate::tables::{Coded, Table};

pub fn render(asm: &Assembly) -> String {
    let mut out = String::new();
    let t = &asm.tables;
    let cli = &asm.cli;
    let _ = writeln!(
        out,
        "cor20 {}.{} flags {:#010x} entry {:#010x}",
        cli.major_runtime_version, cli.minor_runtime_version, cli.flags, cli.entry_point
    );
    let _ = writeln!(out, "metadata {}", escape(&asm.root.version));
    for &table in Table::ALL {
        let n = t.rows(table);
        if n > 0 {
            let _ = writeln!(out, "rows {:02x} {} {n}", table as u8, table.ecma_name());
        }
    }
    let _ = writeln!(out, "module {}", escape(&asm.module_name()));

    if t.rows(Table::Assembly) > 0 {
        let g = |c| asm.get(Table::Assembly, 1, c);
        let key = asm.blob(g(6)).unwrap_or_default();
        let _ = writeln!(
            out,
            "assembly {} {}.{}.{}.{} {} flags {:#010x} hash {:#010x} key {}",
            escape(&asm.string(g(7))),
            g(1),
            g(2),
            g(3),
            g(4),
            culture(&asm.string(g(8))),
            g(5),
            g(0),
            hex_or_dash(key)
        );
    }
    for r in 1..=t.rows(Table::AssemblyRef) {
        let g = |c| asm.get(Table::AssemblyRef, r, c);
        let key = asm.blob(g(5)).unwrap_or_default();
        let _ = writeln!(
            out,
            "assemblyref {r} {} {}.{}.{}.{} {} flags {:#010x} key {}",
            escape(&asm.string(g(6))),
            g(0),
            g(1),
            g(2),
            g(3),
            culture(&asm.string(g(7))),
            g(4),
            hex_or_dash(key)
        );
    }
    for r in 1..=t.rows(Table::ModuleRef) {
        let _ = writeln!(
            out,
            "moduleref {r} {}",
            escape(&asm.str_col(Table::ModuleRef, r, 0))
        );
    }
    for r in 1..=t.rows(Table::TypeRef) {
        let _ = writeln!(out, "typeref {r} {}", asm.type_ref_name(r));
    }

    for ty in 1..=t.rows(Table::TypeDef) {
        let ctx = asm.type_context(ty);
        let extends = asm.get(Table::TypeDef, ty, col::TYPEDEF_EXTENDS);
        let base = asm.type_def_or_ref(extends, &ctx);
        let _ = writeln!(
            out,
            "typedef {ty} {:#010x} {} extends {}",
            asm.get(Table::TypeDef, ty, col::TYPEDEF_FLAGS),
            asm.type_def_name(ty),
            if base.is_empty() { "-" } else { &base }
        );
        let generics = asm.generic_param_names(Table::TypeDef, ty);
        if !asm.generic_param_rows(Table::TypeDef, ty).is_empty() {
            let _ = writeln!(out, "  generics {}", generics.join(","));
        }
        for f in asm.fields(ty) {
            let _ = writeln!(
                out,
                "  field {f} {:#06x} {}",
                asm.get(Table::Field, f, col::FIELD_FLAGS),
                asm.field_text(f)
            );
        }
        for m in asm.methods(ty) {
            let _ = writeln!(
                out,
                "  method {m} {:#06x} {:#06x} {:#010x} {}",
                asm.get(Table::MethodDef, m, col::METHOD_FLAGS),
                asm.get(Table::MethodDef, m, col::METHOD_IMPL_FLAGS),
                asm.get(Table::MethodDef, m, col::METHOD_RVA),
                asm.method_def_text(m, true)
            );
            if let Some(r) = asm.impl_map(m) {
                let _ = writeln!(
                    out,
                    "    pinvoke {:#06x} {} {}",
                    asm.get(Table::ImplMap, r, 0),
                    escape(&asm.str_col(Table::ModuleRef, asm.get(Table::ImplMap, r, 3), 0)),
                    escape(&asm.str_col(Table::ImplMap, r, 2))
                );
            }
        }
        for p in asm.properties(ty) {
            let name = escape(&asm.str_col(Table::Property, p, 1));
            let text = asm
                .blob(asm.get(Table::Property, p, 2))
                .and_then(sig::method_sig)
                .map(|m| asm.method_text(&name, &m, None, None, &ctx, true))
                .unwrap_or_else(|_| format!("{BAD_SIGNATURE} {name}"));
            let _ = writeln!(
                out,
                "  property {p} {:#06x} {text}",
                asm.get(Table::Property, p, 0)
            );
        }
        for e in asm.events(ty) {
            let ty_text = asm.type_def_or_ref(asm.get(Table::Event, e, 2), &ctx);
            let _ = writeln!(
                out,
                "  event {e} {:#06x} {} {}",
                asm.get(Table::Event, e, 0),
                if ty_text.is_empty() { "-" } else { &ty_text },
                escape(&asm.str_col(Table::Event, e, 1))
            );
        }
    }

    for r in 1..=t.rows(Table::MemberRef) {
        let _ = writeln!(
            out,
            "memberref {r} {} :: {}",
            asm.member_ref_parent(r),
            asm.member_ref_text(r)
        );
    }
    for r in 1..=t.rows(Table::TypeSpec) {
        let text = asm
            .type_spec_sig(r)
            .map(|s| asm.type_text(&s, &GenericContext::NONE))
            .unwrap_or_else(|_| BAD_SIGNATURE.to_string());
        let _ = writeln!(out, "typespec {r} {text}");
    }
    for r in 1..=t.rows(Table::MethodSpec) {
        let _ = writeln!(
            out,
            "methodspec {r} {} {}",
            method_def_or_ref(asm, asm.get(Table::MethodSpec, r, 0)),
            method_spec_args(asm, r)
        );
    }
    for r in 1..=t.rows(Table::StandAloneSig) {
        let _ = writeln!(out, "standalonesig {r} {}", standalone_sig(asm, r));
    }
    for r in 1..=t.rows(Table::Constant) {
        let parent = asm.get(Table::Constant, r, 1);
        let parent = match Coded::HasConstant.decode(parent) {
            Some((table, row)) => Assembly::token(table, row),
            None => "-".to_string(),
        };
        let value = asm
            .blob(asm.get(Table::Constant, r, 2))
            .map(hex_or_dash)
            .unwrap_or_else(|_| BAD_SIGNATURE.to_string());
        let _ = writeln!(
            out,
            "constant {r} {:#04x} {parent} {value}",
            asm.get(Table::Constant, r, 0) & 0xff
        );
    }
    for (offset, size) in asm.root.user_strings.user_string_entries() {
        if size == 0 {
            continue;
        }
        let units = asm
            .root
            .user_strings
            .user_string(offset)
            .unwrap_or_default();
        let _ = writeln!(out, "us {offset:#08x} \"{}\"", escape_utf16(&units));
    }
    out
}

/// `Type::Method` for a MethodDefOrRef coded index.
pub fn method_def_or_ref(asm: &Assembly, coded: u32) -> String {
    match Coded::MethodDefOrRef.decode(coded) {
        Some((Table::MethodDef, r)) if r != 0 => format!(
            "{}::{}",
            asm.type_def_name(asm.method_owner(r)),
            escape(&asm.str_col(Table::MethodDef, r, col::METHOD_NAME))
        ),
        Some((Table::MemberRef, r)) if r != 0 => format!(
            "{}::{}",
            asm.member_ref_parent(r),
            escape(&asm.str_col(Table::MemberRef, r, col::MEMBERREF_NAME))
        ),
        _ => "-".to_string(),
    }
}

/// `<int32,string>` for a MethodSpec row.
pub fn method_spec_args(asm: &Assembly, row: u32) -> String {
    asm.blob(asm.get(Table::MethodSpec, row, 1))
        .and_then(sig::method_spec)
        .and_then(|args| asm.types_text(&args, &GenericContext::NONE, ","))
        .map(|text| format!("<{text}>"))
        .unwrap_or_else(|_| BAD_SIGNATURE.to_string())
}

/// `locals (T1, T2)` or `method RET *(PARAMS)` for a StandAloneSig row.
pub fn standalone_sig(asm: &Assembly, row: u32) -> String {
    let Ok(blob) = asm.blob(asm.get(Table::StandAloneSig, row, 0)) else {
        return BAD_SIGNATURE.to_string();
    };
    let ctx = GenericContext::NONE;
    match blob.first().map(|&h| sig::kind(h)) {
        Some(sig::SIG_LOCAL) => {
            match sig::locals_sig(blob).and_then(|locals| asm.types_text(&locals, &ctx, ", ")) {
                Ok(text) => format!("locals ({text})"),
                Err(_) => BAD_SIGNATURE.to_string(),
            }
        }
        Some(0) => match sig::method_sig(blob) {
            Ok(m) => asm.type_text(&sig::TypeSig::FnPtr(Box::new(m)), &ctx),
            Err(_) => BAD_SIGNATURE.to_string(),
        },
        _ => BAD_SIGNATURE.to_string(),
    }
}

fn culture(s: &str) -> String {
    if s.is_empty() {
        "neutral".to_string()
    } else {
        escape(s)
    }
}

fn hex_or_dash(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "-".to_string()
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// ASCII-only escaping of UTF-16 code units: printable ASCII as is, the
/// usual C escapes, and `\uXXXX` for everything else (one per code unit,
/// so unpaired surrogates survive).
pub fn escape_utf16(units: &[u16]) -> String {
    let mut out = String::with_capacity(units.len());
    for &u in units {
        match u {
            0x22 => out.push_str("\\\""),
            0x5c => out.push_str("\\\\"),
            0x0a => out.push_str("\\n"),
            0x0d => out.push_str("\\r"),
            0x09 => out.push_str("\\t"),
            0x00 => out.push_str("\\0"),
            0x20..=0x7e => out.push(u as u8 as char),
            _ => {
                let _ = write!(out, "\\u{u:04x}");
            }
        }
    }
    out
}
