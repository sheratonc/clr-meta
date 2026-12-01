//! Human-readable views: the summary, the type listing, references and
//! user strings. Colors are ANSI escapes, added only when enabled.

use std::fmt::Write as _;

use crate::Result;
use crate::assembly::{Assembly, GenericContext, col, escape};
use crate::canonical::method_def_or_ref;
use crate::metadata::{TablesKind, format_guid};
use crate::pe;
use crate::sig::{self, TypeSig};
use crate::tables::{Coded, Table};

pub const BOLD: &str = "1";
pub const DIM: &str = "2";
pub const RED: &str = "31";
pub const GREEN: &str = "32";
pub const YELLOW: &str = "33";
pub const BLUE: &str = "34";
pub const MAGENTA: &str = "35";
pub const CYAN: &str = "36";

#[derive(Debug, Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn paint(&self, text: &str, style: &str) -> String {
        if self.color && !text.is_empty() {
            format!("\x1b[{style}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---- summary ---------------------------------------------------------------

pub fn summary(asm: &Assembly, file: &str, s: Style) -> String {
    let mut out = String::new();
    let head = |out: &mut String, title: &str| {
        let _ = writeln!(out, "{}", s.paint(title, BOLD));
    };
    let kv = |out: &mut String, key: &str, value: &str| {
        let _ = writeln!(out, "  {key:<17}: {value}");
    };

    let identity = assembly_identity(asm);
    let _ = writeln!(
        out,
        "{}: {}",
        s.paint(file, BOLD),
        match &identity {
            Some(id) => format!(".NET assembly {}", s.paint(id, GREEN)),
            None => ".NET module (no Assembly row)".to_string(),
        }
    );

    head(&mut out, "PE");
    let pe = &asm.pe;
    kv(
        &mut out,
        "machine",
        &format!(
            "{} ({}), {}",
            pe.machine_name(),
            if pe.pe32_plus { "PE32+" } else { "PE32" },
            if pe.characteristics & 0x2000 != 0 {
                "DLL"
            } else {
                "executable"
            }
        ),
    );
    let clr = pe.directory(pe::CLR_DIRECTORY);
    kv(
        &mut out,
        "CLR header",
        &format!(
            "data directory 14, RVA {} ({} bytes, in {})",
            s.paint(&format!("{:#010x}", clr.rva), CYAN),
            clr.size,
            escape(pe.section_name(clr.rva).unwrap_or("?"))
        ),
    );

    head(&mut out, "CLR header");
    let cli = &asm.cli;
    kv(
        &mut out,
        "runtime version",
        &format!(
            "{}.{}",
            cli.major_runtime_version, cli.minor_runtime_version
        ),
    );
    let flags = cli.flag_names();
    kv(
        &mut out,
        "flags",
        &format!(
            "{:#010x}{}",
            cli.flags,
            if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", s.paint(&flags.join(", "), YELLOW))
            }
        ),
    );
    kv(&mut out, "entry point", &entry_point(asm, s));
    let dir = |d: pe::Directory| {
        if d.rva == 0 && d.size == 0 {
            s.paint("-", DIM)
        } else {
            format!(
                "RVA {} ({} bytes)",
                s.paint(&format!("{:#010x}", d.rva), CYAN),
                d.size
            )
        }
    };
    kv(&mut out, "metadata", &dir(cli.metadata));
    kv(&mut out, "resources", &dir(cli.resources));
    kv(&mut out, "strong name sig", &dir(cli.strong_name_signature));
    kv(&mut out, "vtable fixups", &dir(cli.vtable_fixups));
    kv(
        &mut out,
        "native header",
        &if cli.managed_native_header.size > 0 {
            format!("{} (ReadyToRun)", dir(cli.managed_native_header))
        } else {
            dir(cli.managed_native_header)
        },
    );

    head(&mut out, "Metadata root");
    let root = &asm.root;
    kv(
        &mut out,
        "signature",
        &format!(
            "{} at file offset {}",
            s.paint("BSJB", GREEN),
            s.paint(&format!("{:#x}", asm.metadata_offset), CYAN)
        ),
    );
    kv(
        &mut out,
        "version",
        &format!(
            "{} (format {}.{})",
            escape(&root.version),
            root.major_version,
            root.minor_version
        ),
    );
    kv(&mut out, "module", &escape(&asm.module_name()));
    let mvid = asm
        .root
        .guids
        .guid(asm.get(Table::Module, 1, 2))
        .ok()
        .flatten()
        .map_or_else(|| "-".to_string(), |g| format_guid(&g));
    kv(&mut out, "mvid", &mvid);

    head(&mut out, &format!("Streams ({})", root.streams.len()));
    let _ = writeln!(
        out,
        "{}",
        s.paint("  name           offset        size", DIM)
    );
    for st in &root.streams {
        let _ = writeln!(
            out,
            "  {}{}  {:>10}",
            s.paint(&format!("{:<13}", escape(&st.name)), MAGENTA),
            s.paint(&format!("{:#010x}", st.offset), CYAN),
            st.size
        );
    }

    let t = &asm.tables;
    let wide = |n: u8| if n == 4 { "4-byte" } else { "2-byte" };
    head(
        &mut out,
        &format!(
            "Tables ({} {}.{}, heap sizes {:#04x}: {} #Strings, {} #GUID, {} #Blob indexes{})",
            match t.kind {
                TablesKind::Compressed => "#~",
                TablesKind::Uncompressed => "#-",
            },
            t.major_version,
            t.minor_version,
            t.heap_sizes,
            wide(t.str_size),
            wide(t.guid_size),
            wide(t.blob_size),
            match t.extra_data {
                Some(v) => format!(", extra data {v:#010x}"),
                None => String::new(),
            }
        ),
    );
    let _ = writeln!(
        out,
        "{}",
        s.paint("  id  table                      rows  row size", DIM)
    );
    let mut total = 0u64;
    for &table in Table::ALL {
        let info = t.info[table as usize];
        if info.rows == 0 {
            continue;
        }
        total += u64::from(info.rows);
        let _ = writeln!(
            out,
            "  {}  {:<22} {:>8}  {:>8}",
            s.paint(&format!("{:02x}", table as u8), DIM),
            table.ecma_name(),
            info.rows,
            info.row_size
        );
    }
    for (id, rows) in &t.unknown {
        let _ = writeln!(
            out,
            "  {}  {:<22} {:>8}  ?",
            s.paint(&format!("{id:02x}"), DIM),
            s.paint("(unknown table)", RED),
            rows
        );
    }
    let used = Table::ALL.iter().filter(|&&x| t.rows(x) > 0).count();
    let _ = writeln!(
        out,
        "  {}",
        s.paint(
            &format!(
                "{} in {}",
                plural(total as usize, "row", "rows"),
                plural(used, "table", "tables")
            ),
            DIM
        )
    );
    out
}

/// `Name, Version=1.2.3.4, Culture=neutral, PublicKeyToken=...`.
pub fn assembly_identity(asm: &Assembly) -> Option<String> {
    if asm.tables.rows(Table::Assembly) == 0 {
        return None;
    }
    let g = |c| asm.get(Table::Assembly, 1, c);
    let key = asm.blob(g(6)).unwrap_or_default();
    Some(format!(
        "{}, Version={}.{}.{}.{}, Culture={}, PublicKeyToken={}",
        escape(&asm.string(g(7))),
        g(1),
        g(2),
        g(3),
        g(4),
        culture(&asm.string(g(8))),
        if key.is_empty() {
            "null".to_string()
        } else {
            hex_bytes(&public_key_token(key))
        }
    ))
}

fn culture(s: &str) -> String {
    if s.is_empty() {
        "neutral".to_string()
    } else {
        escape(s)
    }
}

fn entry_point(asm: &Assembly, s: Style) -> String {
    let token = asm.cli.entry_point;
    if token == 0 {
        return s.paint("none", DIM);
    }
    if asm.cli.flags & pe::COMIMAGE_FLAGS_NATIVE_ENTRYPOINT != 0 {
        return format!("native, RVA {}", s.paint(&format!("{token:#010x}"), CYAN));
    }
    let row = token & 0x00ff_ffff;
    let what = match token >> 24 {
        0x06 if row <= asm.tables.rows(Table::MethodDef) => format!(
            "{}::{}",
            asm.type_def_name(asm.method_owner(row)),
            escape(&asm.str_col(Table::MethodDef, row, col::METHOD_NAME))
        ),
        0x26 => format!("in file {}", escape(&asm.str_col(Table::File, row, 1))),
        _ => "?".to_string(),
    };
    format!(
        "{} ({})",
        s.paint(&format!("{token:#010x}"), CYAN),
        s.paint(&what, GREEN)
    )
}

// ---- type listing ----------------------------------------------------------

const TYPE_VISIBILITY: [&str; 8] = [
    "private",
    "public",
    "nested public",
    "nested private",
    "nested family",
    "nested assembly",
    "nested famandassem",
    "nested famorassem",
];

const MEMBER_ACCESS: [&str; 8] = [
    "privatescope",
    "private",
    "famandassem",
    "assembly",
    "family",
    "famorassem",
    "public",
    "access7",
];

/// What kind of type a TypeDef is, judged the way C# would describe it.
pub fn type_kind(asm: &Assembly, row: u32) -> &'static str {
    let flags = asm.get(Table::TypeDef, row, col::TYPEDEF_FLAGS);
    if flags & 0x20 != 0 {
        return "interface";
    }
    let base = asm.type_def_or_ref(
        asm.get(Table::TypeDef, row, col::TYPEDEF_EXTENDS),
        &GenericContext::NONE,
    );
    let me = asm.type_def_name(row);
    let is = |name: &str| base == name || base.ends_with(&format!("]{name}"));
    if is("System.Enum") {
        "enum"
    } else if is("System.ValueType") && me != "System.Enum" {
        "struct"
    } else if is("System.MulticastDelegate") && me != "System.MulticastDelegate" {
        "delegate"
    } else {
        "class"
    }
}

fn type_flag_words(flags: u32, kind: &str) -> String {
    let mut w = vec![TYPE_VISIBILITY[(flags & 7) as usize]];
    if flags & 0x80 != 0 && kind != "interface" {
        w.push("abstract");
    }
    if flags & 0x100 != 0 && !matches!(kind, "struct" | "enum" | "delegate") {
        w.push("sealed");
    }
    if flags & 0x10 != 0 {
        w.push("explicit");
    }
    if flags & 0x400 != 0 {
        w.push("specialname");
    }
    if flags & 0x1000 != 0 {
        w.push("import");
    }
    if flags & 0x2000 != 0 {
        w.push("serializable");
    }
    if flags & 0x4000 != 0 {
        w.push("windowsruntime");
    }
    w.join(" ")
}

pub fn method_flag_words(asm: &Assembly, row: u32) -> String {
    let flags = asm.get(Table::MethodDef, row, col::METHOD_FLAGS);
    let mut w = vec![MEMBER_ACCESS[(flags & 7) as usize].to_string()];
    for (bit, word) in [
        (0x0010, "static"),
        (0x0400, "abstract"),
        (0x0040, "virtual"),
        (0x0020, "final"),
        (0x0100, "newslot"),
        (0x0200, "strict"),
        (0x0800, "specialname"),
        (0x1000, "rtspecialname"),
        (0x0008, "unmanagedexp"),
        (0x8000, "reqsecobj"),
    ] {
        if flags & bit != 0 {
            w.push(word.to_string());
        }
    }
    if flags & 0x2000 != 0 {
        w.push(pinvoke(asm, Table::MethodDef, row));
    }
    w.join(" ")
}

fn pinvoke(asm: &Assembly, table: Table, row: u32) -> String {
    match asm.impl_map_row((table, row)) {
        Some(r) => {
            let module = asm.str_col(Table::ModuleRef, asm.get(Table::ImplMap, r, 3), 0);
            let import = asm.str_col(Table::ImplMap, r, 2);
            format!("pinvokeimpl({}!{})", escape(&module), escape(&import))
        }
        None => "pinvokeimpl".to_string(),
    }
}

fn impl_flag_words(flags: u32) -> String {
    let mut w = Vec::new();
    match flags & 3 {
        1 => w.push("native"),
        2 => w.push("optil"),
        3 => w.push("runtime"),
        _ => {}
    }
    for (bit, word) in [
        (0x0004, "unmanaged"),
        (0x0010, "forwardref"),
        (0x0020, "synchronized"),
        (0x0008, "noinlining"),
        (0x0040, "nooptimization"),
        (0x0080, "preservesig"),
        (0x0100, "aggressiveinlining"),
        (0x0200, "aggressiveoptimization"),
        (0x1000, "internalcall"),
    ] {
        if flags & bit != 0 {
            w.push(word);
        }
    }
    w.join(" ")
}

fn field_flag_words(asm: &Assembly, row: u32) -> String {
    let flags = asm.get(Table::Field, row, col::FIELD_FLAGS);
    let mut w = vec![MEMBER_ACCESS[(flags & 7) as usize].to_string()];
    for (bit, word) in [
        (0x0010, "static"),
        (0x0020, "initonly"),
        (0x0040, "literal"),
        (0x0080, "notserialized"),
        (0x0200, "specialname"),
        (0x0400, "rtspecialname"),
    ] {
        if flags & bit != 0 {
            w.push(word.to_string());
        }
    }
    if flags & 0x2000 != 0 {
        w.push(pinvoke(asm, Table::Field, row));
    }
    w.join(" ")
}

/// The value of a Constant row as text.
pub fn constant_value(asm: &Assembly, parent: (Table, u32)) -> Option<String> {
    let row = asm.constant_row(parent)?;
    let ty = asm.get(Table::Constant, row, 0) & 0xff;
    let b = asm.blob(asm.get(Table::Constant, row, 2)).ok()?;
    let int = |n: usize| -> Option<[u8; 8]> {
        let mut out = [0u8; 8];
        out[..n].copy_from_slice(b.get(..n)?);
        Some(out)
    };
    Some(match ty {
        0x02 => (int(1)?[0] != 0).to_string(),
        0x03 => {
            let c = u16::from_le_bytes([b.first().copied()?, b.get(1).copied()?]);
            match char::from_u32(u32::from(c)) {
                Some(ch) if !ch.is_control() && ch != '\'' && ch != '\\' => format!("'{ch}'"),
                _ => format!("'\\u{c:04x}'"),
            }
        }
        0x04 => (int(1)?[0] as i8).to_string(),
        0x05 => int(1)?[0].to_string(),
        0x06 => i16::from_le_bytes(int(2)?[..2].try_into().ok()?).to_string(),
        0x07 => u16::from_le_bytes(int(2)?[..2].try_into().ok()?).to_string(),
        0x08 => i32::from_le_bytes(int(4)?[..4].try_into().ok()?).to_string(),
        0x09 => u32::from_le_bytes(int(4)?[..4].try_into().ok()?).to_string(),
        0x0a => i64::from_le_bytes(int(8)?).to_string(),
        0x0b => u64::from_le_bytes(int(8)?).to_string(),
        0x0c => format!("{:?}", f32::from_le_bytes(int(4)?[..4].try_into().ok()?)),
        0x0d => format!("{:?}", f64::from_le_bytes(int(8)?)),
        0x0e => {
            let units: Vec<u16> = b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_le_bytes(c))
                .collect();
            format!("\"{}\"", display_utf16(&units))
        }
        0x12 => "null".to_string(),
        _ => format!("<type {ty:#04x}: {}>", hex_bytes(b)),
    })
}

pub struct TypeFilter<'f> {
    pub pattern: Option<&'f str>,
}

impl TypeFilter<'_> {
    pub fn matches(&self, full_name: &str) -> bool {
        match self.pattern {
            None => true,
            Some(p) => full_name.contains(p),
        }
    }
}

/// Header line text for a type: `public sealed class Name<T> : Base, IFace`.
pub fn type_header(asm: &Assembly, row: u32, s: Style) -> String {
    let flags = asm.get(Table::TypeDef, row, col::TYPEDEF_FLAGS);
    let kind = type_kind(asm, row);
    let ctx = asm.type_context(row);
    let mut name = asm.type_def_name(row);
    if !asm.generic_param_rows(Table::TypeDef, row).is_empty() {
        name.push('<');
        name.push_str(&ctx.type_params.join(","));
        name.push('>');
    }
    let mut line = format!(
        "{} {}",
        s.paint(&format!("{} {kind}", type_flag_words(flags, kind)), DIM),
        s.paint(&name, BOLD)
    );
    let mut bases = Vec::new();
    let extends = asm.get(Table::TypeDef, row, col::TYPEDEF_EXTENDS);
    if kind == "class" || kind == "interface" {
        let base = asm.type_def_or_ref(extends, &ctx);
        if !base.is_empty() {
            bases.push(strip_class(base));
        }
    }
    for i in asm.interfaces(row) {
        let iface = asm.type_def_or_ref(asm.get(Table::InterfaceImpl, i, 1), &ctx);
        bases.push(strip_class(iface));
    }
    if kind == "enum"
        && let Some(underlying) = asm
            .fields(row)
            .into_iter()
            .find(|&f| asm.get(Table::Field, f, col::FIELD_FLAGS) & 0x10 == 0)
            .and_then(|f| asm.field_sig(f).ok())
    {
        bases.insert(0, asm.type_text(&underlying, &ctx));
    }
    if !bases.is_empty() {
        let _ = write!(line, " : {}", bases.join(", "));
    }
    line
}

fn strip_class(s: String) -> String {
    match s.strip_prefix("class ") {
        Some(rest) => rest.to_string(),
        None => s,
    }
}

fn semantics(asm: &Assembly, assoc: (Table, u32)) -> Vec<&'static str> {
    let mut out = Vec::new();
    for &r in asm.semantics_rows(assoc) {
        let bits = asm.get(Table::MethodSemantics, r, 0);
        for (bit, word) in [
            (0x02, "get"),
            (0x01, "set"),
            (0x08, "add"),
            (0x10, "remove"),
            (0x20, "raise"),
            (0x04, "other"),
        ] {
            if bits & bit != 0 && !out.contains(&word) {
                out.push(word);
            }
        }
    }
    out
}

pub struct Counts {
    pub types: usize,
    pub methods: usize,
    pub fields: usize,
}

pub fn types(asm: &Assembly, filter: &TypeFilter, s: Style) -> (String, Counts) {
    let mut out = String::new();
    let mut counts = Counts {
        types: 0,
        methods: 0,
        fields: 0,
    };
    for row in 1..=asm.tables.rows(Table::TypeDef) {
        let name = asm.type_def_name(row);
        if !filter.matches(&name) {
            continue;
        }
        let fields = asm.fields(row);
        let methods = asm.methods(row);
        let props = asm.properties(row);
        let events = asm.events(row);
        // The <Module> pseudo-type only matters when it holds global members.
        if row == 1 && fields.is_empty() && methods.is_empty() && filter.pattern.is_none() {
            continue;
        }
        counts.types += 1;
        counts.methods += methods.len();
        counts.fields += fields.len();
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "{}", type_header(asm, row, s));
        let ctx = asm.type_context(row);

        for f in fields {
            let mut line = format!(
                "    {} {} {}",
                s.paint("field   ", DIM),
                s.paint(&field_flag_words(asm, f), YELLOW),
                field_line(asm, f, s)
            );
            if let Some(v) = constant_value(asm, (Table::Field, f)) {
                let _ = write!(line, " = {}", s.paint(&v, MAGENTA));
            }
            let _ = writeln!(out, "{line}");
        }
        for m in methods {
            let rva = asm.get(Table::MethodDef, m, col::METHOD_RVA);
            let rva = if rva == 0 {
                s.paint(&format!("{:<10}", "-"), DIM)
            } else {
                s.paint(&format!("{rva:#010x}"), CYAN)
            };
            let impl_words = impl_flag_words(asm.get(Table::MethodDef, m, col::METHOD_IMPL_FLAGS));
            let _ = writeln!(
                out,
                "    {} {rva}  {} {}{}",
                s.paint("method  ", DIM),
                s.paint(&method_flag_words(asm, m), YELLOW),
                method_line(asm, m, s),
                if impl_words.is_empty() {
                    String::new()
                } else {
                    format!(" {}", s.paint(&impl_words, DIM))
                }
            );
        }
        for p in props {
            let name = escape(&asm.str_col(Table::Property, p, 1));
            let text = asm
                .blob(asm.get(Table::Property, p, 2))
                .and_then(sig::method_sig)
                .map(|m| {
                    let ret = asm.type_text(&m.ret, &ctx);
                    if m.params.is_empty() {
                        format!("{ret} {}", s.paint(&name, GREEN))
                    } else {
                        let ps: Vec<String> =
                            m.params.iter().map(|p| asm.type_text(p, &ctx)).collect();
                        format!("{ret} {}({})", s.paint(&name, GREEN), ps.join(", "))
                    }
                })
                .unwrap_or_else(|_| format!("{} {name}", crate::assembly::BAD_SIGNATURE));
            let acc = semantics(asm, (Table::Property, p));
            let _ = writeln!(
                out,
                "    {} {text} {}",
                s.paint("property", DIM),
                s.paint(&format!("{{ {} }}", acc.join(" ")), DIM)
            );
        }
        for e in events {
            let ty = strip_class(asm.type_def_or_ref(asm.get(Table::Event, e, 2), &ctx));
            let acc = semantics(asm, (Table::Event, e));
            let _ = writeln!(
                out,
                "    {} {ty} {} {}",
                s.paint("event   ", DIM),
                s.paint(&escape(&asm.str_col(Table::Event, e, 1)), GREEN),
                s.paint(&format!("{{ {} }}", acc.join(" ")), DIM)
            );
        }
    }
    (out, counts)
}

fn field_line(asm: &Assembly, f: u32, s: Style) -> String {
    let ctx = asm.type_context(asm.field_owner(f));
    let name = escape(&asm.str_col(Table::Field, f, col::FIELD_NAME));
    match asm.field_sig(f) {
        Ok(t) => format!("{} {}", asm.type_text(&t, &ctx), s.paint(&name, GREEN)),
        Err(_) => format!("{} {name}", crate::assembly::BAD_SIGNATURE),
    }
}

fn method_line(asm: &Assembly, m: u32, s: Style) -> String {
    let name = escape(&asm.str_col(Table::MethodDef, m, col::METHOD_NAME));
    let painted = s.paint(&name, GREEN);
    match asm.method_sig(m) {
        Ok(sig) => {
            let names = asm.param_names(m, sig.params.len());
            let ctx = asm.method_context(m);
            let has_generics = !asm.generic_param_rows(Table::MethodDef, m).is_empty();
            asm.method_text(
                &painted,
                &sig,
                Some(&names),
                has_generics.then_some(ctx.method_params.as_slice()),
                &ctx,
                false,
            )
        }
        Err(_) => format!("{} {painted}", crate::assembly::BAD_SIGNATURE),
    }
}

// ---- references ------------------------------------------------------------

pub fn public_key_token(key: &[u8]) -> Vec<u8> {
    if key.len() == 8 {
        return key.to_vec();
    }
    let hash = sha1(key);
    hash[12..20].iter().rev().copied().collect()
}

/// A member reference parent's text and the MemberRef rows under it.
type ParentGroup = (String, Vec<u32>);

/// Where a member reference's parent lives, for grouping.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Scope {
    AssemblyRef(u32),
    ModuleRef(u32),
    ThisModule,
    Other,
}

fn sig_scope(asm: &Assembly, t: &TypeSig, depth: u32) -> Scope {
    if depth > 16 {
        return Scope::Other;
    }
    match t {
        TypeSig::Named { handle, .. } => handle_scope(asm, handle.table, handle.row, depth + 1),
        TypeSig::GenericInst { generic, .. } => sig_scope(asm, generic, depth + 1),
        TypeSig::SzArray(e)
        | TypeSig::Ptr(e)
        | TypeSig::ByRef(e)
        | TypeSig::Pinned(e)
        | TypeSig::Array { elem: e, .. }
        | TypeSig::Modified { inner: e, .. } => sig_scope(asm, e, depth + 1),
        _ => Scope::Other,
    }
}

fn handle_scope(asm: &Assembly, table: Table, row: u32, depth: u32) -> Scope {
    match table {
        Table::TypeDef | Table::MethodDef => Scope::ThisModule,
        Table::TypeRef => match asm.type_ref_scope(row) {
            Some((Table::AssemblyRef, r)) => Scope::AssemblyRef(r),
            Some((_, r)) => Scope::ModuleRef(r),
            None => Scope::ThisModule,
        },
        Table::ModuleRef => Scope::ModuleRef(row),
        Table::TypeSpec => match asm.type_spec_sig(row) {
            Ok(t) => sig_scope(asm, &t, depth),
            Err(_) => Scope::Other,
        },
        _ => Scope::Other,
    }
}

pub fn refs(asm: &Assembly, s: Style) -> String {
    let mut out = String::new();
    let t = &asm.tables;
    let n = t.rows(Table::AssemblyRef);
    let _ = writeln!(
        out,
        "{}",
        s.paint(&format!("Assembly references ({n})"), BOLD)
    );
    for r in 1..=n {
        let g = |c| asm.get(Table::AssemblyRef, r, c);
        let key = asm.blob(g(5)).unwrap_or_default();
        let token = if key.is_empty() {
            "null".to_string()
        } else {
            hex_bytes(&public_key_token(key))
        };
        let _ = writeln!(
            out,
            "  {} {}",
            s.paint(&escape(&asm.string(g(6))), GREEN),
            s.paint(
                &format!(
                    "{}.{}.{}.{}, Culture={}, PublicKeyToken={token}",
                    g(0),
                    g(1),
                    g(2),
                    g(3),
                    culture(&asm.string(g(7)))
                ),
                DIM
            )
        );
    }
    let m = t.rows(Table::ModuleRef);
    if m > 0 {
        let _ = writeln!(
            out,
            "\n{}",
            s.paint(&format!("Module references ({m})"), BOLD)
        );
        for r in 1..=m {
            let name = escape(&asm.str_col(Table::ModuleRef, r, 0));
            let imports = (1..=t.rows(Table::ImplMap))
                .filter(|&i| asm.get(Table::ImplMap, i, 3) == r)
                .count();
            let _ = writeln!(
                out,
                "  {} {}",
                s.paint(&name, GREEN),
                s.paint(
                    &format!(
                        "({})",
                        plural(imports, "P/Invoke import", "P/Invoke imports")
                    ),
                    DIM
                )
            );
        }
    }

    // Group member references by scope, then by parent, in table order.
    let mut groups: Vec<(Scope, Vec<ParentGroup>)> = Vec::new();
    let mut group_index: std::collections::HashMap<Scope, usize> = Default::default();
    let mut parent_index: std::collections::HashMap<(usize, String), usize> = Default::default();
    for r in 1..=t.rows(Table::MemberRef) {
        let parent = asm.get(Table::MemberRef, r, col::MEMBERREF_PARENT);
        let scope = match Coded::MemberRefParent.decode(parent) {
            Some((table, row)) if row != 0 => handle_scope(asm, table, row, 0),
            _ => Scope::Other,
        };
        let parent_text = asm.member_ref_parent(r);
        let gi = *group_index.entry(scope.clone()).or_insert_with(|| {
            groups.push((scope, Vec::new()));
            groups.len() - 1
        });
        let parents = &mut groups[gi].1;
        match parent_index.get(&(gi, parent_text.clone())) {
            Some(&pi) => parents[pi].1.push(r),
            None => {
                parent_index.insert((gi, parent_text.clone()), parents.len());
                parents.push((parent_text, vec![r]));
            }
        }
    }
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    let total = t.rows(Table::MemberRef);
    let _ = writeln!(
        out,
        "\n{}",
        s.paint(
            &format!("Member references ({total}), grouped by where they point"),
            BOLD
        )
    );
    for (scope, parents) in &groups {
        let count: usize = parents.iter().map(|(_, rows)| rows.len()).sum();
        let title = match scope {
            Scope::AssemblyRef(r) => format!("[{}]", escape(&asm.assembly_ref_name(*r))),
            Scope::ModuleRef(r) => format!(
                "[.module {}]",
                escape(&asm.str_col(Table::ModuleRef, *r, 0))
            ),
            Scope::ThisModule => "this module".to_string(),
            Scope::Other => "other".to_string(),
        };
        let _ = writeln!(
            out,
            "  {} {}",
            s.paint(&title, MAGENTA),
            s.paint(
                &format!("({})", plural(count, "reference", "references")),
                DIM
            )
        );
        for (parent, rows) in parents {
            // TypeRefs repeat the group's [scope]; drop it.
            let shown = parent.strip_prefix(title.as_str()).unwrap_or(parent);
            let _ = writeln!(out, "    {}", s.paint(shown, BOLD));
            for &r in rows {
                let _ = writeln!(
                    out,
                    "      {} {}",
                    s.paint(
                        if asm.is_field_ref(r) {
                            "field "
                        } else {
                            "method"
                        },
                        DIM
                    ),
                    asm.member_ref_text(r)
                );
            }
        }
    }
    let specs = t.rows(Table::MethodSpec);
    if specs > 0 {
        let _ = writeln!(
            out,
            "\n{}",
            s.paint(&format!("Generic method instantiations ({specs})"), BOLD)
        );
        for r in 1..=specs {
            let _ = writeln!(
                out,
                "  {}{}",
                method_def_or_ref(asm, asm.get(Table::MethodSpec, r, 0)),
                s.paint(&crate::canonical::method_spec_args(asm, r), CYAN)
            );
        }
    }
    out
}

// ---- user strings ----------------------------------------------------------

/// Readable escaping for display: non-ASCII text stays as it is, control
/// characters and quotes are escaped.
pub fn display_utf16(units: &[u16]) -> String {
    let mut out = String::new();
    for c in char::decode_utf16(units.iter().copied()) {
        match c {
            Ok('"') => out.push_str("\\\""),
            Ok('\\') => out.push_str("\\\\"),
            Ok('\n') => out.push_str("\\n"),
            Ok('\r') => out.push_str("\\r"),
            Ok('\t') => out.push_str("\\t"),
            Ok('\0') => out.push_str("\\0"),
            Ok(c) if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            Ok(c) => out.push(c),
            Err(e) => {
                let _ = write!(out, "\\u{:04x}", e.unpaired_surrogate());
            }
        }
    }
    out
}

pub fn strings(asm: &Assembly, s: Style) -> String {
    let mut out = String::new();
    let entries: Vec<(u32, usize)> = asm
        .root
        .user_strings
        .user_string_entries()
        .into_iter()
        .filter(|&(_, size)| size > 0)
        .collect();
    let _ = writeln!(
        out,
        "{}",
        s.paint(
            &format!(
                "User strings (#US, {}, {} bytes)",
                plural(entries.len(), "string", "strings"),
                asm.root.user_strings.len()
            ),
            BOLD
        )
    );
    for (offset, _) in entries {
        let units = asm
            .root
            .user_strings
            .user_string(offset)
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {}  {}",
            s.paint(&format!("{:#08x}", 0x7000_0000u32 | offset), CYAN),
            s.paint(&format!("\"{}\"", display_utf16(&units)), GREEN)
        );
    }
    out
}

// ---- SHA-1, for public key tokens ------------------------------------------

/// SHA-1 (FIPS 180-4). Only used to turn a public key into its 8-byte
/// token, which is the last 8 bytes of the hash, reversed.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*word);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (x, v) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(v);
        }
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn ensure_types_exist(asm: &Assembly, filter: &TypeFilter) -> Result<()> {
    if let Some(p) = filter.pattern {
        let any =
            (1..=asm.tables.rows(Table::TypeDef)).any(|r| filter.matches(&asm.type_def_name(r)));
        if !any {
            bail!("no type matches '{p}'");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_known_answers() {
        let hex = |b: [u8; 20]| hex_bytes(&b);
        assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex(sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn display_escapes() {
        let units: Vec<u16> = "a\"b\\c\n\u{1}é".encode_utf16().collect();
        assert_eq!(display_utf16(&units), "a\\\"b\\\\c\\n\\u0001é");
        assert_eq!(display_utf16(&[0xd800, 0x41]), "\\ud800A");
    }
}
