//! A parsed managed module: the PE and CLI headers, the metadata root, the
//! tables, and the relations between rows (type members, nesting, generic
//! parameters) that the output modes need. Also renders signatures and
//! names as text.

use std::collections::HashMap;
use std::ops::Range;

use crate::metadata::Root;
use crate::pe::{CliHeader, Pe};
use crate::sig::{self, MethodSig, TypeHandle, TypeSig};
use crate::tables::{Coded, Table, Tables};
use crate::{Error, Result};

/// Column numbers, named after II.22.
pub mod col {
    pub const TYPEREF_SCOPE: usize = 0;
    pub const TYPEREF_NAME: usize = 1;
    pub const TYPEREF_NAMESPACE: usize = 2;
    pub const TYPEDEF_FLAGS: usize = 0;
    pub const TYPEDEF_NAME: usize = 1;
    pub const TYPEDEF_NAMESPACE: usize = 2;
    pub const TYPEDEF_EXTENDS: usize = 3;
    pub const TYPEDEF_FIELDS: usize = 4;
    pub const TYPEDEF_METHODS: usize = 5;
    pub const FIELD_FLAGS: usize = 0;
    pub const FIELD_NAME: usize = 1;
    pub const FIELD_SIG: usize = 2;
    pub const METHOD_RVA: usize = 0;
    pub const METHOD_IMPL_FLAGS: usize = 1;
    pub const METHOD_FLAGS: usize = 2;
    pub const METHOD_NAME: usize = 3;
    pub const METHOD_SIG: usize = 4;
    pub const METHOD_PARAMS: usize = 5;
    pub const PARAM_FLAGS: usize = 0;
    pub const PARAM_SEQUENCE: usize = 1;
    pub const PARAM_NAME: usize = 2;
    pub const MEMBERREF_PARENT: usize = 0;
    pub const MEMBERREF_NAME: usize = 1;
    pub const MEMBERREF_SIG: usize = 2;
}

/// Generic parameter names visible to a signature: the declaring type's
/// (`!T`) and the method's (`!!U`). Without names, parameters print by
/// index (`!0`, `!!0`), as they must in member references.
#[derive(Debug, Clone, Default)]
pub struct GenericContext {
    pub type_params: Vec<String>,
    pub method_params: Vec<String>,
}

impl GenericContext {
    pub const NONE: GenericContext = GenericContext {
        type_params: Vec::new(),
        method_params: Vec::new(),
    };
}

/// A field, method or other member that failed to decode is shown with
/// this marker instead of aborting the whole listing.
pub const BAD_SIGNATURE: &str = "<bad signature>";

pub struct Assembly<'a> {
    pub data: &'a [u8],
    pub pe: Pe<'a>,
    pub cli: CliHeader,
    pub root: Root<'a>,
    pub tables: Tables<'a>,
    /// File offset of the metadata root.
    pub metadata_offset: usize,
    enclosing: HashMap<u32, u32>,
    generic_params: HashMap<(Table, u32), Vec<u32>>,
    method_owner: Vec<u32>,
    field_owner: Vec<u32>,
    // Reverse lookups, built once so no listing does a scan per member.
    property_map: HashMap<u32, u32>,
    event_map: HashMap<u32, u32>,
    interface_impls: HashMap<u32, Vec<u32>>,
    constants: HashMap<(Table, u32), u32>,
    semantics: HashMap<(Table, u32), Vec<u32>>,
    impl_maps: HashMap<(Table, u32), u32>,
}

impl<'a> Assembly<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let pe = Pe::parse(data)?;
        let cli = pe.cli_header()?;
        let md = pe
            .slice(cli.metadata.rva, cli.metadata.size)
            .map_err(|e| Error::new(format!("metadata directory: {e}")))?;
        let metadata_offset = md.as_ptr() as usize - data.as_ptr() as usize;
        let root = Root::parse(md)?;
        let tables = Tables::parse(root.tables, root.tables_kind, root.minimal_delta)?;

        let mut asm = Assembly {
            data,
            pe,
            cli,
            root,
            tables,
            metadata_offset,
            enclosing: HashMap::new(),
            generic_params: HashMap::new(),
            method_owner: Vec::new(),
            field_owner: Vec::new(),
            property_map: HashMap::new(),
            event_map: HashMap::new(),
            interface_impls: HashMap::new(),
            constants: HashMap::new(),
            semantics: HashMap::new(),
            impl_maps: HashMap::new(),
        };
        asm.index();
        Ok(asm)
    }

    fn index(&mut self) {
        let t = &self.tables;
        for row in 1..=t.rows(Table::NestedClass) {
            let nested = t.get(Table::NestedClass, row, 0);
            let outer = t.get(Table::NestedClass, row, 1);
            self.enclosing.entry(nested).or_insert(outer);
        }
        for row in 1..=t.rows(Table::GenericParam) {
            let owner = t.get(Table::GenericParam, row, 2);
            if let Some(key) = Coded::TypeOrMethodDef.decode(owner) {
                self.generic_params.entry(key).or_default().push(row);
            }
        }
        for row in 1..=t.rows(Table::PropertyMap) {
            self.property_map
                .entry(t.get(Table::PropertyMap, row, 0))
                .or_insert(row);
        }
        for row in 1..=t.rows(Table::EventMap) {
            self.event_map
                .entry(t.get(Table::EventMap, row, 0))
                .or_insert(row);
        }
        for row in 1..=t.rows(Table::InterfaceImpl) {
            self.interface_impls
                .entry(t.get(Table::InterfaceImpl, row, 0))
                .or_default()
                .push(row);
        }
        for row in 1..=t.rows(Table::Constant) {
            if let Some(key) = Coded::HasConstant.decode(t.get(Table::Constant, row, 1)) {
                self.constants.entry(key).or_insert(row);
            }
        }
        for row in 1..=t.rows(Table::MethodSemantics) {
            if let Some(key) = Coded::HasSemantics.decode(t.get(Table::MethodSemantics, row, 2)) {
                self.semantics.entry(key).or_default().push(row);
            }
        }
        for row in 1..=t.rows(Table::ImplMap) {
            if let Some(key) = Coded::MemberForwarded.decode(t.get(Table::ImplMap, row, 1)) {
                self.impl_maps.entry(key).or_insert(row);
            }
        }

        // Owners: in a well-formed file the member lists are disjoint, so
        // a list that runs into an owned row is malformed and stops there.
        // That keeps hostile, overlapping lists from costing O(n^2).
        let mut method_owner = vec![0u32; t.rows(Table::MethodDef) as usize + 1];
        let mut field_owner = vec![0u32; t.rows(Table::Field) as usize + 1];
        for ty in 1..=t.rows(Table::TypeDef) {
            let methods = self.list(
                Table::TypeDef,
                ty,
                col::TYPEDEF_METHODS,
                Table::MethodPtr,
                Table::MethodDef,
            );
            for logical in methods {
                let m = self.tables.indirect(Table::MethodPtr, logical) as usize;
                match method_owner.get_mut(m) {
                    Some(slot) if *slot == 0 => *slot = ty,
                    _ => break,
                }
            }
            let fields = self.list(
                Table::TypeDef,
                ty,
                col::TYPEDEF_FIELDS,
                Table::FieldPtr,
                Table::Field,
            );
            for logical in fields {
                let f = self.tables.indirect(Table::FieldPtr, logical) as usize;
                match field_owner.get_mut(f) {
                    Some(slot) if *slot == 0 => *slot = ty,
                    _ => break,
                }
            }
        }
        self.method_owner = method_owner;
        self.field_owner = field_owner;
    }

    /// The Constant row whose parent is the given Field, Param or Property.
    pub fn constant_row(&self, parent: (Table, u32)) -> Option<u32> {
        self.constants.get(&parent).copied()
    }

    /// MethodSemantics rows for an Event or Property.
    pub fn semantics_rows(&self, assoc: (Table, u32)) -> &[u32] {
        self.semantics.get(&assoc).map_or(&[], Vec::as_slice)
    }

    /// The ImplMap row (P/Invoke import) of a Field or MethodDef.
    pub fn impl_map_row(&self, member: (Table, u32)) -> Option<u32> {
        self.impl_maps.get(&member).copied()
    }

    // ---- heaps -------------------------------------------------------------

    pub fn string(&self, offset: u32) -> String {
        self.root.strings.string(offset).unwrap_or_default()
    }

    pub fn blob(&self, offset: u32) -> Result<&'a [u8]> {
        self.root.blobs.blob(offset)
    }

    pub fn get(&self, table: Table, row: u32, col: usize) -> u32 {
        self.tables.get(table, row, col)
    }

    pub fn str_col(&self, table: Table, row: u32, col: usize) -> String {
        self.string(self.get(table, row, col))
    }

    // ---- lists of members --------------------------------------------------

    /// The logical (pre-indirection) rows of a list column, with the
    /// runtime's rules: a zero start is an empty list, the last owner runs
    /// to the end of the table, and every other owner stops where the next
    /// one starts.
    fn list(&self, owner: Table, row: u32, col: usize, ptr: Table, target: Table) -> Range<u32> {
        let start = self.get(owner, row, col);
        let len = self.tables.list_len(ptr, target);
        if start == 0 || row == 0 || row > self.tables.rows(owner) {
            return 1..1;
        }
        let end = if row == self.tables.rows(owner) {
            len + 1
        } else {
            self.get(owner, row + 1, col)
        };
        let end = end.min(len + 1);
        start..end.max(start)
    }

    fn physical(&self, ptr: Table, logical: Range<u32>) -> Vec<u32> {
        logical.map(|r| self.tables.indirect(ptr, r)).collect()
    }

    pub fn fields(&self, type_row: u32) -> Vec<u32> {
        let l = self.list(
            Table::TypeDef,
            type_row,
            col::TYPEDEF_FIELDS,
            Table::FieldPtr,
            Table::Field,
        );
        self.physical(Table::FieldPtr, l)
    }

    pub fn methods(&self, type_row: u32) -> Vec<u32> {
        let l = self.list(
            Table::TypeDef,
            type_row,
            col::TYPEDEF_METHODS,
            Table::MethodPtr,
            Table::MethodDef,
        );
        self.physical(Table::MethodPtr, l)
    }

    pub fn params(&self, method_row: u32) -> Vec<u32> {
        let l = self.list(
            Table::MethodDef,
            method_row,
            col::METHOD_PARAMS,
            Table::ParamPtr,
            Table::Param,
        );
        self.physical(Table::ParamPtr, l)
    }

    fn map_row(&self, map: Table, type_row: u32) -> Option<u32> {
        match map {
            Table::PropertyMap => self.property_map.get(&type_row).copied(),
            _ => self.event_map.get(&type_row).copied(),
        }
    }

    pub fn properties(&self, type_row: u32) -> Vec<u32> {
        let Some(m) = self.map_row(Table::PropertyMap, type_row) else {
            return Vec::new();
        };
        let l = self.list(
            Table::PropertyMap,
            m,
            1,
            Table::PropertyPtr,
            Table::Property,
        );
        self.physical(Table::PropertyPtr, l)
    }

    pub fn events(&self, type_row: u32) -> Vec<u32> {
        let Some(m) = self.map_row(Table::EventMap, type_row) else {
            return Vec::new();
        };
        let l = self.list(Table::EventMap, m, 1, Table::EventPtr, Table::Event);
        self.physical(Table::EventPtr, l)
    }

    /// Parameter names by sequence number (1-based; 0 is the return value).
    /// The first Param row for a sequence wins.
    pub fn param_names(&self, method_row: u32, count: usize) -> Vec<String> {
        let mut names = vec![String::new(); count];
        let mut seen = vec![false; count];
        for p in self.params(method_row) {
            let seq = self.get(Table::Param, p, col::PARAM_SEQUENCE) as usize;
            if (1..=count).contains(&seq) && !seen[seq - 1] {
                seen[seq - 1] = true;
                names[seq - 1] = escape(&self.str_col(Table::Param, p, col::PARAM_NAME));
            }
        }
        names
    }

    pub fn method_owner(&self, method_row: u32) -> u32 {
        self.method_owner
            .get(method_row as usize)
            .copied()
            .unwrap_or(0)
    }

    pub fn field_owner(&self, field_row: u32) -> u32 {
        self.field_owner
            .get(field_row as usize)
            .copied()
            .unwrap_or(0)
    }

    pub fn enclosing_type(&self, type_row: u32) -> Option<u32> {
        self.enclosing.get(&type_row).copied()
    }

    /// Generic parameter names of a TypeDef or MethodDef, indexed by their
    /// `Number` column. Missing numbers are empty.
    pub fn generic_param_names(&self, owner: Table, row: u32) -> Vec<String> {
        let Some(rows) = self.generic_params.get(&(owner, row)) else {
            return Vec::new();
        };
        let mut out: Vec<Option<String>> = Vec::new();
        for &gp in rows {
            let n = self.get(Table::GenericParam, gp, 0) as usize;
            if n >= 1024 {
                continue;
            }
            if out.len() <= n {
                out.resize(n + 1, None);
            }
            if out[n].is_none() {
                out[n] = Some(escape(&self.str_col(Table::GenericParam, gp, 3)));
            }
        }
        out.into_iter().map(Option::unwrap_or_default).collect()
    }

    pub fn generic_param_rows(&self, owner: Table, row: u32) -> &[u32] {
        self.generic_params
            .get(&(owner, row))
            .map_or(&[], Vec::as_slice)
    }

    pub fn type_context(&self, type_row: u32) -> GenericContext {
        GenericContext {
            type_params: self.generic_param_names(Table::TypeDef, type_row),
            method_params: Vec::new(),
        }
    }

    pub fn method_context(&self, method_row: u32) -> GenericContext {
        GenericContext {
            type_params: self.generic_param_names(Table::TypeDef, self.method_owner(method_row)),
            method_params: self.generic_param_names(Table::MethodDef, method_row),
        }
    }

    // ---- names -------------------------------------------------------------

    fn dotted(&self, ns: &str, name: &str) -> String {
        if ns.is_empty() {
            escape(name)
        } else {
            format!("{}.{}", escape(ns), escape(name))
        }
    }

    /// `Namespace.Outer/Inner`.
    pub fn type_def_name(&self, row: u32) -> String {
        let mut parts = Vec::new();
        let mut cur = row;
        for _ in 0..64 {
            let name = self.str_col(Table::TypeDef, cur, col::TYPEDEF_NAME);
            let ns = self.str_col(Table::TypeDef, cur, col::TYPEDEF_NAMESPACE);
            parts.push(self.dotted(&ns, &name));
            match self.enclosing_type(cur) {
                Some(outer) if outer != 0 => cur = outer,
                _ => break,
            }
        }
        parts.reverse();
        parts.join("/")
    }

    /// `[Assembly]Namespace.Outer/Inner`, `[.module Name]Type`, or just
    /// the name when the scope is this module.
    pub fn type_ref_name(&self, row: u32) -> String {
        let mut parts = Vec::new();
        let mut cur = row;
        let mut prefix = String::new();
        for _ in 0..64 {
            let name = self.str_col(Table::TypeRef, cur, col::TYPEREF_NAME);
            let ns = self.str_col(Table::TypeRef, cur, col::TYPEREF_NAMESPACE);
            parts.push(self.dotted(&ns, &name));
            let scope = self.get(Table::TypeRef, cur, col::TYPEREF_SCOPE);
            match Coded::ResolutionScope.decode(scope) {
                Some((Table::TypeRef, outer)) if outer != 0 => cur = outer,
                Some((Table::AssemblyRef, r)) if r != 0 => {
                    prefix = format!("[{}]", escape(&self.str_col(Table::AssemblyRef, r, 6)));
                    break;
                }
                Some((Table::ModuleRef, r)) if r != 0 => {
                    prefix = format!(
                        "[.module {}]",
                        escape(&self.str_col(Table::ModuleRef, r, 0))
                    );
                    break;
                }
                _ => break,
            }
        }
        parts.reverse();
        format!("{prefix}{}", parts.join("/"))
    }

    /// The AssemblyRef (or ModuleRef) a TypeRef ultimately resolves in.
    pub fn type_ref_scope(&self, row: u32) -> Option<(Table, u32)> {
        let mut cur = row;
        for _ in 0..64 {
            let scope = self.get(Table::TypeRef, cur, col::TYPEREF_SCOPE);
            match Coded::ResolutionScope.decode(scope) {
                Some((Table::TypeRef, outer)) if outer != 0 => cur = outer,
                Some((t @ (Table::AssemblyRef | Table::ModuleRef), r)) if r != 0 => {
                    return Some((t, r));
                }
                _ => return None,
            }
        }
        None
    }

    /// A TypeDefOrRef coded index as text; TypeSpecs are decoded.
    pub fn type_def_or_ref(&self, coded: u32, ctx: &GenericContext) -> String {
        match Coded::TypeDefOrRef.decode(coded) {
            Some((_, 0)) | None => String::new(),
            Some((Table::TypeDef, r)) => self.type_def_name(r),
            Some((Table::TypeRef, r)) => self.type_ref_name(r),
            Some((_, r)) => self.type_spec_text(r, ctx, 0),
        }
    }

    pub fn type_spec_sig(&self, row: u32) -> Result<TypeSig> {
        let blob = self.blob(self.get(Table::TypeSpec, row, 0))?;
        sig::type_spec(blob)
    }

    fn type_spec_text(&self, row: u32, ctx: &GenericContext, depth: u32) -> String {
        if depth > 16 {
            return BAD_SIGNATURE.to_string();
        }
        match self.type_spec_sig(row) {
            Ok(t) => self
                .try_type(&t, ctx, depth + 1)
                .unwrap_or_else(|_| BAD_SIGNATURE.into()),
            Err(_) => BAD_SIGNATURE.to_string(),
        }
    }

    /// Full name of a TypeDef, TypeRef or TypeSpec handle.
    pub fn handle_name(&self, h: TypeHandle, ctx: &GenericContext) -> String {
        match h.table {
            Table::TypeDef => self.type_def_name(h.row),
            Table::TypeRef => self.type_ref_name(h.row),
            _ => self.type_spec_text(h.row, ctx, 0),
        }
    }

    // ---- signature rendering ----------------------------------------------

    fn check_handle(&self, h: TypeHandle) -> Result<()> {
        if h.row > self.tables.rows(h.table) {
            bail!(
                "signature references {} row {} of {}",
                h.table.ecma_name(),
                h.row,
                self.tables.rows(h.table)
            );
        }
        Ok(())
    }

    pub fn type_text(&self, t: &TypeSig, ctx: &GenericContext) -> String {
        self.try_type(t, ctx, 0)
            .unwrap_or_else(|_| BAD_SIGNATURE.to_string())
    }

    /// Renders a list of types; any failure fails the whole list, the way
    /// a signature decoder throws for the whole signature.
    pub fn types_text(&self, ts: &[TypeSig], ctx: &GenericContext, sep: &str) -> Result<String> {
        let mut parts = Vec::with_capacity(ts.len());
        for t in ts {
            parts.push(self.try_type(t, ctx, 0)?);
        }
        Ok(parts.join(sep))
    }

    fn try_type(&self, t: &TypeSig, ctx: &GenericContext, depth: u32) -> Result<String> {
        Ok(match t {
            TypeSig::Prim(p) => p.name().to_string(),
            TypeSig::Named { kind, handle } => {
                self.check_handle(*handle)?;
                let prefix = match *kind {
                    sig::ELEMENT_TYPE_CLASS => "class ",
                    sig::ELEMENT_TYPE_VALUETYPE => "valuetype ",
                    _ => "",
                };
                let name = match handle.table {
                    Table::TypeSpec => {
                        if depth > 16 {
                            bail!("TypeSpecs nest too deeply");
                        }
                        let spec = self.type_spec_sig(handle.row)?;
                        self.try_type(&spec, ctx, depth + 1)?
                    }
                    _ => self.handle_name(*handle, ctx),
                };
                format!("{prefix}{name}")
            }
            TypeSig::GenericInst { generic, args } => {
                let mut s = self.try_type(generic, ctx, depth)?;
                s.push('<');
                for (i, a) in args.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    s.push_str(&self.try_type(a, ctx, depth)?);
                }
                s.push('>');
                s
            }
            TypeSig::Var(i) => format!("!{}", param_name(&ctx.type_params, *i)),
            TypeSig::MVar(i) => format!("!!{}", param_name(&ctx.method_params, *i)),
            TypeSig::SzArray(e) => format!("{}[]", self.try_type(e, ctx, depth)?),
            TypeSig::Array {
                elem,
                rank,
                sizes,
                lo_bounds,
            } => format!(
                "{}[{}]",
                self.try_type(elem, ctx, depth)?,
                sig::array_dims(*rank, sizes, lo_bounds)
            ),
            TypeSig::Ptr(e) => format!("{}*", self.try_type(e, ctx, depth)?),
            TypeSig::ByRef(e) => format!("{}&", self.try_type(e, ctx, depth)?),
            TypeSig::Pinned(e) => format!("{} pinned", self.try_type(e, ctx, depth)?),
            TypeSig::FnPtr(m) => {
                let mut s = String::from("method ");
                s.push_str(&sig::header_prefix(m.header));
                s.push_str(&self.try_type(&m.ret, ctx, depth)?);
                s.push_str(" *(");
                s.push_str(&self.try_params(m, None, ctx, depth)?);
                s.push(')');
                s
            }
            TypeSig::Modified {
                modifier,
                required,
                inner,
            } => format!(
                "{} {}({})",
                self.try_type(inner, ctx, depth)?,
                if *required { "modreq" } else { "modopt" },
                self.try_type(modifier, ctx, depth)?
            ),
        })
    }

    fn try_params(
        &self,
        m: &MethodSig,
        names: Option<&[String]>,
        ctx: &GenericContext,
        depth: u32,
    ) -> Result<String> {
        let mut parts = Vec::with_capacity(m.params.len() + 1);
        for (i, p) in m.params.iter().enumerate() {
            if i == m.required && m.has_sentinel() {
                parts.push("...".to_string());
            }
            let mut s = self.try_type(p, ctx, depth)?;
            if let Some(name) = names.and_then(|n| n.get(i)).filter(|n| !n.is_empty()) {
                s.push(' ');
                s.push_str(name);
            }
            parts.push(s);
        }
        Ok(parts.join(", "))
    }

    /// `[instance ][callconv ]RET Name<T>(TYPE name, ...)`.
    ///
    /// `generic_names` are the method's own generic parameter names (from a
    /// definition); without them a generic arity prints as ``` ``N ```.
    pub fn method_text(
        &self,
        name: &str,
        m: &MethodSig,
        param_names: Option<&[String]>,
        generic_names: Option<&[String]>,
        ctx: &GenericContext,
        with_instance: bool,
    ) -> String {
        self.try_method_text(name, m, param_names, generic_names, ctx, with_instance)
            .unwrap_or_else(|_| format!("{BAD_SIGNATURE} {name}"))
    }

    pub fn try_method_text(
        &self,
        name: &str,
        m: &MethodSig,
        param_names: Option<&[String]>,
        generic_names: Option<&[String]>,
        ctx: &GenericContext,
        with_instance: bool,
    ) -> Result<String> {
        let mut s = sig::header_prefix(m.header);
        if !with_instance && let Some(rest) = s.strip_prefix("instance ") {
            s = rest.to_string();
        }
        s.push_str(&self.try_type(&m.ret, ctx, 0)?);
        s.push(' ');
        s.push_str(name);
        if m.generic_count > 0 {
            match generic_names {
                Some(names) => {
                    // GenericParam.Number is 16 bits wide.
                    if m.generic_count > 0xffff {
                        bail!("{} generic parameters", m.generic_count);
                    }
                    let list: Vec<String> =
                        (0..m.generic_count).map(|i| param_name(names, i)).collect();
                    s.push('<');
                    s.push_str(&list.join(","));
                    s.push('>');
                }
                None => s.push_str(&format!("``{}", m.generic_count)),
            }
        }
        s.push('(');
        s.push_str(&self.try_params(m, param_names, ctx, 0)?);
        s.push(')');
        Ok(s)
    }

    /// Renders a raw signature blob of the given kind (`type`, `field`,
    /// `method`, `locals`, `methodspec`) without generic names, the way
    /// `tests/vectors/signatures.txt` records System.Reflection.Metadata's
    /// results.
    pub fn signature_blob_text(&self, kind: &str, blob: &[u8]) -> Result<String> {
        let none = GenericContext::NONE;
        match kind {
            "type" => self.try_type(&sig::type_spec(blob)?, &none, 0),
            "field" => self.try_type(&sig::field_sig(blob)?, &none, 0),
            "method" => {
                let m = sig::method_sig(blob)?;
                self.try_method_text("M", &m, None, None, &none, true)
            }
            "locals" => Ok(format!(
                "locals ({})",
                self.types_text(&sig::locals_sig(blob)?, &none, ", ")?
            )),
            "methodspec" => Ok(format!(
                "<{}>",
                self.types_text(&sig::method_spec(blob)?, &none, ",")?
            )),
            _ => bail!("unknown signature kind '{kind}'"),
        }
    }

    // ---- decoded rows ------------------------------------------------------

    pub fn method_sig(&self, row: u32) -> Result<MethodSig> {
        sig::method_sig(self.blob(self.get(Table::MethodDef, row, col::METHOD_SIG))?)
    }

    pub fn field_sig(&self, row: u32) -> Result<TypeSig> {
        sig::field_sig(self.blob(self.get(Table::Field, row, col::FIELD_SIG))?)
    }

    /// A MethodDef rendered with parameter names and generic names.
    pub fn method_def_text(&self, row: u32, with_instance: bool) -> String {
        let name = escape(&self.str_col(Table::MethodDef, row, col::METHOD_NAME));
        match self.method_sig(row) {
            Ok(m) => {
                let names = self.param_names(row, m.params.len());
                let ctx = self.method_context(row);
                let has_generics = !self.generic_param_rows(Table::MethodDef, row).is_empty();
                self.method_text(
                    &name,
                    &m,
                    Some(&names),
                    has_generics.then_some(ctx.method_params.as_slice()),
                    &ctx,
                    with_instance,
                )
            }
            Err(_) => format!("{BAD_SIGNATURE} {name}"),
        }
    }

    /// `TYPE name` for a Field row.
    pub fn field_text(&self, row: u32) -> String {
        let name = escape(&self.str_col(Table::Field, row, col::FIELD_NAME));
        let ctx = self.type_context(self.field_owner(row));
        match self.field_sig(row) {
            Ok(t) => match self.try_type(&t, &ctx, 0) {
                Ok(ty) => format!("{ty} {name}"),
                Err(_) => format!("{BAD_SIGNATURE} {name}"),
            },
            Err(_) => format!("{BAD_SIGNATURE} {name}"),
        }
    }

    /// Text for a MemberRef's parent: a type name, `[.module X]`, or the
    /// MethodDef a vararg call site refers to.
    pub fn member_ref_parent(&self, row: u32) -> String {
        let parent = self.get(Table::MemberRef, row, col::MEMBERREF_PARENT);
        match Coded::MemberRefParent.decode(parent) {
            Some((_, 0)) | None => String::new(),
            Some((Table::TypeDef, r)) => self.type_def_name(r),
            Some((Table::TypeRef, r)) => self.type_ref_name(r),
            Some((Table::ModuleRef, r)) => {
                format!(
                    "[.module {}]",
                    escape(&self.str_col(Table::ModuleRef, r, 0))
                )
            }
            Some((Table::MethodDef, r)) => {
                let owner = self.method_owner(r);
                format!(
                    "{}::{}",
                    self.type_def_name(owner),
                    escape(&self.str_col(Table::MethodDef, r, col::METHOD_NAME))
                )
            }
            Some((_, r)) => self.type_spec_text(r, &GenericContext::NONE, 0),
        }
    }

    /// Signature text for a MemberRef row (a field or a method), named.
    pub fn member_ref_text(&self, row: u32) -> String {
        let name = escape(&self.str_col(Table::MemberRef, row, col::MEMBERREF_NAME));
        let Ok(blob) = self.blob(self.get(Table::MemberRef, row, col::MEMBERREF_SIG)) else {
            return format!("{BAD_SIGNATURE} {name}");
        };
        match blob.first().map(|&h| sig::kind(h)) {
            Some(sig::SIG_FIELD) => match sig::field_sig(blob) {
                Ok(t) => match self.try_type(&t, &GenericContext::NONE, 0) {
                    Ok(ty) => format!("{ty} {name}"),
                    Err(_) => format!("{BAD_SIGNATURE} {name}"),
                },
                Err(_) => format!("{BAD_SIGNATURE} {name}"),
            },
            // Only method and field signatures are valid here.
            Some(0) => match sig::method_sig(blob) {
                Ok(m) => self.method_text(&name, &m, None, None, &GenericContext::NONE, true),
                Err(_) => format!("{BAD_SIGNATURE} {name}"),
            },
            _ => format!("{BAD_SIGNATURE} {name}"),
        }
    }

    pub fn is_field_ref(&self, row: u32) -> bool {
        self.blob(self.get(Table::MemberRef, row, col::MEMBERREF_SIG))
            .ok()
            .and_then(|b| b.first().copied())
            .map(sig::kind)
            == Some(sig::SIG_FIELD)
    }

    pub fn assembly_ref_name(&self, row: u32) -> String {
        self.str_col(Table::AssemblyRef, row, 6)
    }

    pub fn assembly_name(&self) -> Option<String> {
        (self.tables.rows(Table::Assembly) > 0).then(|| self.str_col(Table::Assembly, 1, 7))
    }

    pub fn module_name(&self) -> String {
        self.str_col(Table::Module, 1, 1)
    }

    /// Full names of a type's base type and interfaces, for headers.
    /// The ImplMap row (P/Invoke import) of a MethodDef, if any.
    pub fn impl_map(&self, method_row: u32) -> Option<u32> {
        self.impl_map_row((Table::MethodDef, method_row))
    }

    pub fn interfaces(&self, type_row: u32) -> Vec<u32> {
        self.interface_impls
            .get(&type_row)
            .cloned()
            .unwrap_or_default()
    }

    /// Metadata token text such as `0x06000001`.
    pub fn token(table: Table, row: u32) -> String {
        format!("{:#010x}", table.token(row))
    }
}

fn param_name(names: &[String], i: u32) -> String {
    match names.get(i as usize) {
        Some(n) if !n.is_empty() => n.clone(),
        _ => i.to_string(),
    }
}

/// Makes a metadata name safe to print: control characters (which
/// obfuscators like to use) become `\xNN` escapes, and backslashes are
/// doubled so the escape is unambiguous.
pub fn escape(s: &str) -> String {
    if !s.chars().any(|c| c.is_control() || c == '\\') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c if c.is_control() => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
