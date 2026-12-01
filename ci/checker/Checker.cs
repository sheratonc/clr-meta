// Ground truth for clr-meta: dumps assemblies in clr-meta's --canonical
// format using System.Reflection.Metadata (SRM), which ships in the .NET
// shared framework. Signatures are decoded by SRM's SignatureDecoder through
// a type provider that renders types exactly the way clr-meta does.
//
//   Checker <list-file>            each line: <input>\t<output>[\t<il-output>]
//   Checker --opcodes              the IL opcode table from System.Reflection.Emit.OpCodes
//   Checker --vectors <asm> <in> <out>
//                                  decodes hand-written signature blobs (one
//                                  "<kind> <hex>" per line) in the context of
//                                  <asm> and writes "<kind> <hex> => <text>"
//
// Outputs that cannot be produced are written as a single line:
//   error not-managed    (no CLI header: native DLL)
//   error bad-image      (SRM threw BadImageFormatException while opening)

using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Emit;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text;

static class Checker
{
    static int Main(string[] args)
    {
        var utf8 = new UTF8Encoding(false);
        Console.OutputEncoding = utf8;
        if (args.Length == 1 && args[0] == "--opcodes")
        {
            Console.Out.Write(OpcodeTable.Dump());
            return 0;
        }
        if (args.Length == 4 && args[0] == "--vectors")
        {
            Vectors.Run(args[1], args[2], args[3]);
            return 0;
        }
        if (args.Length != 1)
        {
            Console.Error.WriteLine("usage: Checker <list-file> | --opcodes | --vectors <assembly> <in> <out>");
            return 2;
        }
        foreach (var line in File.ReadAllLines(args[0]))
        {
            if (line.Length == 0) continue;
            var parts = line.Split('\t');
            string input = parts[0], output = parts[1];
            string ilOutput = parts.Length > 2 ? parts[2] : null;
            string text, ilText = null;
            try
            {
                using var stream = File.OpenRead(input);
                using var pe = new PEReader(stream);
                if (!pe.HasMetadata)
                {
                    text = "error not-managed\n";
                }
                else
                {
                    var md = pe.GetMetadataReader();
                    text = new Dumper(pe, md).Dump();
                    if (ilOutput != null) ilText = new IlDumper(pe, md).Dump();
                }
            }
            catch (BadImageFormatException e)
            {
                text = "error bad-image " + e.Message.ReplaceLineEndings(" ") + "\n";
            }
            catch (InvalidOperationException e)
            {
                // PEReader reports some non-PE inputs this way.
                text = "error bad-image " + e.Message.ReplaceLineEndings(" ") + "\n";
            }
            File.WriteAllText(output, text, utf8);
            if (ilOutput != null) File.WriteAllText(ilOutput, ilText ?? text, utf8);
        }
        return 0;
    }
}

/// Generic parameter names visible to a signature. Null arrays print by index.
sealed class Ctx
{
    public string[] T = Array.Empty<string>();
    public string[] M = Array.Empty<string>();
}

static class Text
{
    public const string Bad = "<bad signature>";

    public static string Esc(string s)
    {
        if (!s.Any(c => char.IsControl(c) || c == '\\')) return s;
        var sb = new StringBuilder();
        foreach (char c in s)
        {
            if (c == '\\') sb.Append("\\\\");
            else if (c < 0x20 || c == 0x7f) sb.Append("\\x").Append(((int)c).ToString("x2"));
            else if (char.IsControl(c)) sb.Append("\\u{").Append(((int)c).ToString("x4")).Append('}');
            else sb.Append(c);
        }
        return sb.ToString();
    }

    public static string EscUtf16(string s)
    {
        var sb = new StringBuilder();
        foreach (char c in s)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '\0': sb.Append("\\0"); break;
                default:
                    if (c >= 0x20 && c <= 0x7e) sb.Append(c);
                    else sb.Append("\\u").Append(((int)c).ToString("x4"));
                    break;
            }
        }
        return sb.ToString();
    }

    public static string Hex(int v, int width) => "0x" + v.ToString("x" + width);
    public static string Hex(uint v, int width) => "0x" + v.ToString("x" + width);

    public static string HexOrDash(byte[] b) =>
        b.Length == 0 ? "-" : string.Concat(b.Select(x => x.ToString("x2")));

    public static string Name(string[] names, int i) =>
        names != null && i >= 0 && i < names.Length && names[i].Length > 0 ? names[i] : i.ToString();

    public static string Header(SignatureHeader h)
    {
        int raw = h.RawValue;
        var s = "";
        if ((raw & 0x20) != 0) s += "instance ";
        if ((raw & 0x40) != 0) s += "explicit ";
        switch (raw & 0x0f)
        {
            case 0: case 8: break;
            case 1: s += "unmanaged cdecl "; break;
            case 2: s += "unmanaged stdcall "; break;
            case 3: s += "unmanaged thiscall "; break;
            case 4: s += "unmanaged fastcall "; break;
            case 5: s += "vararg "; break;
            case 9: s += "unmanaged "; break;
            default: s += "callconv(0x" + (raw & 0x0f).ToString("x") + ") "; break;
        }
        return s;
    }

    public static string Params(MethodSignature<string> m, string[] names)
    {
        var parts = new List<string>();
        for (int i = 0; i < m.ParameterTypes.Length; i++)
        {
            if (i == m.RequiredParameterCount && m.RequiredParameterCount < m.ParameterTypes.Length)
                parts.Add("...");
            var s = m.ParameterTypes[i];
            if (names != null && i < names.Length && names[i].Length > 0) s += " " + names[i];
            parts.Add(s);
        }
        return string.Join(", ", parts);
    }

    public static string Method(string name, MethodSignature<string> m, string[] paramNames, string[] genericNames)
    {
        var s = Header(m.Header) + m.ReturnType + " " + name;
        if (m.GenericParameterCount > 0)
        {
            if (genericNames != null)
                s += "<" + string.Join(",", Enumerable.Range(0, m.GenericParameterCount).Select(i => Name(genericNames, i))) + ">";
            else
                s += "``" + m.GenericParameterCount;
        }
        return s + "(" + Params(m, paramNames) + ")";
    }

    public static string Dims(ArrayShape shape)
    {
        var dims = new List<string>();
        for (int i = 0; i < shape.Rank; i++)
        {
            int? lo = i < shape.LowerBounds.Length ? shape.LowerBounds[i] : (int?)null;
            int? size = i < shape.Sizes.Length ? shape.Sizes[i] : (int?)null;
            if (size == null) dims.Add(lo == null || lo == 0 ? "" : lo + "...");
            else
            {
                long l = lo ?? 0;
                dims.Add(l + "..." + (l + (long)(uint)size.Value - 1));
            }
        }
        if (shape.Rank == 1 && dims[0].Length == 0) return "*";
        return string.Join(",", dims);
    }
}

/// Full names, built the same way clr-meta builds them.
sealed class Names
{
    readonly MetadataReader md;
    public Names(MetadataReader md) { this.md = md; }

    string Dotted(string ns, string name) =>
        ns.Length == 0 ? Text.Esc(name) : Text.Esc(ns) + "." + Text.Esc(name);

    public string TypeDef(TypeDefinitionHandle h)
    {
        var parts = new List<string>();
        var cur = h;
        for (int i = 0; i < 64; i++)
        {
            var td = md.GetTypeDefinition(cur);
            parts.Add(Dotted(md.GetString(td.Namespace), md.GetString(td.Name)));
            var outer = td.GetDeclaringType();
            if (outer.IsNil) break;
            cur = outer;
        }
        parts.Reverse();
        return string.Join("/", parts);
    }

    public string TypeRef(TypeReferenceHandle h)
    {
        var parts = new List<string>();
        var cur = h;
        var prefix = "";
        for (int i = 0; i < 64; i++)
        {
            var tr = md.GetTypeReference(cur);
            parts.Add(Dotted(md.GetString(tr.Namespace), md.GetString(tr.Name)));
            var scope = tr.ResolutionScope;
            if (scope.IsNil) break;
            if (scope.Kind == HandleKind.TypeReference) { cur = (TypeReferenceHandle)scope; continue; }
            if (scope.Kind == HandleKind.AssemblyReference)
                prefix = "[" + Text.Esc(md.GetString(md.GetAssemblyReference((AssemblyReferenceHandle)scope).Name)) + "]";
            else if (scope.Kind == HandleKind.ModuleReference)
                prefix = "[.module " + Text.Esc(md.GetString(md.GetModuleReference((ModuleReferenceHandle)scope).Name)) + "]";
            break;
        }
        parts.Reverse();
        return prefix + string.Join("/", parts);
    }

    public string[] GenericNames(GenericParameterHandleCollection gps)
    {
        var names = new List<string>();
        var seen = new List<bool>();
        foreach (var h in gps)
        {
            var gp = md.GetGenericParameter(h);
            int n = gp.Index;
            if (n >= 1024) continue;
            while (names.Count <= n) { names.Add(""); seen.Add(false); }
            if (!seen[n]) { seen[n] = true; names[n] = Text.Esc(md.GetString(gp.Name)); }
        }
        return names.ToArray();
    }

    public string MethodDefName(MethodDefinitionHandle h)
    {
        var m = md.GetMethodDefinition(h);
        return TypeDef(m.GetDeclaringType()) + "::" + Text.Esc(md.GetString(m.Name));
    }
}

sealed class Provider : ISignatureTypeProvider<string, Ctx>
{
    readonly MetadataReader md;
    readonly Names names;
    int depth;

    public Provider(MetadataReader md, Names names) { this.md = md; this.names = names; }

    static string Prefix(byte kind) => kind == 0x12 ? "class " : kind == 0x11 ? "valuetype " : "";

    void Check(EntityHandle h, TableIndex t)
    {
        if (MetadataTokens.GetRowNumber(h) > md.GetTableRowCount(t)) throw new BadImageFormatException("row out of range");
    }

    public string GetPrimitiveType(PrimitiveTypeCode c) => c switch
    {
        PrimitiveTypeCode.Void => "void",
        PrimitiveTypeCode.Boolean => "bool",
        PrimitiveTypeCode.Char => "char",
        PrimitiveTypeCode.SByte => "int8",
        PrimitiveTypeCode.Byte => "uint8",
        PrimitiveTypeCode.Int16 => "int16",
        PrimitiveTypeCode.UInt16 => "uint16",
        PrimitiveTypeCode.Int32 => "int32",
        PrimitiveTypeCode.UInt32 => "uint32",
        PrimitiveTypeCode.Int64 => "int64",
        PrimitiveTypeCode.UInt64 => "uint64",
        PrimitiveTypeCode.Single => "float32",
        PrimitiveTypeCode.Double => "float64",
        PrimitiveTypeCode.String => "string",
        PrimitiveTypeCode.TypedReference => "typedref",
        PrimitiveTypeCode.IntPtr => "native int",
        PrimitiveTypeCode.UIntPtr => "native uint",
        PrimitiveTypeCode.Object => "object",
        _ => throw new BadImageFormatException("primitive " + c),
    };

    public string GetTypeFromDefinition(MetadataReader r, TypeDefinitionHandle h, byte kind)
    {
        Check(h, TableIndex.TypeDef);
        return Prefix(kind) + names.TypeDef(h);
    }

    public string GetTypeFromReference(MetadataReader r, TypeReferenceHandle h, byte kind)
    {
        Check(h, TableIndex.TypeRef);
        return Prefix(kind) + names.TypeRef(h);
    }

    public string GetTypeFromSpecification(MetadataReader r, Ctx ctx, TypeSpecificationHandle h, byte kind)
    {
        Check(h, TableIndex.TypeSpec);
        if (++depth > 16) { depth = 0; throw new BadImageFormatException("TypeSpecs nest too deeply"); }
        try { return Prefix(kind) + r.GetTypeSpecification(h).DecodeSignature(this, ctx); }
        finally { depth--; }
    }

    public string GetSZArrayType(string e) => e + "[]";
    public string GetArrayType(string e, ArrayShape s) => e + "[" + Text.Dims(s) + "]";
    public string GetByReferenceType(string e) => e + "&";
    public string GetPointerType(string e) => e + "*";
    public string GetPinnedType(string e) => e + " pinned";
    public string GetGenericInstantiation(string g, ImmutableArray<string> a) => g + "<" + string.Join(",", a) + ">";
    public string GetGenericTypeParameter(Ctx c, int i) => "!" + Text.Name(c?.T, i);
    public string GetGenericMethodParameter(Ctx c, int i) => "!!" + Text.Name(c?.M, i);
    public string GetModifiedType(string mod, string t, bool req) => t + (req ? " modreq(" : " modopt(") + mod + ")";
    public string GetFunctionPointerType(MethodSignature<string> s) =>
        "method " + Text.Header(s.Header) + s.ReturnType + " *(" + Text.Params(s, null) + ")";
}

sealed class Dumper
{
    static readonly string[] TableNames =
    {
        "Module", "TypeRef", "TypeDef", "FieldPtr", "Field", "MethodPtr", "MethodDef", "ParamPtr",
        "Param", "InterfaceImpl", "MemberRef", "Constant", "CustomAttribute", "FieldMarshal",
        "DeclSecurity", "ClassLayout", "FieldLayout", "StandAloneSig", "EventMap", "EventPtr",
        "Event", "PropertyMap", "PropertyPtr", "Property", "MethodSemantics", "MethodImpl",
        "ModuleRef", "TypeSpec", "ImplMap", "FieldRVA", "EncLog", "EncMap", "Assembly",
        "AssemblyProcessor", "AssemblyOS", "AssemblyRef", "AssemblyRefProcessor", "AssemblyRefOS",
        "File", "ExportedType", "ManifestResource", "NestedClass", "GenericParam", "MethodSpec",
        "GenericParamConstraint",
    };

    readonly PEReader pe;
    readonly MetadataReader md;
    readonly Names names;
    readonly Provider provider;
    readonly StringBuilder o = new StringBuilder();
    static readonly Ctx None = new Ctx { T = null, M = null };

    public Dumper(PEReader pe, MetadataReader md)
    {
        this.pe = pe;
        this.md = md;
        names = new Names(md);
        provider = new Provider(md, names);
    }

    void L(string s) => o.Append(s).Append('\n');

    string Culture(StringHandle h)
    {
        var s = md.GetString(h);
        return s.Length == 0 ? "neutral" : Text.Esc(s);
    }

    string Try(Func<string> f)
    {
        try { return f(); }
        catch (Exception e) when (e is BadImageFormatException || e is ArgumentException || e is InvalidOperationException || e is IndexOutOfRangeException)
        {
            return Text.Bad;
        }
    }

    string TypeHandle(EntityHandle h, Ctx ctx)
    {
        if (h.IsNil) return "";
        switch (h.Kind)
        {
            case HandleKind.TypeDefinition: return names.TypeDef((TypeDefinitionHandle)h);
            case HandleKind.TypeReference: return names.TypeRef((TypeReferenceHandle)h);
            default:
                return Try(() => md.GetTypeSpecification((TypeSpecificationHandle)h).DecodeSignature(provider, ctx));
        }
    }

    string MemberRefParent(MemberReference mr)
    {
        var p = mr.Parent;
        if (p.IsNil) return "";
        switch (p.Kind)
        {
            case HandleKind.TypeDefinition: return names.TypeDef((TypeDefinitionHandle)p);
            case HandleKind.TypeReference: return names.TypeRef((TypeReferenceHandle)p);
            case HandleKind.ModuleReference:
                return "[.module " + Text.Esc(md.GetString(md.GetModuleReference((ModuleReferenceHandle)p).Name)) + "]";
            case HandleKind.MethodDefinition: return names.MethodDefName((MethodDefinitionHandle)p);
            default:
                return Try(() => md.GetTypeSpecification((TypeSpecificationHandle)p).DecodeSignature(provider, None));
        }
    }

    string MemberRefText(MemberReference mr)
    {
        var name = Text.Esc(md.GetString(mr.Name));
        try
        {
            return mr.GetKind() == MemberReferenceKind.Field
                ? mr.DecodeFieldSignature(provider, None) + " " + name
                : Text.Method(name, mr.DecodeMethodSignature(provider, None), null, null);
        }
        catch (Exception e) when (e is BadImageFormatException || e is ArgumentException || e is InvalidOperationException)
        {
            return Text.Bad + " " + name;
        }
    }

    public string Dump()
    {
        var cor = pe.PEHeaders.CorHeader;
        L($"cor20 {cor.MajorRuntimeVersion}.{cor.MinorRuntimeVersion} flags {Text.Hex((int)cor.Flags, 8)} entry {Text.Hex(cor.EntryPointTokenOrRelativeVirtualAddress, 8)}");
        L("metadata " + Text.Esc(md.MetadataVersion));
        for (int t = 0; t <= 0x2c; t++)
        {
            int n = md.GetTableRowCount((TableIndex)t);
            if (n > 0) L($"rows {t:x2} {TableNames[t]} {n}");
        }
        L("module " + Text.Esc(md.GetString(md.GetModuleDefinition().Name)));

        if (md.IsAssembly)
        {
            var a = md.GetAssemblyDefinition();
            var v = a.Version;
            L($"assembly {Text.Esc(md.GetString(a.Name))} {v.Major}.{v.Minor}.{v.Build}.{v.Revision} {Culture(a.Culture)} flags {Text.Hex((int)a.Flags, 8)} hash {Text.Hex((int)a.HashAlgorithm, 8)} key {Text.HexOrDash(md.GetBlobBytes(a.PublicKey))}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.AssemblyRef); r++)
        {
            var a = md.GetAssemblyReference(MetadataTokens.AssemblyReferenceHandle(r));
            var v = a.Version;
            L($"assemblyref {r} {Text.Esc(md.GetString(a.Name))} {v.Major}.{v.Minor}.{v.Build}.{v.Revision} {Culture(a.Culture)} flags {Text.Hex((int)a.Flags, 8)} key {Text.HexOrDash(md.GetBlobBytes(a.PublicKeyOrToken))}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.ModuleRef); r++)
            L($"moduleref {r} {Text.Esc(md.GetString(md.GetModuleReference(MetadataTokens.ModuleReferenceHandle(r)).Name))}");
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.TypeRef); r++)
            L($"typeref {r} {names.TypeRef(MetadataTokens.TypeReferenceHandle(r))}");

        for (int r = 1; r <= md.GetTableRowCount(TableIndex.TypeDef); r++)
        {
            var th = MetadataTokens.TypeDefinitionHandle(r);
            var td = md.GetTypeDefinition(th);
            var gps = td.GetGenericParameters();
            var ctx = new Ctx { T = names.GenericNames(gps), M = Array.Empty<string>() };
            var baseText = TypeHandle(td.BaseType, ctx);
            L($"typedef {r} {Text.Hex((int)td.Attributes, 8)} {names.TypeDef(th)} extends {(baseText.Length == 0 ? "-" : baseText)}");
            if (gps.Count > 0) L("  generics " + string.Join(",", ctx.T));

            foreach (var fh in td.GetFields())
            {
                var f = md.GetFieldDefinition(fh);
                var name = Text.Esc(md.GetString(f.Name));
                string text;
                try { text = f.DecodeSignature(provider, ctx) + " " + name; }
                catch (Exception e) when (e is BadImageFormatException || e is ArgumentException) { text = Text.Bad + " " + name; }
                L($"  field {MetadataTokens.GetRowNumber(fh)} {Text.Hex((int)f.Attributes, 4)} {text}");
            }

            foreach (var mh in td.GetMethods())
            {
                var m = md.GetMethodDefinition(mh);
                var name = Text.Esc(md.GetString(m.Name));
                var mgps = m.GetGenericParameters();
                var mctx = new Ctx { T = ctx.T, M = names.GenericNames(mgps) };
                string text;
                try
                {
                    var sig = m.DecodeSignature(provider, mctx);
                    var pnames = new string[sig.ParameterTypes.Length];
                    for (int i = 0; i < pnames.Length; i++) pnames[i] = "";
                    var seen = new bool[pnames.Length];
                    foreach (var ph in m.GetParameters())
                    {
                        var p = md.GetParameter(ph);
                        int seq = p.SequenceNumber;
                        if (seq >= 1 && seq <= pnames.Length && !seen[seq - 1])
                        {
                            seen[seq - 1] = true;
                            pnames[seq - 1] = Text.Esc(md.GetString(p.Name));
                        }
                    }
                    text = Text.Method(name, sig, pnames, mgps.Count > 0 ? mctx.M : null);
                }
                catch (Exception e) when (e is BadImageFormatException || e is ArgumentException)
                {
                    text = Text.Bad + " " + name;
                }
                L($"  method {MetadataTokens.GetRowNumber(mh)} {Text.Hex((int)m.Attributes, 4)} {Text.Hex((int)m.ImplAttributes, 4)} {Text.Hex(m.RelativeVirtualAddress, 8)} {text}");
                var imp = m.GetImport();
                if (!imp.Name.IsNil || !imp.Module.IsNil)
                {
                    var module = imp.Module.IsNil ? "" : Text.Esc(md.GetString(md.GetModuleReference(imp.Module).Name));
                    L($"    pinvoke {Text.Hex((int)imp.Attributes, 4)} {module} {Text.Esc(md.GetString(imp.Name))}");
                }
            }

            foreach (var ph in td.GetProperties())
            {
                var p = md.GetPropertyDefinition(ph);
                var name = Text.Esc(md.GetString(p.Name));
                string text;
                try { text = Text.Method(name, p.DecodeSignature(provider, ctx), null, null); }
                catch (Exception e) when (e is BadImageFormatException || e is ArgumentException) { text = Text.Bad + " " + name; }
                L($"  property {MetadataTokens.GetRowNumber(ph)} {Text.Hex((int)p.Attributes, 4)} {text}");
            }

            foreach (var eh in td.GetEvents())
            {
                var e = md.GetEventDefinition(eh);
                var ty = TypeHandle(e.Type, ctx);
                L($"  event {MetadataTokens.GetRowNumber(eh)} {Text.Hex((int)e.Attributes, 4)} {(ty.Length == 0 ? "-" : ty)} {Text.Esc(md.GetString(e.Name))}");
            }
        }

        for (int r = 1; r <= md.GetTableRowCount(TableIndex.MemberRef); r++)
        {
            var mr = md.GetMemberReference(MetadataTokens.MemberReferenceHandle(r));
            L($"memberref {r} {MemberRefParent(mr)} :: {MemberRefText(mr)}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.TypeSpec); r++)
        {
            var ts = md.GetTypeSpecification(MetadataTokens.TypeSpecificationHandle(r));
            L($"typespec {r} {Try(() => ts.DecodeSignature(provider, None))}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.MethodSpec); r++)
        {
            var ms = md.GetMethodSpecification(MetadataTokens.MethodSpecificationHandle(r));
            string method;
            if (ms.Method.IsNil) method = "-";
            else if (ms.Method.Kind == HandleKind.MethodDefinition) method = names.MethodDefName((MethodDefinitionHandle)ms.Method);
            else
            {
                var mr = md.GetMemberReference((MemberReferenceHandle)ms.Method);
                method = MemberRefParent(mr) + "::" + Text.Esc(md.GetString(mr.Name));
            }
            var args = Try(() => "<" + string.Join(",", ms.DecodeSignature(provider, None)) + ">");
            L($"methodspec {r} {method} {args}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.StandAloneSig); r++)
        {
            var s = md.GetStandaloneSignature(MetadataTokens.StandaloneSignatureHandle(r));
            var text = Try(() =>
            {
                if (s.GetKind() == StandaloneSignatureKind.LocalVariables)
                    return "locals (" + string.Join(", ", s.DecodeLocalSignature(provider, None)) + ")";
                var m = s.DecodeMethodSignature(provider, None);
                return provider.GetFunctionPointerType(m);
            });
            L($"standalonesig {r} {text}");
        }
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.Constant); r++)
        {
            var c = md.GetConstant(MetadataTokens.ConstantHandle(r));
            var parent = c.Parent.IsNil ? "-" : Text.Hex(MetadataTokens.GetToken(c.Parent), 8);
            var value = Try(() => Text.HexOrDash(md.GetBlobBytes(c.Value)));
            L($"constant {r} {Text.Hex((int)c.TypeCode, 2)} {parent} {value}");
        }

        // User strings: walk #US with SRM, skipping zero-length padding entries.
        var content = pe.GetMetadata().GetContent();
        int usStart = md.GetHeapMetadataOffset(HeapIndex.UserString);
        var h = default(UserStringHandle);
        while (true)
        {
            h = md.GetNextHandle(h);
            if (h.IsNil) break;
            int offset = MetadataTokens.GetHeapOffset(h);
            if (content[usStart + offset] == 0) continue;
            L($"us {Text.Hex(offset, 6)} \"{Text.EscUtf16(md.GetUserString(h))}\"");
        }
        return o.ToString();
    }
}

static class OpcodeTable
{
    public static readonly OpCode?[] One = new OpCode?[256];
    public static readonly OpCode?[] Two = new OpCode?[256];

    static OpcodeTable()
    {
        foreach (var op in All())
        {
            ushort v = (ushort)op.Value;
            if (op.Size == 2) Two[v & 0xff] = op; else One[v] = op;
        }
    }

    public static IEnumerable<OpCode> All() =>
        typeof(OpCodes).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Select(f => (OpCode)f.GetValue(null))
            .Where(op => op.OpCodeType != OpCodeType.Nternal)
            .OrderBy(op => (ushort)op.Value);

    public static string Dump()
    {
        var sb = new StringBuilder();
        foreach (var op in All())
            sb.Append(((ushort)op.Value).ToString("x4")).Append(' ').Append(op.Name).Append(' ').Append(op.OperandType).Append('\n');
        return sb.ToString();
    }
}

/// Method bodies through SRM's MethodBodyBlock, instructions through the
/// OpCodes table, in clr-meta's --canonical-il format.
sealed class IlDumper
{
    readonly PEReader pe;
    readonly MetadataReader md;
    readonly StringBuilder o = new StringBuilder();

    public IlDumper(PEReader pe, MetadataReader md) { this.pe = pe; this.md = md; }

    public string Dump()
    {
        for (int r = 1; r <= md.GetTableRowCount(TableIndex.MethodDef); r++)
        {
            var m = md.GetMethodDefinition(MetadataTokens.MethodDefinitionHandle(r));
            int rva = m.RelativeVirtualAddress;
            if (rva == 0 || ((int)m.ImplAttributes & 3) != 0) continue;
            MethodBodyBlock body;
            bool tiny;
            try
            {
                body = pe.GetMethodBody(rva);
                tiny = (pe.GetSectionData(rva).GetReader().ReadByte() & 3) == 2;
            }
            catch (Exception e) when (e is BadImageFormatException || e is ArgumentException || e is InvalidOperationException)
            {
                o.Append($"body {r} error\n");
                continue;
            }
            var il = body.GetILBytes();
            int locals = body.LocalSignature.IsNil ? 0 : MetadataTokens.GetToken(body.LocalSignature);
            o.Append($"body {r} {(tiny ? "tiny" : "fat")} maxstack {body.MaxStack} size {il.Length} init {(body.LocalVariablesInitialized ? 1 : 0)} locals {Text.Hex(locals, 8)} clauses {body.ExceptionRegions.Length}\n");
            foreach (var eh in body.ExceptionRegions)
            {
                int extra = eh.Kind == ExceptionRegionKind.Catch ? MetadataTokens.GetToken(eh.CatchType)
                          : eh.Kind == ExceptionRegionKind.Filter ? eh.FilterOffset : 0;
                o.Append($"  eh {(int)eh.Kind} 0x{eh.TryOffset:x} 0x{eh.TryLength:x} 0x{eh.HandlerOffset:x} 0x{eh.HandlerLength:x} 0x{extra:x}\n");
            }
            Disassemble(il);
        }
        return o.ToString();
    }

    void Disassemble(byte[] il)
    {
        int pos = 0;
        try
        {
            while (pos < il.Length)
            {
                int offset = pos;
                byte b = il[pos++];
                OpCode? found = b == 0xfe ? OpcodeTable.Two[il[pos++]] : OpcodeTable.One[b];
                if (found == null) throw new BadImageFormatException("unknown opcode");
                var op = found.Value;
                var sb = new StringBuilder();
                sb.Append("  ").Append(offset.ToString("x4")).Append(' ').Append(op.Name);
                switch (op.OperandType)
                {
                    case OperandType.InlineNone: break;
                    case OperandType.ShortInlineI:
                        sb.Append(' ').Append(op.Value == OpCodes.Ldc_I4_S.Value ? ((sbyte)il[pos]).ToString() : il[pos].ToString());
                        pos += 1; break;
                    case OperandType.InlineI: sb.Append(' ').Append(BitConverter.ToInt32(il, pos)); pos += 4; break;
                    case OperandType.InlineI8: sb.Append(' ').Append(BitConverter.ToInt64(il, pos)); pos += 8; break;
                    case OperandType.ShortInlineR: sb.Append(" 0x").Append(BitConverter.ToUInt32(il, pos).ToString("x8")); pos += 4; break;
                    case OperandType.InlineR: sb.Append(" 0x").Append(BitConverter.ToUInt64(il, pos).ToString("x16")); pos += 8; break;
                    case OperandType.ShortInlineBrTarget:
                    {
                        int d = (sbyte)il[pos]; pos += 1;
                        sb.Append(' ').Append(unchecked((uint)(pos + d)).ToString("x4")); break;
                    }
                    case OperandType.InlineBrTarget:
                    {
                        int d = BitConverter.ToInt32(il, pos); pos += 4;
                        sb.Append(' ').Append(unchecked((uint)(pos + d)).ToString("x4")); break;
                    }
                    case OperandType.InlineSwitch:
                    {
                        uint n = BitConverter.ToUInt32(il, pos); pos += 4;
                        if (n > (uint)(il.Length - pos) / 4) throw new BadImageFormatException("switch");
                        var deltas = new int[n];
                        for (int i = 0; i < n; i++) { deltas[i] = BitConverter.ToInt32(il, pos); pos += 4; }
                        sb.Append(" (").Append(string.Join(",", deltas.Select(d => unchecked((uint)(pos + d)).ToString("x4")))).Append(')');
                        break;
                    }
                    case OperandType.ShortInlineVar: sb.Append(' ').Append(il[pos]); pos += 1; break;
                    case OperandType.InlineVar: sb.Append(' ').Append(BitConverter.ToUInt16(il, pos)); pos += 2; break;
                    default: sb.Append(" 0x").Append(BitConverter.ToUInt32(il, pos).ToString("x8")); pos += 4; break;
                }
                if (pos > il.Length) throw new BadImageFormatException("truncated");
                o.Append(sb).Append('\n');
            }
        }
        catch (Exception e) when (e is BadImageFormatException || e is ArgumentException || e is IndexOutOfRangeException)
        {
            o.Append("  error\n");
        }
    }
}

/// Decodes signature blobs given as hex, for tests/vectors/signatures.txt.
static unsafe class Vectors
{
    public static void Run(string assembly, string input, string output)
    {
        using var stream = File.OpenRead(assembly);
        using var pe = new PEReader(stream);
        var md = pe.GetMetadataReader();
        var names = new Names(md);
        var provider = new Provider(md, names);
        var none = new Ctx { T = null, M = null };
        var sb = new StringBuilder();
        foreach (var raw in File.ReadAllLines(input))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) { sb.Append(raw).Append('\n'); continue; }
            var cut = line.IndexOf(" => ", StringComparison.Ordinal);
            if (cut >= 0) line = line.Substring(0, cut);
            var sp = line.IndexOf(' ');
            var kind = line.Substring(0, sp);
            var hex = line.Substring(sp + 1).Replace(" ", "");
            var bytes = Enumerable.Range(0, hex.Length / 2).Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
            string result;
            try
            {
                fixed (byte* p = bytes.Length == 0 ? new byte[1] : bytes)
                {
                    var reader = new BlobReader(p, bytes.Length);
                    var dec = new SignatureDecoder<string, Ctx>(provider, md, none);
                    switch (kind)
                    {
                        case "type": result = dec.DecodeType(ref reader); break;
                        case "field": result = dec.DecodeFieldSignature(ref reader); break;
                        case "method": result = Text.Method("M", dec.DecodeMethodSignature(ref reader), null, null); break;
                        case "locals": result = "locals (" + string.Join(", ", dec.DecodeLocalSignature(ref reader)) + ")"; break;
                        case "methodspec": result = "<" + string.Join(",", dec.DecodeMethodSpecificationSignature(ref reader)) + ">"; break;
                        default: throw new ArgumentException("kind " + kind);
                    }
                }
            }
            catch (BadImageFormatException) { result = "error"; }
            catch (Exception e) { result = "exception " + e.GetType().Name; }
            sb.Append(line).Append(" => ").Append(result).Append('\n');
        }
        File.WriteAllText(output, sb.ToString(), new UTF8Encoding(false));
    }
}
