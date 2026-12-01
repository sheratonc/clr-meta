<p align="center">
  <img src="docs/banner.svg" width="100%" alt="clr-meta: .NET assemblies read straight from the bytes, no runtime required">
</p>

<p align="center">
  <a href="https://github.com/sheratonc/clr-meta/actions/workflows/ci.yml"><img src="https://github.com/sheratonc/clr-meta/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/sheratonc/clr-meta/releases/latest"><img src="https://img.shields.io/github/v/release/sheratonc/clr-meta?color=56d4dd" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Rust-2024-dea584?logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen" alt="No dependencies">
  <img src="https://img.shields.io/badge/runs%20on-Windows%20%7C%20Linux%20%7C%20macOS-30363d" alt="Runs on Windows, Linux and macOS">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

<p align="center">
  <sub><b>Toolkit:</b> <a href="https://github.com/sheratonc/pe-walker">pe-walker</a> · <a href="https://github.com/sheratonc/pe-diff">pe-diff</a> · <a href="https://github.com/sheratonc/rtti-dump">rtti-dump</a> · <a href="https://github.com/sheratonc/vtable-dump">vtable-dump</a> · <a href="https://github.com/sheratonc/pattern-scan">pattern-scan</a> · <a href="https://github.com/sheratonc/unwind-map">unwind-map</a> · <a href="https://github.com/sheratonc/rich-header">rich-header</a> · <a href="https://github.com/sheratonc/insn-len">insn-len</a> · <b>clr-meta</b></sub>
</p>

`clr-meta` reads .NET assemblies straight from the bytes. It takes the same path through the file that the CLR loader does (data directory 14, the CLI header, the `BSJB` metadata root, the `#~` table stream and its heaps) and prints the headers, every type with its fields, methods, properties and events, signatures decoded from `#Blob` into IL notation, the member references grouped by what they call into, the user strings, and the IL of any method. It needs no .NET runtime and has no dependencies, and its output was checked against System.Reflection.Metadata on 1,144 managed files from .NET Framework and .NET, with no differences.

<p align="center">
  <img src="docs/demo.svg" width="100%" alt="Animated terminal demo: file identifies a .NET assembly; clr-meta lists a generic type's methods with decoded signatures and disassembles the IL of Calculator.Add">
</p>

## Highlights

- **Every table, every index width:** all 45 tables from `Module` (0x00) to `GenericParamConstraint` (0x2C), the 13 coded index kinds, and 2- or 4-byte columns computed from the row counts and heap-size flags. The uncompressed `#-` stream with its `*Ptr` indirection tables, the extra-data flag and `#JTD` minimal deltas are handled too.
- **Signatures in IL notation:** calling conventions, generic arity, every `ELEMENT_TYPE`, generic instances, `!0` and `!!0` (or `!T` and `!!U` in definitions), arrays with sizes and lower bounds (`int32[0...3,2...]`), pointers, byrefs, function pointers (`method int32 *(int32)`), `pinned`, vararg sentinels and `modreq`/`modopt`, with parameter names from the Param table.
- **IL disassembly:** `--il Type::Method` decodes the tiny or fat method header, the local signature and the exception clauses, and disassembles with the full Partition III opcode table, resolving tokens to names.
- **Checked against the reference reader:** a canonical dump of every row is compared with System.Reflection.Metadata's: 1.43 million methods and 30.6 million IL instructions, all identical ([numbers below](#testing)).
- **Safe on hostile input:** every read is bounds-checked, and none of the roughly 350,000 truncated, cut-off and corrupted files tried so far made it panic: each produced an error or partial output. Names with control characters are escaped before they reach the terminal.
- **Color on a terminal:** headings, RVAs, flags, names and opcodes are colored, and piped output stays plain.
- **Small and portable:** about 5,000 lines of std-only Rust. It reads files and never loads or runs them.

## Example

Real output for the test fixture in [`tests/fixtures`](tests/fixtures), a .NET Framework 4 library built from [`sample.cs`](tests/fixtures/sample.cs):

```console
$ clr-meta --summary sample.dll | head -25
sample.dll: .NET assembly sample, Version=1.2.0.0, Culture=neutral, PublicKeyToken=929b54a689e39587
PE
  machine          : x86 (PE32), DLL
  CLR header       : data directory 14, RVA 0x00002008 (72 bytes, in .text)
CLR header
  runtime version  : 2.5
  flags            : 0x00000009 (IL-only, strong-name signed)
  entry point      : none
  metadata         : RVA 0x00002604 (8268 bytes)
  resources        : -
  strong name sig  : RVA 0x00004650 (128 bytes)
  vtable fixups    : -
  native header    : -
Metadata root
  signature        : BSJB at file offset 0x804
  version          : v4.0.30319 (format 1.1)
  module           : sample.dll
  mvid             : e73852a3-1316-40ba-bdb8-68c0ae68a6e1
Streams (5)
  name           offset        size
  #~           0x0000006c        3564
  #Strings     0x00000e58        2868
  #US          0x0000198c         176
  #GUID        0x00001a3c          16
  #Blob        0x00001a4c        1536
$ clr-meta --type Sample.Collections.Registry sample.dll | head -11
public class Sample.Collections.Registry`1<T> : [mscorlib]System.Object, Sample.Collections.IRegistry`2<string,!T>
    field    private initonly class [mscorlib]System.Collections.Generic.Dictionary`2<string,!T> _items
    field    private initonly class [mscorlib]System.Collections.Generic.List`1<!T> _order
    method   0x00002388  public virtual final newslot specialname !T get_Item(string key)
    method   0x00002396  public class [mscorlib]System.Collections.Generic.List`1<!T> Get()
    method   0x0000239e  public void Add(string key, !T item)
    method   0x000023b9  public !!TOut Convert<TOut>(class [mscorlib]System.Func`2<!T,!!TOut> convert, int32 index)
    method   0x000023cd  public static class Sample.Collections.Registry`1<!T> Create()
    method   0x000023d4  public class [mscorlib]System.Collections.Generic.IEnumerable`1<string> Keys()
    method   0x000023e4  public specialname rtspecialname void .ctor()
    property !T Item(string) { get }
```

The rest of the summary lists the 30 tables with their row counts and row sizes. Each method line shows the RVA of its body (`-` for abstract, extern and runtime methods), its flags and its signature.

## Install

Download a prebuilt binary for Windows x64, Linux x64 (statically linked) or macOS arm64 from the [latest release](https://github.com/sheratonc/clr-meta/releases/latest), or build from source with stable Rust:

```sh
cargo install --git https://github.com/sheratonc/clr-meta
```

or `cargo build --release` in a clone.

## Usage

```text
Usage: clr-meta [OPTIONS] <FILE>

Views (default: --summary and --types):
  -s, --summary            CLR header, metadata root, streams and table row counts
      --types              Every type with its fields, methods, properties and events
  -r, --refs               Assembly, module and member references, grouped by target
  -u, --strings            User strings from the #US heap
      --il <TYPE::METHOD>  Method body header and IL disassembly (every overload)
      --canonical          One line per row, in the format ci/checker prints
                           from System.Reflection.Metadata

Options:
  -t, --type <NAME>        Only list types whose full name contains NAME
      --color <WHEN>       Color output: auto (default), always, never
  -h, --help               Print this help
  -V, --version            Print the version
```

Several views can be combined; they print in the order above. `--type` on its own selects the type listing. Type names are written the way metadata stores them: namespace and name, `/` between a nested type and its parent, and a backtick with the generic arity (`Registry`1/Entry`1`). For `--il`, give the full name: `--il 'Sample.Collections.Registry`1::Add'`.

Output is colored only when stdout is a terminal, and setting `NO_COLOR` turns colors off. Exit status is `0` on success, `1` if the file cannot be read or is not a .NET assembly (a native DLL gets `not a .NET assembly (no CLR runtime header in data directory 14)`), and `2` for a usage error.

`--refs` shows what an assembly depends on, grouped by the assembly or module that defines it:

```console
$ clr-meta --refs sample.dll | sed -n 8,12p
Member references (71), grouped by where they point
  [mscorlib] (54 references)
    System.Runtime.CompilerServices.CompilationRelaxationsAttribute
      method instance void .ctor(int32)
    System.Runtime.CompilerServices.RuntimeCompatibilityAttribute
```

## How it works

<p align="center">
  <img src="docs/how-it-works.svg" width="100%" alt="From data directory 14 of sample.dll to the CLI header, the BSJB metadata root, the stream headers, MethodDef row 4 in the table stream and its signature blob 00 02 08 08 08">
</p>

1. **PE:** data directory 14 of the optional header gives the RVA of the CLI header (`IMAGE_COR20_HEADER`). The section table turns RVAs into file offsets; the parser is plain Rust and uses no OS APIs.
2. **CLI header:** runtime version, flags, entry point token, and the RVA and size of the metadata.
3. **Metadata root:** the `BSJB` signature, the version string and one header per stream: `#~` (or `#-`), `#Strings`, `#US`, `#GUID` and `#Blob`.
4. **Tables:** the `#~` header has the heap-size flags and a bitmask of the tables present, followed by their row counts. Every column width follows from those: a table index is 2 bytes until the table has 65,536 rows, and a coded index is 2 bytes until the largest table it can point to outgrows the bits its tag leaves. The rows are laid out back to back in table order.
5. **Signatures:** a MethodDef row points into `#Blob`. `00 02 08 08 08` is a static method (`00`, no `this`) with two parameters (`02`) returning `int32` and taking two `int32`s; the parameter names come from the Param rows its ParamList column points at.

## What it covers

| Structure | Details |
|---|---|
| PE/COFF | DOS and NT headers, PE32 and PE32+, data directories, section table, RVA mapping; ReadyToRun machine values for other operating systems |
| CLI header | runtime version, flags (IL-only, 32-bit required/preferred, strong-name signed, native entry point), entry point token, metadata, resources, strong-name signature, vtable fixups, managed native (ReadyToRun) header |
| Metadata root | `BSJB` signature, version string, stream headers |
| Heaps | `#Strings` (UTF-8), `#US` (UTF-16 with its trailing flag byte), `#GUID`, `#Blob`, compressed lengths |
| Table stream | `#~` and `#-`, heap-size flags, extra-data flag, `#JTD` minimal deltas, valid and sorted bitmasks, all 45 tables 0x00–0x2C, all 13 coded index kinds, `FieldPtr`/`MethodPtr`/`ParamPtr`/`EventPtr`/`PropertyPtr` |
| Types | names with nesting, base types, interfaces, generic parameters, fields with constant values, methods with flags, implementation flags and P/Invoke imports, properties and events with their accessors |
| Signatures | method, field, property, local variable, type and method instantiation signatures, including every `ELEMENT_TYPE` |
| References | assembly, module and member references grouped by target, generic method instantiations, public key tokens (SHA-1 of the key) |
| Method bodies | tiny and fat headers, max stack, local signature, init locals, small and fat exception clauses, every Partition III opcode |

Not covered yet: decoding custom attribute and security permission blobs, marshalling descriptors, the contents of embedded resources, Portable PDB metadata (its tables are listed as unknown), ReadyToRun native code, applying an Edit-and-Continue delta to its baseline, Windows Runtime type projection, and verifying strong-name signatures (the flag is reported as stored). Array ranks above 64 are rejected, a limit System.Reflection.Metadata does not have.

## Testing

**Against System.Reflection.Metadata.** [`ci/checker`](ci/checker/Checker.cs) is a small C# program that prints the `--canonical` format through SRM's `MetadataReader` and `SignatureDecoder`, with a type provider that renders types the way clr-meta does. [`ci/compare.py`](ci/compare.py) runs both on every `.dll` and `.exe` under the given folders and compares the text line by line; with `--il` it also compares every method body header, exception clause and instruction, and the opcode table with `System.Reflection.Emit.OpCodes`. The checker builds with the .NET SDK, or without one from `Checker.cs` with the Roslyn `csc.exe` that ships with Visual Studio, against the shared framework. On Windows 11 with .NET Framework 4.8 and .NET 6, 8 and 10 installed:

| Folder | Files | Managed | Native, rejected | Types | Methods | Member refs | IL instructions | Differences |
|---|--:|--:|--:|--:|--:|--:|--:|--:|
| `Framework64\v4.0.30319` (with WPF) | 353 | 281 | 72 | 60,841 | 544,937 | 183,354 | 12,005,345 | 0 |
| `assembly\GAC_MSIL` | 358 | 358 | 0 | 57,042 | 508,238 | 195,570 | 10,681,791 | 0 |
| `Microsoft.NETCore.App\10.0.15` | 186 | 172 | 14 | 14,246 | 137,884 | 60,875 | 2,851,860 | 0 |
| `Microsoft.NETCore.App\8.0.19` | 181 | 168 | 13 | 13,039 | 123,270 | 51,037 | 2,621,299 | 0 |
| `Microsoft.NETCore.App\6.0.36` | 221 | 165 | 56 | 12,710 | 113,197 | 44,976 | 2,462,172 | 0 |
| **Total** | **1,299** | **1,144** | **155** | **157,878** | **1,427,526** | **535,812** | **30,622,467** | **0** |

The comparison also covers 798,763 fields, 318,485 properties, 145,979 type references, 86,482 TypeSpecs, 225,394 standalone signatures, 337,572 constants, 312,756 user strings, 1,316,068 method bodies and 141,254 exception clauses. 273 of the 505 shared-framework assemblies are ReadyToRun images. The checker gives the same results built against SRM from .NET 10.0.15 and from .NET 8.0.19. Every native DLL in those folders exits with status 1 and `not a .NET assembly`. A further run over `GAC_32`, `GAC_64` (mixed-mode C++/CLI assemblies), `Microsoft.WindowsDesktop.App` and the 32-bit `Framework` folder compared 1,161 more managed files (1,220,571 methods, 25,426,323 IL instructions), also with no differences. clr-meta's opcode table matches all 218 opcodes of `System.Reflection.Emit.OpCodes` (name, value and operand type), and also has ECMA-335's `no.` prefix (`fe 19`), which `OpCodes` does not define.

**Signature vectors.** [`tests/vectors/signatures.txt`](tests/vectors/signatures.txt) holds 133 hand-written blobs, including malformed ones, with the text or error SRM's decoder gives for each; `cargo test` checks clr-meta agrees on all of them, and `python ci/compare.py vectors` re-derives them from SRM.

**Layouts compilers rarely emit.** [`tests/encodings.rs`](tests/encodings.rs) re-encodes the fixture's tables with 4-byte heap indexes, the extra-data flag, a `#-` stream, `#JTD` (with and without large heaps) and pointer tables that reverse every member list, and checks the output. The seven rewritten files also compare clean against SRM.

**Golden tests.** 25 files in [`tests/expected`](tests/expected) hold the exact output of every view, plain and colored, for three fixtures: `sample.dll` and `sample.exe` (C#, `/deterministic`) and `edge.dll` (IL assembler: arrays with bounds, `modopt`, explicit `this`, `typedref`, function pointers, global members, a vararg call site). [`tests/fixtures/build.cmd`](tests/fixtures/build.cmd) rebuilds all three byte for byte.

**Hostile input.** [`tests/robustness.rs`](tests/robustness.rs) runs every view on every truncation of the fixture (12,289 files), on 16,825 files with a cut-off metadata block or stream, inflated row counts or changed heap flags, and on 20,000 files with up to eight random bytes changed. None panics. A longer run of 300,000 random mutants also passed.

CI runs the tests on Linux, Windows and macOS, `rustfmt` and `clippy -D warnings`, and the SRM comparison on the Windows runner's Framework, GAC and shared framework.

```sh
cargo test                                    # unit, CLI, golden, vector, layout and robustness tests
BLESS=1 cargo test --test fixtures            # rewrite tests/expected after a deliberate output change
python ci/compare.py run --il <folder>...     # compare with System.Reflection.Metadata
tests/fixtures/build.cmd                      # rebuild the fixtures (Visual Studio C# compiler, ilasm, Python)
python docs/make_demo.py record target/release/clr-meta && python docs/make_demo.py > docs/demo.svg
python docs/make_svgs.py target/release/clr-meta    # banner and diagram, from real output
```

## See also

- [pe-walker](https://github.com/sheratonc/pe-walker) prints the PE structure around the CLI header: sections, imports and exports.
- [rtti-dump](https://github.com/sheratonc/rtti-dump) and [vtable-dump](https://github.com/sheratonc/vtable-dump) recover C++ classes from MSVC binaries, which carry no metadata of this kind.

## License

MIT, see [LICENSE](LICENSE).
