#!/usr/bin/env python3
"""Checks clr-meta against System.Reflection.Metadata, file by file.

    compare.py build                       build ci/checker (see below)
    compare.py run [options] <dir|file>... compare every .dll/.exe under the paths
    compare.py vectors [--write]           check (or rewrite) tests/vectors/signatures.txt

For each file, `clr-meta --canonical` and the checker (ci/checker, which
prints the same format through SRM's MetadataReader and SignatureDecoder)
must produce identical text. Files without a CLI header must be rejected by
both: the checker reports "not managed" and clr-meta must exit 1 with
"not a .NET assembly". With --il, method bodies and every IL instruction are
compared as well (`clr-meta --canonical-il`), and clr-meta's opcode table is
compared with System.Reflection.Emit.OpCodes.

Building the checker: with the .NET SDK this is `dotnet build`. Without
an SDK, the script compiles Checker.cs with the Roslyn csc.exe from Visual
Studio or its Build Tools against the newest Microsoft.NETCore.App shared
framework, and writes a runtimeconfig.json so `dotnet Checker.dll` runs it.
No NuGet packages are needed either way.

Options for run:
    --clr-meta PATH   the binary to test (default: target/release/clr-meta)
    --il              also compare method bodies and IL
    --jobs N          parallel workers (default: CPU count)
    --show N          print up to N differing lines (default 20)
    --report FILE     write every differing line to FILE
    --checker DLL     use this Checker.dll (e.g. built for another .NET version)
"""

import argparse
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CHECKER_DIR = ROOT / "ci" / "checker"
OUT_DIR = CHECKER_DIR / "bin"
DOTNET = shutil.which("dotnet") or r"C:\Program Files\dotnet\dotnet.exe"

# Keywords counted in the canonical output.
COUNTED = ["typedef", "method", "field", "property", "event", "memberref", "typeref",
           "typespec", "methodspec", "standalonesig", "assemblyref", "constant", "us",
           "pinvoke", "generics"]


def has_sdk() -> bool:
    try:
        out = subprocess.run([DOTNET, "--list-sdks"], capture_output=True, text=True).stdout
    except OSError:
        return False
    return bool(out.strip())


def version_key(name: str):
    return [int(p) if p.isdigit() else -1 for p in re.split(r"[.-]", name)]


def find_csc() -> str:
    if os.environ.get("CSC"):
        return os.environ["CSC"]
    vswhere = Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / \
        "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    if vswhere.exists():
        out = subprocess.run([str(vswhere), "-latest", "-products", "*", "-find",
                              r"MSBuild\**\Bin\Roslyn\csc.exe"], capture_output=True, text=True).stdout
        for line in out.splitlines():
            if line.strip():
                return line.strip()
    sys.exit("error: no .NET SDK and no Roslyn csc.exe found (set CSC)")


def build() -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    if has_sdk():
        subprocess.run([DOTNET, "build", str(CHECKER_DIR / "Checker.csproj"), "-c", "Release",
                        "-o", str(OUT_DIR), "--nologo", "-v", "quiet"], check=True)
        return OUT_DIR / "Checker.dll"

    shared = Path(DOTNET).resolve().parent / "shared" / "Microsoft.NETCore.App"
    versions = sorted((d.name for d in shared.iterdir() if d.is_dir()), key=version_key)
    if not versions:
        sys.exit(f"error: no shared framework under {shared}")
    fx = shared / versions[-1]
    refs = ["System.Private.CoreLib", "System.Runtime", "System.Reflection.Metadata",
            "System.Collections.Immutable", "System.Collections", "System.Linq", "System.Console",
            "System.Reflection.Primitives", "System.Reflection.Emit.ILGeneration", "System.Memory",
            "System.Text.Encoding.Extensions", "System.Runtime.InteropServices"]
    cmd = [find_csc(), "/nologo", "/noconfig", "/nostdlib+", "/optimize+", "/langversion:latest",
           "/target:exe", "/deterministic+", "/unsafe+", f"/out:{OUT_DIR / 'Checker.dll'}"]
    cmd += [f"/r:{fx / (r + '.dll')}" for r in refs if (fx / (r + ".dll")).exists()]
    cmd.append(str(CHECKER_DIR / "Checker.cs"))
    subprocess.run(cmd, check=True)
    major = ".".join(versions[-1].split(".")[:2])
    (OUT_DIR / "Checker.runtimeconfig.json").write_text(json.dumps({
        "runtimeOptions": {
            "tfm": f"net{major}",
            "framework": {"name": "Microsoft.NETCore.App", "version": f"{major}.0"},
        }
    }, indent=2))
    print(f"built {OUT_DIR / 'Checker.dll'} against Microsoft.NETCore.App {versions[-1]}")
    return OUT_DIR / "Checker.dll"


def candidates(paths):
    seen = set()
    for p in paths:
        p = Path(p)
        it = [p] if p.is_file() else sorted(p.rglob("*"))
        for f in it:
            if f.is_file() and f.suffix.lower() in (".dll", ".exe"):
                key = str(f.resolve()).lower()
                if key not in seen:
                    seen.add(key)
                    yield f


def run_tool(tool, flag, path):
    r = subprocess.run([tool, flag, str(path)], capture_output=True)
    return r.returncode, r.stdout.decode("utf-8", "replace"), r.stderr.decode("utf-8", "replace")


def work_batch(args, checker, batch, workdir):
    """Runs the checker on a batch of files, then clr-meta on each, and compares."""
    lst = Path(workdir) / f"batch{batch[0][0]}.txt"
    lines = []
    for i, f in batch:
        out = Path(workdir) / f"{i}.srm"
        il = Path(workdir) / f"{i}.srmil"
        lines.append(f"{f}\t{out}" + (f"\t{il}" if args.il else ""))
    lst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    subprocess.run([DOTNET, str(checker), str(lst)], check=True)
    results = []
    for i, f in batch:
        out = Path(workdir) / f"{i}.srm"
        il = Path(workdir) / f"{i}.srmil"
        srm = out.read_text(encoding="utf-8")
        res = {"file": str(f), "kind": None, "diffs": [], "counts": {}, "il": {}}
        code, mine, err = run_tool(args.clr_meta, "--canonical", f)
        if code not in (0, 1):
            res["kind"] = "crash"
            res["diffs"] = [f"clr-meta exited with {code}: {err.strip()[:300]}"]
        elif srm.startswith("error not-managed"):
            ok = code == 1 and "not a .NET assembly" in err
            res["kind"] = "native-ok" if ok else "native-bad"
            if not ok:
                res["diffs"] = [f"native file: clr-meta exit {code}: {err.strip()[:200]}"]
        elif srm.startswith("error bad-image"):
            res["kind"] = "both-reject" if code == 1 else "srm-reject"
            res["message"] = err.strip()
        elif code != 0:
            res["kind"] = "clr-reject"
            res["diffs"] = [f"clr-meta rejected a file SRM reads: {err.strip()[:300]}"]
        else:
            res["kind"] = "managed"
            if mine != srm:
                res["diffs"] = list(difflib.unified_diff(srm.splitlines(), mine.splitlines(),
                                                         "srm", "clr-meta", n=0, lineterm=""))[2:]
            for line in mine.splitlines():
                word = line.split(" ", 1)[0] if not line.startswith(" ") else line.split()[0]
                if word in COUNTED:
                    res["counts"][word] = res["counts"].get(word, 0) + 1
            if line_has_assembly(mine):
                res["counts"]["assembly"] = 1
            if args.il:
                srm_il = il.read_text(encoding="utf-8")
                code, mine_il, err = run_tool(args.clr_meta, "--canonical-il", f)
                if code != 0:
                    res["diffs"].append(f"--canonical-il failed: {err.strip()[:300]}")
                elif mine_il != srm_il:
                    d = list(difflib.unified_diff(srm_il.splitlines(), mine_il.splitlines(),
                                                  "srm-il", "clr-meta-il", n=0, lineterm=""))[2:]
                    res["diffs"].extend(d)
                bodies = insns = clauses = 0
                for line in mine_il.splitlines():
                    if line.startswith("body "):
                        bodies += 1
                    elif line.startswith("  eh "):
                        clauses += 1
                    elif line.startswith("  ") and line != "  error":
                        insns += 1
                res["il"] = {"bodies": bodies, "instructions": insns, "clauses": clauses}
                il.unlink(missing_ok=True)
        out.unlink(missing_ok=True)
        results.append(res)
    lst.unlink(missing_ok=True)
    return results


def line_has_assembly(text):
    return any(line.startswith("assembly ") for line in text.splitlines()[:80])


def compare_opcodes(args, checker):
    srm = subprocess.run([DOTNET, str(checker), "--opcodes"], capture_output=True, text=True,
                         check=True).stdout.splitlines()
    mine = subprocess.run([args.clr_meta, "--canonical-opcodes"], capture_output=True,
                          text=True, check=True).stdout.splitlines()
    only_srm = sorted(set(srm) - set(mine))
    only_mine = sorted(set(mine) - set(srm))
    print(f"opcodes: {len(mine)} in clr-meta, {len(srm)} in System.Reflection.Emit.OpCodes")
    for line in only_srm:
        print(f"  only in OpCodes:  {line}")
    for line in only_mine:
        print(f"  only in clr-meta: {line}")
    return only_srm, only_mine


def vectors(checker, write):
    """Re-derives the expected results of the signature vectors from SRM."""
    path = ROOT / "tests" / "vectors" / "signatures.txt"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "signatures.txt"
        subprocess.run([DOTNET, str(checker), "--vectors", str(ROOT / "tests" / "fixtures" / "sample.dll"),
                        str(path), str(out)], check=True)
        fresh = out.read_text(encoding="utf-8")
    current = path.read_text(encoding="utf-8")
    count = sum(1 for line in fresh.splitlines() if " => " in line and not line.startswith("#"))
    if write:
        path.write_bytes(fresh.encode("utf-8"))
        print(f"wrote {count} vectors to {path}")
        return 0
    if fresh != current:
        for line in difflib.unified_diff(current.splitlines(), fresh.splitlines(), "committed", "srm", lineterm=""):
            print(line)
        return 1
    print(f"{count} signature vectors match System.Reflection.Metadata")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build")
    vec = sub.add_parser("vectors")
    vec.add_argument("--write", action="store_true")
    run = sub.add_parser("run")
    run.add_argument("paths", nargs="+")
    run.add_argument("--clr-meta", default=str(ROOT / "target" / "release" / "clr-meta"))
    run.add_argument("--il", action="store_true")
    run.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    run.add_argument("--batch", type=int, default=12)
    run.add_argument("--show", type=int, default=20)
    run.add_argument("--report", help="write every difference to this file")
    run.add_argument("--checker", help="use an already built Checker.dll instead of building one")
    args = ap.parse_args()

    checker = Path(args.checker) if getattr(args, "checker", None) else build()
    if args.cmd == "build":
        return 0
    if args.cmd == "vectors":
        return vectors(checker, args.write)
    if os.name == "nt" and not args.clr_meta.lower().endswith(".exe") and Path(args.clr_meta + ".exe").exists():
        args.clr_meta += ".exe"

    files = list(enumerate(candidates(args.paths)))
    print(f"{len(files)} .dll/.exe files under {', '.join(args.paths)}")
    batches = [files[i:i + args.batch] for i in range(0, len(files), args.batch)]
    results = []
    with tempfile.TemporaryDirectory(prefix="clr-meta-compare-") as work:
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for res in pool.map(lambda b: work_batch(args, checker, b, work), batches):
                results.extend(res)

    kinds = {}
    for r in results:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    totals = {}
    il = {"bodies": 0, "instructions": 0, "clauses": 0}
    for r in results:
        for k, v in r["counts"].items():
            totals[k] = totals.get(k, 0) + v
        for k, v in r["il"].items():
            il[k] += v
    differing = [r for r in results if r["diffs"]]
    diff_lines = sum(len(r["diffs"]) for r in differing)

    print(f"managed files compared:  {kinds.get('managed', 0)} "
          f"({totals.get('assembly', 0)} assemblies, {kinds.get('managed', 0) - totals.get('assembly', 0)} modules without an Assembly row)")
    print(f"native files rejected:   {kinds.get('native-ok', 0)} correctly, {kinds.get('native-bad', 0)} wrongly")
    if kinds.get("both-reject") or kinds.get("srm-reject"):
        print(f"unreadable by SRM:       {kinds.get('both-reject', 0)} (clr-meta also rejects), "
              f"{kinds.get('srm-reject', 0)} (clr-meta reads them)")
        for r in results:
            if r["kind"] in ("both-reject", "srm-reject"):
                print(f"    {r['file']}: {r.get('message', '')[:160]}")
    if kinds.get("clr-reject"):
        print(f"rejected only by clr-meta: {kinds['clr-reject']}")
    if kinds.get("crash"):
        print(f"CRASHES:                 {kinds['crash']}")
    print("rows compared:           " + ", ".join(f"{totals.get(k, 0):,} {k}" for k in COUNTED))
    if args.il:
        print(f"IL compared:             {il['bodies']:,} method bodies, {il['instructions']:,} instructions, "
              f"{il['clauses']:,} exception clauses")
        compare_opcodes(args, checker)
    print(f"differences:             {len(differing)} files, {diff_lines} lines")
    if args.report:
        with open(args.report, "w", encoding="utf-8") as rep:
            for r in differing:
                rep.write(f"--- {r['file']}" + chr(10))
                rep.writelines(d + chr(10) for d in r["diffs"])
    shown = 0
    for r in differing:
        if shown >= args.show:
            break
        print(f"--- {r['file']}")
        for d in r["diffs"][: args.show - shown]:
            print(f"    {d[:400]}")
            shown += 1
    return 1 if differing or kinds.get("crash") or kinds.get("native-bad") else 0


if __name__ == "__main__":
    sys.exit(main())
