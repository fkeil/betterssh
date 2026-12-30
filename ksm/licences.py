#!/usr/bin/env python3
"""Writes LICENCES.txt beside this file: the licences of everything that ends up in bssh-ksm on any of its systems, as the crates carry them. It goes
into every package. With --check it only says whether that file is still right. `cargo` has to be in PATH, and the crates have to be there."""
import html, json, pathlib, re, subprocess, sys

here = pathlib.Path(__file__).resolve().parent
SYSTEMS = ("x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc", "aarch64-pc-windows-msvc")


def crates():
    """What is linked in or makes code that is, but not what only helps with building."""
    all = {}
    for system in SYSTEMS:
        m = json.loads(subprocess.check_output(["cargo", "metadata", "--locked", "--format-version=1", "--filter-platform", system, "--manifest-path", here / "Cargo.toml"]))
        packages, nodes = {p["id"]: p for p in m["packages"]}, {n["id"]: n for n in m["resolve"]["nodes"]}
        seen, todo = set(), [m["resolve"]["root"]]
        while todo:
            if (i := todo.pop()) not in seen:
                seen.add(i)
                todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
        all |= {(packages[i]["name"], packages[i]["version"]): packages[i] for i in seen if i != m["resolve"]["root"]}
    return [all[k] for k in sorted(all)]


def texts(p):
    """Where somebody may choose, this is the MIT licence."""
    files = sorted(f for f in pathlib.Path(p["manifest_path"]).parent.iterdir() if f.is_file() and re.match("licen[cs]e|copying|copyright|notice|unlicense", f.name, re.I))
    if "AND" not in p["license"]:
        files = [f for f in files if re.search(r"mit\b", f.name, re.I)] or files
    if not files:
        sys.exit(f"{p['name']} {p['version']} ({p['license']}) has no licence with it")
    return [re.sub(r"[ \t]+$", "", f.read_text(encoding="utf-8").replace("\r\n", "\n"), flags=re.M).strip("\n") for f in files]


def of_rust():
    """The standard library, and the crates in it that these systems use, as the compiler's own list has them."""
    root = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    page = (pathlib.Path(root) / "share/doc/rust/COPYRIGHT-library.html").read_text(encoding="utf-8")
    out = {}
    for name in ("cfg-if", "gimli", "hashbrown", "libc", "rustc-demangle", "windows-link"):
        for one in re.findall(rf"<h3>\W*({name}-[\d.]+)</h3>(.*?)(?=<h3>|$)", page, re.S):
            text = re.search(r"<code>(?:LICENSE-MIT|license-mit)</code></summary>\s*<pre>(.*?)</pre>", one[1], re.S)
            out[f"{one[0]} (in the standard library)"] = html.unescape(text[1]).replace("\r\n", "\n").strip("\n ")
    return out


def main():
    who, f = {}, here / "LICENCES.txt"
    library = f"the standard library of Rust {subprocess.check_output(['rustc', '--version'], text=True).split()[1]}"
    if sys.argv[1:] == ["--check"] and f.exists() and library not in f.read_text(encoding="utf-8"):
        return print("skip the licences: ksm/LICENCES.txt was made with another Rust")
    all = crates()
    for p in all:
        for t in texts(p):
            who.setdefault(t, []).append(f"{p['name']} {p['version']}")
    mit = next(t for t in who if t.startswith("Permission is hereby granted"))
    who.setdefault("Copyright (c) The Rust Project Contributors\nCopyright (c) 2014 Alex Crichton (backtrace)\nCopyright (c) 2019 The Crossbeam Project Developers (std::sync::mpmc)\n\n" + mit, []).append(f"{library} (https://www.rust-lang.org)")
    for name, t in of_rust().items():
        who.setdefault(t, []).append(name)
    out = "bssh-ksm contains these programs of others. Each one is followed by its licence. Where its authors leave a choice, it is the MIT licence.\n\n"
    out += "".join(f"  {p['name']} {p['version']}: {p['license']}, {p['repository'] or 'https://crates.io/crates/' + p['name']}\n" for p in all)
    for t, names in who.items():
        out += f"\n{'=' * 100}\n{', '.join(names)}\n{'=' * 100}\n\n{t}\n"
    if sys.argv[1:] == ["--check"]:
        if not f.exists() or f.read_text(encoding="utf-8") != out:
            sys.exit("ksm/LICENCES.txt is not that of the crates in Cargo.lock: ksm/licences.py")
    else:
        f.write_text(out, encoding="utf-8")
    print(f"ok: the licences of {len(all)} crates")


main()
