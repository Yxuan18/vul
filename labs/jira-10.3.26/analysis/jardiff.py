#!/usr/bin/env python3
"""Locate the fix for CVE-2026-21607 by diffing three vendor releases.

There is no public technical detail for this CVE. JSWSERVER-27107 carries the
advisory text verbatim and JSDSERVER-16938 is permission-walled, so the only
route to the vulnerable code is the vendor's own binaries: decompile what
changed between the build that works, the build that broke, and the build that
was fixed.

The advisory says the defect was *introduced* in 10.3.26. That gives a much
sharper filter than a plain two-way diff:

    changed 25 -> 26   the introduction
    changed 26 -> 27   the fix
    changed in both    the class is a candidate; a fix elsewhere in a class the
                       introduction never touched is a different change

Classes are compared by the SHA-256 of their bytes, so a recompile with no
source change shows up as "changed" -- which is why the third column matters.
The candidate list is the intersection, not either diff alone.

Usage:
    ./jardiff.py <dir-with-extracted-releases>
    # expects <dir>/10.3.25/atlassian-jira/WEB-INF/lib/*.jar and siblings
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import zipfile
from collections import defaultdict


def jar_classes(jar_path):
    """Map entry name -> sha256 of the entry's bytes, for .class entries."""
    out = {}
    try:
        with zipfile.ZipFile(jar_path) as z:
            for info in z.infolist():
                if not info.filename.endswith(".class"):
                    continue
                if info.file_size == 0:
                    continue
                out[info.filename] = hashlib.sha256(z.read(info)).hexdigest()
    except zipfile.BadZipFile:
        return {}
    return out


def load_release(root):
    """Map 'jar!entry' -> digest for every class in every jar of one release."""
    lib = os.path.join(root, "atlassian-jira", "WEB-INF", "lib")
    if not os.path.isdir(lib):
        sys.exit(f"no WEB-INF/lib under {root}")
    allc = {}
    for name in sorted(os.listdir(lib)):
        if not name.endswith(".jar"):
            continue
        for entry, digest in jar_classes(os.path.join(lib, name)).items():
            allc[f"{name}!{entry}"] = digest
    return allc


def diff(a, b):
    """Return (added, removed, changed) key sets between two class maps."""
    ka, kb = set(a), set(b)
    changed = {k for k in ka & kb if a[k] != b[k]}
    return kb - ka, ka - kb, changed


def main(argv):
    if len(argv) != 2:
        return sys.argv[0] + " <dir-with-extracted-releases>"
    root = argv[1]
    rels = [d for d in sorted(os.listdir(root))
            if os.path.isdir(os.path.join(root, d))]
    if len(rels) < 3:
        sys.exit(f"need three extracted releases under {root}, found {rels}")

    maps = {r: load_release(os.path.join(root, r)) for r in rels}
    for r, m in maps.items():
        print(f"{r}: {len(m)} classes")

    base, broken, fixed = rels[0], rels[1], rels[2]
    a_add, a_rem, a_chg = diff(maps[base], maps[broken])     # introduction
    b_add, b_rem, b_chg = diff(maps[broken], maps[fixed])    # fix

    intro = a_add | a_chg | a_rem
    fix = b_add | b_chg | b_rem
    both = intro & fix

    print(f"\nintroduction ({base} -> {broken}): "
          f"+{len(a_add)} -{len(a_rem)} ~{len(a_chg)}")
    print(f"fix ({broken} -> {fixed}): "
          f"+{len(b_add)} -{len(b_rem)} ~{len(b_chg)}")
    print(f"touched by both: {len(both)}\n")

    by_jar = defaultdict(list)
    for k in both:
        jar, entry = k.split("!", 1)
        by_jar[jar].append(entry)
    for jar in sorted(by_jar, key=lambda j: -len(by_jar[j])):
        print(f"{len(by_jar[jar]):4}  {jar}")
        for e in sorted(by_jar[jar])[:40]:
            print(f"        {e}")

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "candidates.json")
    with open(out, "w") as f:
        json.dump({
            "releases": rels,
            "introduction": sorted(intro),
            "fix": sorted(fix),
            "both": sorted(both),
            "by_jar": {j: sorted(v) for j, v in by_jar.items()},
        }, f, indent=2)
    print(f"\nwrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
