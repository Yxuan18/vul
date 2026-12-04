#!/usr/bin/env python3
"""Decompile a set of jar entries from two releases and diff the Java.

Two releases, one class list, and a unified diff that names the method bodies
that changed. Used after `jardiff.py` narrows several thousand classes down to
a handful: the byte diff says *that* a class changed, only the source says
whether the change is the fix.

Usage:
    ./decompile-diff.sh OLD_ROOT NEW_ROOT 'jar!entry' ['jar!entry' ...]

Kept as a python driver so the CFR invocation and the class-path stitching are
in one place; CFR needs the whole lib directory on its class path or it emits
`Could not find type` in place of the code we are trying to read.
"""
from __future__ import annotations

import os
import subprocess
import sys

CFR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "cfr.jar")


def decompile(root, entry, outdir):
    jar, cls = entry.split("!", 1)
    lib = os.path.join(root, "atlassian-jira", "WEB-INF", "lib")
    jarpath = os.path.join(lib, jar)
    os.makedirs(outdir, exist_ok=True)
    cmd = [
        "java", "-jar", CFR,
        jarpath,
        "--methodname", os.path.splitext(os.path.basename(cls))[0],
        "--outputdir", outdir,
        "--extraclasspath", os.pathsep.join(
            os.path.join(lib, n) for n in os.listdir(lib) if n.endswith(".jar")),
        "--silent", "true",
    ]
    subprocess.run(cmd, capture_output=True, text=True)
    # CFR writes the whole jar; keep only what we asked for.
    for dirpath, _, names in os.walk(outdir):
        for n in names:
            p = os.path.join(dirpath, n)
            if not p.endswith(os.path.basename(cls).replace(".class", ".java")):
                os.remove(p)
    return outdir


def main(argv):
    if len(argv) < 4:
        return __doc__
    old, new, entries = argv[1], argv[2], argv[3:]
    work = os.path.join(os.path.dirname(os.path.abspath(__file__)), "decompiled")
    for entry in entries:
        label = entry.replace("!", "_").replace("/", "_")
        a = decompile(old, entry, os.path.join(work, "old", label))
        b = decompile(new, entry, os.path.join(work, "new", label))
        print(f"===== {entry}")
        subprocess.run(["diff", "-ru", a, b])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
