#!/bin/sh
# Locate the fix for CVE-2026-21607 from the vendor's own builds.
#
# There is no public technical detail: JSWSERVER-27107 carries the advisory text
# verbatim and JSDSERVER-16938 is permission-walled. The only route to the
# vulnerable code is decompiling what the vendor changed between the build that
# works (10.3.25), the build that broke (10.3.26) and the build that was fixed
# (10.3.27). The advisory's "introduced in 10.3.26" is what makes the three-way
# intersection sharper than a plain 26-vs-27 diff -- a class that only changed at
# the fix could be any of the release's other CVEs.
#
# Requires: docker, java, cfr.jar (https://repo1.maven.org/maven2/org/benf/cfr/0.152/)
# Usage: ./fix-locate.sh <workdir>
set -eu
WORK="${1:?usage: fix-locate.sh <workdir>}"
CFR="${CFR:-$(dirname "$0")/../tools/cfr.jar}"
mkdir -p "$WORK" && cd "$WORK"

for v in 10.3.25 10.3.26 10.3.27; do
    # WEB-INF/classes holds the product code; WEB-INF/lib holds the third-party
    # jars. Streamed out with tar rather than `docker cp`, because the image's
    # files are mode 0450 owned by uid 1000/jira and `docker cp` reproduces that
    # on the host, leaving a tree that cannot be written to afterwards.
    mkdir -p "$WORK/$v"
    docker run --rm --entrypoint sh atlassian/jira-software:$v \
        -c 'cd /opt/atlassian/jira/atlassian-jira/WEB-INF && tar -cf - classes lib' \
      | tar -C "$WORK/$v" -xf -
    chmod -R u+rwX "$WORK/$v"
    echo "extracted $v"
done

python3 - "$WORK" <<'PY'
import hashlib, os, sys
work = sys.argv[1]
def snap(d):
    out = {}
    for dp, _, fs in os.walk(d):
        for f in fs:
            if f.endswith('.class'):
                p = os.path.join(dp, f)
                out[os.path.relpath(p, d)] = hashlib.sha256(open(p, 'rb').read()).hexdigest()
    return out
A = snap(os.path.join(work, '10.3.25', 'classes'))
B = snap(os.path.join(work, '10.3.26', 'classes'))
C = snap(os.path.join(work, '10.3.27', 'classes'))
intro = {k for k in set(A) & set(B) if A[k] != B[k]} | (set(B) - set(A))
fix   = {k for k in set(B) & set(C) if B[k] != C[k]} | (set(C) - set(B))
both = sorted(intro & fix)
print(f"introduction (25->26): {len(intro)} classes")
print(f"fix (26->27):          {len(fix)} classes")
print(f"touched by both:       {len(both)}")

print("\nnon-JSP classes in the intersection (changed by both releases):")
for k in both:
    if not k.startswith('jsp/'):
        print('  ', k, '(added)' if k not in B else '(changed)')

# A class that did not exist before the fix cannot be in the intersection, and
# the guard this CVE is about is exactly that kind of class. Print the fix-set
# additions separately or the most important file in the diff is missing from
# the output.
added_at_fix = sorted(k for k in (set(C) - set(B)) if not k.startswith('jsp/'))
print(f"\nnon-JSP classes NEW in the fixing release ({len(added_at_fix)}):")
for k in added_at_fix:
    print('  +', k)

# The guard is found by name, not by guessing from the list above.
print("\ncall sites of the new path guard in the fixing release:")
needle = b'ServletResourcePaths'
root = os.path.join(work, '10.3.27', 'classes')
hits = []
for dp, _, fs in os.walk(root):
    for f in fs:
        if f.endswith('.class'):
            p = os.path.join(dp, f)
            if needle in open(p, 'rb').read():
                hits.append(os.path.relpath(p, root))
if hits:
    for h in sorted(hits):
        print('  ', h)
else:
    print("   none -- the guard class was not found; the fix is elsewhere")
PY
