#!/usr/bin/env python3
"""Tally a suite transcript into one verdict block.

run-capture.sh runs each CVE in its own container and therefore emits one
"1 of 1" block per row. That is correct per row and useless as a summary --
nothing in the file says how the batch as a whole came out. This reads the
transcript back and prints the aggregate, so the file ends with an answer that
cannot be misread.

Usage: python3 summarize.py [evidence/CVE-2026-suite-transcript.txt]
Exit code 0 if every row reproduced, 1 otherwise.
"""
import re
import sys

ROW = re.compile(r"^  (CVE-2026-\d+)\s+(\S*)\s+(\S*)\s+(.*?)\s+(PASS|not reproduced)\s*$")


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else \
        "evidence/CVE-2026-suite-transcript.txt"
    # A transcript can hold more than one row per CVE: recapture.sh appends a
    # fresh row when a pcap came out empty, so the evidence on disk is the
    # *later* run. Keep the last occurrence, not the first, or the verdict is
    # attributed to a run whose capture is no longer the one being shipped.
    latest = {}
    order = []
    for line in open(path, errors="replace"):
        m = ROW.match(line.rstrip())
        if m:
            vid = m.group(1)
            if vid not in latest:
                order.append(vid)
            latest[vid] = m.groups()
    rows = [latest[v] for v in order]

    if not rows:
        print("no rows found in %s" % path)
        return 1

    good = [r[0] for r in rows if r[4] == "PASS"]
    bad = [r[0] for r in rows if r[4] != "PASS"]

    print()
    print("=" * 78)
    print("aggregate: %d row(s)" % len(rows))
    print("reproduced (%d): %s" % (len(good), ", ".join(good) or "-"))
    if bad:
        print("not reproduced (%d): %s" % (len(bad), ", ".join(bad)))
        for vid, path_, kind, detail, _v in rows:
            if vid in bad:
                print("   %s %s %s" % (vid, path_, kind))
                print("      %s" % detail)
        print("REPRO_VERDICT: PARTIAL %d of %d reproduced"
              % (len(good), len(rows)))
        print("=" * 78)
        return 1
    print("REPRO_VERDICT: PASS all %d reproduced" % len(rows))
    print("=" * 78)
    return 0


if __name__ == "__main__":
    sys.exit(main())
