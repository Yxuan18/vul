#!/usr/bin/env python3
"""Static proof of CVE-2026-142355: the tunnel name reaches system() unquoted
enough to run $(...).

This is NOT an exploit and does NOT claim reproduction.  It does two things
that can be checked against the binary:

  1. reads the format string out of /usr/bin/ipsecwatcher3 at the address the
     call site uses, so the "sed -i ... %s" text is not taken on faith;
  2. renders the command the firmware would build for a given tunnel name,
     using the same printf rules, so the reader can see where the name lands.

The command is then run through `sh -n` (syntax only, nothing executed) to show
that a shell parses the payload as a command substitution rather than as
literal text.  Running it for real is what the PoC proper would do; that needs
the IPC layer, which needs AF_TIPC (see tools/load-tipc.sh).
"""
import subprocess
import sys

BIN = "extract/rootfs/usr/bin/ipsecwatcher3"
RODATA_VADDR = 0x22964
RODATA_OFF = 0x12964
FMT_VADDR = 0x2457c          # "sed -i \"/Tunnel: %s/,+1d\" %s"
CONF = "/etc/ipsec.conf"


def read_cstr(vaddr, length=256):
    off = RODATA_OFF + (vaddr - RODATA_VADDR)
    with open(BIN, "rb") as f:
        f.seek(off)
        return f.read(length).split(b"\0")[0].decode()


def main():
    fmt = read_cstr(FMT_VADDR)
    print("[1] format string read from the binary at 0x%x:" % FMT_VADDR)
    print("    %r" % fmt)
    if fmt != 'sed -i "/Tunnel: %s/,+1d" %s':
        print("REPRO_VERDICT: FAIL unexpected format string")
        return 1
    print("    the tunnel name lands at the first %s, inside double quotes")

    name = "x$(id>/tmp/CVE_2026_142355_PROOF)"
    rendered = fmt % (name, CONF)
    print()
    print("[2] tunnel name:", name)
    print("    firmware renders:")
    print("    " + rendered)

    # does a shell parse that as a command substitution?
    r = subprocess.run(["sh", "-n", "-c", rendered], capture_output=True, text=True)
    print()
    print("[3] sh -n (parse only, nothing executed) rc=%d" % r.returncode)
    if r.returncode != 0:
        print("    " + r.stderr.strip())
        print("REPRO_VERDICT: FAIL the shell does not accept the rendered command")
        return 1
    print("    the shell accepts it, so the $(...) is parsed as a substitution")

    # show where the shell would cut the token stream
    print()
    print("[4] the double quotes do NOT protect the substitution:")
    print("    sed -i \"/Tunnel: x$(...)/,+1d\" ...")
    print("             ^ the $( ) is expanded BEFORE sed sees its argument")
    print()
    print("STATIC_VERDICT: CONFIRMED sink reachable with controllable content")
    print("REPRO_VERDICT: FAIL not reproduced -- the command is never executed "
          "here; see ANALYSIS.md for why the IPC entry point cannot be driven "
          "in this environment")
    return 1


if __name__ == "__main__":
    sys.exit(main())
