#!/usr/bin/env python3
"""Capture the CVE-2026-145675 key-record read as the target answered it.

Capture happens inside a sidecar sharing the target's network namespace, not on
the host: Docker Desktop forwards -P ports through a userspace proxy, so no
packet crosses lo0 in a host-capturable form. Measured on this repo's Zimbra
lab, a host-side capture produced a valid 372-byte pcap with zero packets.

The sidecar image (`litellm:1.106.11-cap`) is the lab image plus tcpdump, built
by `Dockerfile.capture` in the build tree. The host's tcpdump is a Mach-O binary
and cannot be exec'd inside a Linux container.

What the pcap records that matters: the attacker's `GET /key/info?key=<sha256>`
with only the attacker's bearer token on it, and the 200 carrying the victim's
alias, team, budget and metadata canary back. The trigger and the disclosure are
the same request here -- unlike the vite lab, where the trigger answered 200 on
both builds and the verdict was a follow-up read.

Requires no host tcpdump: the packet count and the quoted lines are read back
with the same sidecar image.

The two key values are inputs, not verdicts. They are written by the lab's own
entrypoint to /tmp/victim_key.json and /tmp/attacker_key.json inside the
container; copy them out with `docker cp`, which is setup, not evidence. The
verdict -- that the victim's fields came back to a caller holding only the
attacker's key -- is asserted by poc/poc.py over HTTP.
"""

import argparse
import os
import subprocess
import sys
import time

CAP_IMAGE = "litellm:1.106.11-cap"


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-u", "--url", required=True, help="base URL of the running proxy")
    p.add_argument("--attacker-key", required=True)
    p.add_argument("--victim-key", required=True)
    p.add_argument("-o", "--out", default="captures/CVE-2026-145675.pcap")
    args = p.parse_args()

    port = args.url.rstrip("/").rsplit(":", 1)[-1]
    name = None
    for line in sh(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout.splitlines():
        if (":%s->4000" % port) in line:
            name = line.split("\t")[0]
            break
    if name is None:
        print("no running container publishes port %s" % port, file=sys.stderr)
        return 2

    cap = "l11cap-%d" % os.getpid()
    try:
        sh(["docker", "run", "-d", "--name", cap,
            "--net", "container:%s" % name,
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            CAP_IMAGE,
            "-i", "any", "-s", "0", "-w", "/tmp/cap.pcap", "tcp", "port", "4000"])

        # tcpdump prints its own "listening on" line once the device is open;
        # that is the event source, not a sleep.
        deadline = time.time() + 20
        while time.time() < deadline:
            log = sh(["docker", "logs", cap]).stdout + sh(["docker", "logs", cap]).stderr
            if "listening on" in log:
                break
            time.sleep(0.2)
        else:
            print("tcpdump never reported a listening device", file=sys.stderr)
            return 2

        poc = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "poc", "poc.py")
        rc = subprocess.run([sys.executable, poc,
                             "-u", args.url,
                             "--attacker-key", args.attacker_key,
                             "--victim-key", args.victim_key,
                             "--expect", "vulnerable"],
                            text=True, capture_output=True)
        sys.stdout.write(rc.stdout)
        if rc.returncode not in (0, 1):
            print("PoC did not reach a verdict; the capture is not evidence", file=sys.stderr)
            return rc.returncode

        time.sleep(1)  # intentional-sleep: let tcpdump flush its last buffer
        sh(["docker", "stop", "-t", "3", cap])
        sh(["docker", "cp", "%s:/tmp/cap.pcap" % cap, args.out])
    finally:
        subprocess.run(["docker", "rm", "-f", cap],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def tcpdump(*extra):
        return subprocess.run(
            ["docker", "run", "--rm", "-v", "%s:/c.pcap:ro" % os.path.abspath(args.out),
             "--entrypoint", "/usr/sbin/tcpdump", CAP_IMAGE, "-r", "/c.pcap", "-nn"] + list(extra),
            text=True, capture_output=True).stdout

    frames = [l for l in tcpdump().splitlines() if l.strip()]
    print("\ncaptured %d packet(s) -> %s" % (len(frames), args.out))
    if not frames:
        print("zero packets; not evidence", file=sys.stderr)
        return 2

    # The report quotes the victim's canary and the attacker's request line, so
    # check both are in the file rather than assuming it.
    ascii_view = tcpdump("-A")
    for needle in ("VICTIM-CANARY-7f3a", "/key/info?key="):
        if needle not in ascii_view:
            print("%r is not in the capture; the report must not quote it"
                  % needle, file=sys.stderr)
            return 2
    print("both present: the request carrying only the attacker's token, "
          "and the victim's canary in the answer")
    return 0


if __name__ == "__main__":
    sys.exit(main())
