#!/usr/bin/env python3
"""Capture the CVE-2026-145671 exchange as the target received it.

Capture happens INSIDE the container, not on the host. Docker Desktop publishes
-P ports through a userspace forwarder: the client connects to the host port and
the proxy re-opens a connection to the container's bridge address, so no packet
crosses lo0 on the host in a form a host-side capture sees. Measured on the
Zimbra lab in this repo, a host-side `-i lo0` attempt produced a valid 372-byte
pcap with zero packets -- a file that looks like evidence and is not.

The vendor image has no tcpdump, and the host's is unusable from inside a
container: on macOS /usr/sbin/tcpdump is a Mach-O universal binary, so mounting
it into a Linux container fails at exec with `is a directory: permission denied`
-- a message that reads like a mount problem and is an architecture problem.
So the capture runs in a sidecar built from `Dockerfile.capture` in the build
tree outside this repo (chat/docker-images-export/litellm-1.106.8-build/), which
is the same pinned vendor digest plus the `tcpdump` package. The lab image itself
stays untouched, because it is pinned to the vendor's published build and the CVE
is about that build.

The script verifies the recorded capture with the host's tcpdump, which is fine:
reading a pcap is a userspace job, not an exec-into-Linux one.
"""

import argparse
import os
import shutil
import subprocess
import sys
import time

IMAGE = "litellm:1.106.8-cap"


def host_tcpdump():
    for cand in ("/usr/sbin/tcpdump", "/usr/bin/tcpdump", shutil.which("tcpdump") or ""):
        if cand and os.path.exists(cand):
            return cand
    return None


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-u", "--url", required=True, help="base URL of the running lab")
    p.add_argument("--master-key", required=True)
    p.add_argument("-o", "--out", default="captures/CVE-2026-145671.pcap")
    p.add_argument("--interface", default="any",
                   help="inside a container the rule is the opposite of the host: "
                        "capture on any, filtered to the app port")
    args = p.parse_args()

    td = host_tcpdump()
    if td is None:
        print("tcpdump not found on the host; install it or capture by another means",
              file=sys.stderr)
        return 2

    # The lab container this URL points at, so the capture container can share
    # its network namespace and see the same 127.0.0.1:4000 the proxy listens on.
    target = sh(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout
    name = None
    port = args.url.rsplit(":", 1)[-1].strip("/")
    for line in target.splitlines():
        if (":%s->4000" % port) in line:
            name = line.split("\t")[0]
            break
    if name is None:
        print("could not find a running lab container publishing port %s" % port,
              file=sys.stderr)
        return 2

    cap = "llab-cap-%d" % os.getpid()
    try:
        # Same image, same network namespace as the target, tcpdump borrowed
        # from the host. --entrypoint bypasses the vendor entrypoint so this
        # container never starts a second proxy.
        sh(["docker", "run", "-d", "--name", cap,
            "--net", "container:%s" % name,
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            IMAGE,
            "-i", args.interface, "-s", "0", "-w", "/tmp/cap.pcap",
            "tcp", "port", "4000"])

        # tcpdump writes its own "listening on" line once the device is open.
        # Blocking on it is the event source; sleeping would either be too short
        # (empty capture) or wasted.
        deadline = time.time() + 20
        while time.time() < deadline:
            log = sh(["docker", "logs", cap]).stdout + sh(["docker", "logs", cap]).stderr
            if "listening on" in log:
                break
            time.sleep(0.2)
        else:
            print("tcpdump did not report a listening device", file=sys.stderr)
            return 2

        # The traffic being recorded is the PoC's own run, so the capture is of
        # the exploit and not of a synthetic request written for the pcap.
        poc = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "poc", "poc.py")
        rc = subprocess.run([sys.executable, poc,
                             "-u", args.url, "--master-key", args.master_key,
                             "--expect", "vulnerable"],
                            text=True, capture_output=True)
        sys.stdout.write(rc.stdout)
        if rc.returncode not in (0, 1):
            print("PoC did not reach a verdict (exit %d); capture is not evidence"
                  % rc.returncode, file=sys.stderr)
            return rc.returncode

        time.sleep(1)  # intentional-sleep: let tcpdump flush its last buffer
        sh(["docker", "stop", "-t", "3", cap])
        sh(["docker", "cp", "%s:/tmp/cap.pcap" % cap, args.out])
    finally:
        subprocess.run(["docker", "rm", "-f", cap],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Packet COUNT, never file size. A 372-byte pcap with zero packets is
    # indistinguishable from evidence by size alone.
    count = subprocess.run([td, "-r", args.out, "-nn"],
                           text=True, capture_output=True)
    lines = [l for l in count.stdout.splitlines() if l.strip()]
    print("\ncaptured %d packet(s) -> %s" % (len(lines), args.out))
    if not lines:
        print("the capture has zero packets; it is not evidence", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
