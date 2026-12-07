#!/usr/bin/env python3
"""Capture the CVE-2026-145673 file read as the target performed it.

Capture happens inside a sidecar sharing the target's network namespace, not on
the host: Docker Desktop forwards -P ports through a userspace proxy, so no
packet crosses lo0 in a host-capturable form. Measured on this repo's Zimbra
lab, a host-side capture produced a valid 372-byte pcap with zero packets.

The sidecar image (`litellm:1.88.5-cap`) is the lab image plus tcpdump, built by
`Dockerfile.capture` in the build tree. The host's tcpdump is a Mach-O binary and
cannot be exec'd inside a Linux container.

Two ports are recorded, because this CVE has two halves and only both together
are evidence:

  4000  the caller's POST to /utils/transform_request, carrying the
        `external_account` credential whose `credential_source.file` names the
        file to read
  9100  the sink's POST, carrying that file's contents as `subject_token`

A capture that showed only the first would record a request the proxy could have
refused. A capture that showed only the second would not show who chose the
path. The verdict is the second, and the second only means anything next to the
first.

Requires no host tcpdump: packet count is read back with the same sidecar image,
so verification does not depend on a host binary either.
"""

import argparse
import os
import subprocess
import sys
import time

CAP_IMAGE = "litellm:1.88.5-cap"


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


def container_for_port(port):
    for line in sh(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout.splitlines():
        if (":%s->4000" % port) in line:
            return line.split("\t")[0]
    return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-u", "--url", required=True, help="base URL of the running proxy")
    p.add_argument("--sink-url", required=True, help="base URL of the lab's sink, host side")
    p.add_argument("--deliver-url", required=True,
                   help="the sink as the target resolves it, e.g. http://127.0.0.1:9100")
    p.add_argument("--master-key", required=True)
    p.add_argument("--probe", choices=("file", "exec"), default="file",
                   help="which half of the CVE to drive: the file read "
                        "(poc/poc.py) or the executable credential "
                        "(poc/exec_probe.py)")
    p.add_argument("-o", "--out", default=None)
    args = p.parse_args()

    if args.out is None:
        args.out = ("captures/CVE-2026-145673.pcap" if args.probe == "file"
                    else "captures/CVE-2026-145673-exec.pcap")

    port = args.url.rstrip("/").rsplit(":", 1)[-1]
    name = container_for_port(port)
    if name is None:
        print("no running container publishes port %s" % port, file=sys.stderr)
        return 2

    cap = "l885cap-%d" % os.getpid()
    try:
        sh(["docker", "run", "-d", "--name", cap,
            "--net", "container:%s" % name,
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            CAP_IMAGE,
            "-i", "any", "-s", "0", "-w", "/tmp/cap.pcap",
            "tcp", "and", "(", "port", "4000", "or", "port", "9100", ")"])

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

        poc = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "poc",
                           "poc.py" if args.probe == "file" else "exec_probe.py")
        expect = "vulnerable" if args.probe == "file" else "executed"
        rc = subprocess.run([sys.executable, poc,
                             "-u", args.url,
                             "--sink-url", args.sink_url,
                             "--deliver-url", args.deliver_url,
                             "--master-key", args.master_key,
                             "--expect", expect],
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

    # Count with the sidecar image, so no host tcpdump is required.
    counted = subprocess.run(
        ["docker", "run", "--rm", "-v", "%s:/c.pcap:ro" % os.path.abspath(args.out),
         "--entrypoint", "/usr/sbin/tcpdump", CAP_IMAGE, "-r", "/c.pcap", "-nn"],
        text=True, capture_output=True)
    frames = [l for l in counted.stdout.splitlines() if l.strip()]
    print("\ncaptured %d packet(s) -> %s" % (len(frames), args.out))
    if not frames:
        print("zero packets; not evidence", file=sys.stderr)
        return 2

    # The report will quote the subject_token line, so check it is in the file
    # rather than assuming it. A report whose payload is not in its own capture
    # is broken, and that has happened here before.
    ascii_view = subprocess.run(
        ["docker", "run", "--rm", "-v", "%s:/c.pcap:ro" % os.path.abspath(args.out),
         "--entrypoint", "/usr/sbin/tcpdump", CAP_IMAGE, "-r", "/c.pcap", "-nn", "-A"],
        text=True, capture_output=True).stdout
    needles = (("FILE-READ-CANARY", "vertex_ai_credentials") if args.probe == "file"
               else ("EXEC-PROOF", "vertex_ai_credentials"))
    for needle in needles:
        if needle not in ascii_view:
            print("%r is not in the capture; the report must not quote it"
                  % needle, file=sys.stderr)
            return 2
    print("both halves present: the credential on 4000 and its result on 9100")
    return 0


if __name__ == "__main__":
    sys.exit(main())
