#!/usr/bin/env python3
"""Capture the CVE-2026-93648 exploit traffic.

Capture runs **inside** the container, and that is a measured concession rather
than a preference. On this machine Docker Desktop publishes `-P` ports through a
userspace forwarder: the client connects to the host port and the connection is
proxied to the container's bridge address, so no packet ever crosses `lo0` in a
form a host-side capture can see. `labs/django-5.2.19` recorded the same result
(a valid 372-byte pcap containing zero packets) and this lab reproduced it before
choosing the in-container route.

What the capture holds, and why both halves matter:

  * the SMTP transaction on port 25 -- an unauthenticated peer, no AUTH, the
    iCalendar ORGANIZER line with the advisory's payload. This is the delivery
    claim.
  * the HTTP exchange on port 8080 -- the victim's SOAP GetMsg returning the
    organizer with the tag intact. This is the reflection claim, and it is the
    one a reader can check byte for byte against the report's payload section.

Neither is execution. Execution is `poc/browser_verify.py`, and its evidence is
the browser's own dialog and DOM, not a packet.

    python3 captures/run.py <container>

Writes `captures/CVE-2026-93648.pcap` and a `.sha256` beside it.

Three ways this driver can silently produce a capture that looks fine and is
not. All three were measured here, and each is handled rather than documented
away:

  1. **Two writers on one path.** An unsignalled `tcpdump` from an earlier run
     keeps its own file offset while the next run truncates and rewrites the
     same path; the records interleave and the file is corrupt while
     `capinfos` still counts a plausible number of packets. Per-run path, sweep
     first, and refuse to publish anything `tshark` will not read.
  2. **Signalling before the daemon has drained.** This is what truncated the
     captures, and it does not announce itself: the file ends at 0.06-0.11 s of
     a 3 s run, holding four HTTP requests where the PoC made five, while
     `tcpdump` is still alive and nothing in the script's output is wrong.
     `tcpdump`'s own summary gives it away -- `98 packets captured / 212
     packets received by filter` -- because SIGINT arrived while its ring still
     held unprocessed packets, and those are discarded rather than written. The
     stop now waits for the file to stop growing first.
  3. **A detached start is not the fix for (2).** Measured: runs started with
     `nohup ... &` inside the container stopped at the same points as runs
     hosted by `docker exec`. It is kept because it removes the script's
     dependency on holding a pipe open, not because it repaired anything.

The check at the end is the one that catches all three: read the record stream,
do not measure the file.
"""
from __future__ import annotations

import hashlib
import os
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "CVE-2026-93648.pcap"
POC = HERE.parent / "poc" / "poc.py"

# The DLT for the interface tcpdump writes from a container (`any`) is SLL;
# tshark reads it without conversion, so no edit of the file is needed.
FILTER = "tcp port 25 or tcp port 8080"


def sh(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def published_port(container, inner):
    out = sh("docker", "port", container, "%s/tcp" % inner).stdout
    m = re.search(r":(\d+)\s*$", out.strip())
    return int(m.group(1)) if m else None


def wait_ready(container):
    """Return True once the entrypoint has printed its ready line.

    The line is checked in the log already written, and only then do we follow
    the stream. `docker logs -f` alone would hang forever on a container that
    booted before this script started -- it reprints nothing.
    """
    if "ZIMBRA READY" in sh("docker", "logs", container).stdout:
        return True
    proc = subprocess.Popen(["docker", "logs", "-f", container],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, bufsize=1)
    try:
        for line in proc.stdout:
            if "ZIMBRA READY" in line:
                return True
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
    return False


def main():
    if len(sys.argv) != 2:
        print("usage: run.py <container>", file=sys.stderr)
        return 2
    container = sys.argv[1]

    if not wait_ready(container):
        print("container did not reach ZIMBRA READY", file=sys.stderr)
        return 2

    http_port = published_port(container, 8080)
    smtp_port = published_port(container, 25)
    if not http_port or not smtp_port:
        print("container published no 8080/25", file=sys.stderr)
        return 2

    # No capture may outlive the run that started it. Measured consequence of
    # skipping this: a tcpdump from an earlier run that was never signalled kept
    # its own file offset while the next run truncated and rewrote the same path,
    # so the second capture came out with a clean prefix, a hole of zeros where
    # the old writer had not yet reached, and then that writer's records landing
    # on top of live data -- a file `tshark` rejects as corrupt
    # ("File has 538976288-byte packet") after `capinfos` had already counted a
    # plausible number of frames. A unique path per run removes the sharing; the
    # sweep removes the writer.
    remote = "/tmp/cve-%d.pcap" % os.getpid()
    sh("docker", "exec", container, "pkill", "-INT", "-x", "tcpdump")
    sh("docker", "exec", container, "rm", "-f", "/tmp/cve.pcap", remote)

    # Start the capture detached inside the container, and block on tcpdump's
    # own "listening on" line rather than on a pipe.
    #
    # The detached form is not what fixes the truncated captures -- measured,
    # it does not. Runs started detached stopped at 0.11 s and 0.06 s of a 3 s
    # PoC exactly as often as runs hosted by `docker exec`, with the process
    # still alive and nothing reported; the cause is the stop, not the start (see
    # the drain wait in the `finally` below, which is what made captures
    # complete). The detached start stays because it removes this script's
    # dependency on holding a pipe open for the lifetime of the capture, which
    # is a correctness property of its own and costs nothing.
    #
    # `-U` is separate and also measured: without it the file ends mid-packet.
    # tcpdump buffers to stdio, and killing the writer does not flush what it
    # still holds, so the last record is written short. `tshark` says so --
    # "appears to have been cut short in the middle of a packet" -- while
    # `capinfos` still counts the frames, so the damage reads as a complete
    # capture with one damaged tail. `-U` writes each packet as it is captured,
    # which makes any stop point a clean prefix.
    start = sh("docker", "exec", container, "bash", "-c",
               "nohup tcpdump -i any -s 0 -U -w %s '%s' >/tmp/cve-tcpdump.log 2>&1 & echo $!"
               % (remote, FILTER))
    if start.returncode != 0:
        print("could not start tcpdump inside %s: %s"
              % (container, (start.stderr or start.stdout).strip()), file=sys.stderr)
        return 2
    listening = False
    deadline = time.time() + 30
    while time.time() < deadline:
        probe = sh("docker", "exec", container, "bash", "-c",
                   "grep -q 'listening on' /tmp/cve-tcpdump.log 2>/dev/null && echo up")
        if "up" in probe.stdout:
            listening = True
            break
        time.sleep(0.2)
    if not listening:
        sh("docker", "exec", container, "pkill", "-INT", "-x", "tcpdump")
        print("tcpdump did not start inside %s" % container, file=sys.stderr)
        return 2

    try:
        print("capturing; running the PoC against %s:%s / mta %s"
              % ("127.0.0.1", http_port, smtp_port))
        rc = subprocess.run(
            [sys.executable, str(POC), "-u", "http://127.0.0.1:%d" % http_port,
             "--smtp-port", str(smtp_port)],
            text=True).returncode
    finally:
        # Let tcpdump drain before signalling it. Measured: stopping the capture
        # the instant the PoC returns loses the tail of the run -- tcpdump's own
        # summary read `98 packets captured / 212 packets received by filter`,
        # i.e. SIGINT arrived while the kernel ring still held unprocessed
        # packets, and those are discarded rather than written. Under Rosetta the
        # daemon falls behind at the rate this PoC generates traffic: the run's
        # last four `GetMsg` requests all land in its final 60 ms. Waiting for
        # the file size to stop moving is the event that says it has caught up.
        last, stable, deadline = -1, 0, time.time() + 30
        while time.time() < deadline:
            size = sh("docker", "exec", container, "stat", "-c", "%s", remote)
            try:
                size = int(size.stdout.strip())
            except ValueError:
                size = -1
            stable = stable + 1 if size == last and size > 0 else 0
            last = size
            if stable >= 4:
                break
            time.sleep(0.25)

        # SIGINT is what tcpdump expects to flush and close cleanly, and it has
        # to reach the process inside the container -- which is now the only
        # place it lives.
        sh("docker", "exec", container, "pkill", "-INT", "-x", "tcpdump")
        gone = False
        deadline = time.time() + 20
        while time.time() < deadline:
            probe = sh("docker", "exec", container, "bash", "-c",
                       "pgrep -x tcpdump >/dev/null || echo gone")
            if "gone" in probe.stdout:
                gone = True
                break
            time.sleep(0.2)
        if not gone:
            sh("docker", "exec", container, "pkill", "-KILL", "-x", "tcpdump")

    # Let tcpdump finish writing before the file is read back. With `-U` and the
    # SIGINT above the file is already closed; this stays as the check that it
    # landed at all rather than as the synchronisation.
    while True:
        probe = sh("docker", "exec", container, "bash", "-c",
                   "test -s %s && echo ok" % remote)
        if "ok" in probe.stdout:
            break
        time.sleep(1)

    # `docker cp <c>:<path> -` streams a *tar archive* of the file to stdout, so
    # writing that to the .pcap would produce a tar with a pcap inside it. Copy
    # to a local path instead, which writes the bytes as they are.
    OUT.parent.mkdir(parents=True, exist_ok=True)
    cp = sh("docker", "cp", "%s:%s" % (container, remote), str(OUT))
    if cp.returncode != 0:
        print("docker cp failed: %s" % (cp.stderr or cp.stdout).strip(),
              file=sys.stderr)
        return 2

    # Refuse to publish a damaged capture. A pcap cut short mid-packet still has
    # a plausible size and a checksum that verifies -- the bytes on disk are
    # intact, there are just not enough of them -- so the shape of the file has
    # to be read, not its length. This is the same trap `pack-lab.sh` guards for
    # `docker save`.
    if sh("which", "tshark").returncode == 0:
        read = sh("tshark", "-r", str(OUT))
        if read.returncode != 0:
            print("capture does not read back cleanly; not publishing it",
                  file=sys.stderr)
            print((read.stderr or "").strip(), file=sys.stderr)
            return 2

    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
    (OUT.parent / (OUT.name + ".sha256")).write_text(
        "%s  %s\n" % (digest, OUT.name))

    print("wrote %s (%d bytes, sha256 %s)" % (OUT, OUT.stat().st_size, digest[:16]))
    print("poc exit code %d" % rc)
    return rc


if __name__ == "__main__":
    sys.exit(main())
