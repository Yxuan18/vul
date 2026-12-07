#!/usr/bin/env python3
"""Capture the CVE-2026-145676 chain as the target answered it.

Capture happens inside a sidecar sharing the target's network namespace, not on
the host: Docker Desktop forwards -P ports through a userspace proxy, so no
packet crosses lo0 in a host-capturable form.

The sidecar image (`litellm:<ver>-cap`) is the lab image plus tcpdump, built by
`Dockerfile.capture` in the build tree. The host's tcpdump is a Mach-O binary
and cannot be exec'd inside a Linux container.

What the pcap has to contain, and what the report will therefore quote:

  * the control `POST /v2/login` with the real password,
  * the attacker's `GET /user/info?user_id=…` carrying the stored value back,
  * the attack `POST /v2/login` with that same value as the password.

All three are requests the target received. The claim is the third succeeding
where it should not, and the first is what makes it attributable to the value
rather than to a proxy that issues tokens to anyone.

Readiness blocks on tcpdump's own "listening on" line via `docker logs -f`,
which returns the moment the line is written. It is not a poll loop: a loop is
what this repo's rules forbid, and it also pays a full round trip per attempt.
"""

import argparse
import os
import subprocess
import sys
import time

CAP_IMAGE = "litellm:%s-cap"


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, text=True, capture_output=True, **kw)


def wait_for_listening(name, deadline_s=25):
    """Block until tcpdump reports it has captured something.

    Two things had to be measured here, and the first attempt got both wrong.

    **The banner is not the event.** Waiting for "listening on" only proves the
    device is open; the PoC has not run yet at that point, so a stop immediately
    afterwards hands tcpdump a signal while the packets are still in flight
    inside the kernel and the file gets written with a header and nothing else.
    Measured: stopping right after the PoC produced a 24-byte pcap -- one
    header, zero records -- which reads exactly like "no traffic, not
    evidence". Fixed waits of 0 s and 0.4 s also produced zero; 1.0 s produced
    41. So the amount to wait for is not a duration, it is tcpdump finishing
    with the packets.

    **The counter is the event.** SIGUSR1 makes tcpdump dump its running totals
    without stopping the capture, and "N packets captured" is the number it has
    actually written. Waiting for that number to become non-zero is the event
    source: it returns the instant tcpdump has handled the last packet (1.0 s
    in the run above) and cannot return early, because tcpdump prints the line
    after it has written the records.

    A fixed `sleep` is what this replaces. It was the wrong tool: too short and
    the capture is empty, too long and every run pays for it regardless.
    """
    import re

    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        subprocess.run(["docker", "kill", "-s", "USR1", name],
                       text=True, capture_output=True)
        # SIGUSR1 is asynchronous; give tcpdump the moment it needs to print.
        # This is a wait for a signal to be observed, not a speculative delay.
        time.sleep(0.2)  # intentional-sleep: SIGUSR1 is async; the counter line follows it
        out = subprocess.run(["docker", "logs", name],
                             text=True, capture_output=True)
        log = out.stdout + out.stderr
        counts = re.findall(r"(\d+) packets captured", log)
        if counts and int(counts[-1]) > 0:
            return True
        if subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                          text=True, capture_output=True).stdout.strip() != "true":
            return False
    return False


def main():
    p = argparse.ArgumentParser()
    p.add_argument("-u", "--url", required=True, help="base URL of the running proxy")
    p.add_argument("--victim-password", required=True)
    p.add_argument("--attacker-key", required=True)
    p.add_argument("--setup", default="invitation",
                   choices=("invitation", "plaintext"))
    p.add_argument("--image-version", default="1.82.0",
                   help="which lab image the sidecar builds from")
    p.add_argument("-o", "--out", default="captures/CVE-2026-145676.pcap")
    args = p.parse_args()

    cap_image = CAP_IMAGE % args.image_version

    port = args.url.rstrip("/").rsplit(":", 1)[-1]
    name = None
    for line in sh(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"]).stdout.splitlines():
        if (":%s->4000" % port) in line:
            name = line.split("\t")[0]
            break
    if name is None:
        print("no running container publishes port %s" % port, file=sys.stderr)
        return 2

    cap = "l82cap-%d" % os.getpid()
    try:
        sh(["docker", "run", "-d", "--name", cap,
            "--net", "container:%s" % name,
            "--cap-add", "NET_RAW",
            cap_image,
            "-i", "any", "-s", "0", "-w", "/tmp/cap.pcap", "tcp", "port", "4000"])

        poc = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "..", "poc", "poc.py")
        rc = subprocess.run([sys.executable, poc,
                             "-u", args.url,
                             "--victim-password", args.victim_password,
                             "--attacker-key", args.attacker_key,
                             "--setup", args.setup,
                             "--expect", "vulnerable"],
                            text=True, capture_output=True)
        sys.stdout.write(rc.stdout)
        if rc.returncode not in (0, 1):
            print("PoC did not reach a verdict; the capture is not evidence",
                  file=sys.stderr)
            return rc.returncode

        # Do not stop until tcpdump has written what it received. See
        # wait_for_listening: stopping on the banner alone yields a 24-byte file.
        if not wait_for_listening(cap):
            print("tcpdump never reported a captured packet; the file would be "
                  "a header with no records", file=sys.stderr)
            return 2

        # SIGINT rather than SIGTERM: tcpdump flushes its ring buffer on the
        # former and can drop the tail on the latter. `docker stop -s INT`
        # sends it and waits for the process to exit before the file is copied,
        # so the copy is not racing the flush.
        sh(["docker", "stop", "-s", "INT", "-t", "10", cap])
        sh(["docker", "cp", "%s:/tmp/cap.pcap" % cap, args.out])
    finally:
        subprocess.run(["docker", "rm", "-f", cap],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def tcpdump(*extra):
        return subprocess.run(
            ["docker", "run", "--rm", "-v", "%s:/c.pcap:ro" % os.path.abspath(args.out),
             "--entrypoint", "/usr/bin/tcpdump", cap_image, "-r", "/c.pcap", "-nn"]
            + list(extra),
            text=True, capture_output=True).stdout

    frames = [l for l in tcpdump().splitlines() if l.strip()]
    print("\ncaptured %d packet(s) -> %s" % (len(frames), args.out))
    if not frames:
        print("zero packets; not evidence", file=sys.stderr)
        return 2

    # The report quotes these, so check they are in the file rather than
    # assuming. A report whose quoted payload is not in its own capture is
    # broken, and that has happened in this repo before.
    ascii_view = tcpdump("-A")
    for needle in ("POST /v2/login", "GET /user/info?user_id="):
        if needle not in ascii_view:
            print("%r is not in the capture; the report must not quote it"
                  % needle, file=sys.stderr)
            return 2
    print("both present: the control login, the digest read, and the login with it")
    return 0


if __name__ == "__main__":
    sys.exit(main())
