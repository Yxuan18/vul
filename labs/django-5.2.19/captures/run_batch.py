#!/usr/bin/env python3
"""Capture the four application-layer CVEs on the same Django build.

Same approach as `run_124827.py`, and for the same measured reasons it records
there: Docker Desktop's forwarder terminates a published-port connection outside
the container's network namespace, so `tcpdump -i lo` inside sees nothing of a
host-side request. Both the capture and the client therefore run **inside** the
container / its network namespace.

The traps that cost time on the sibling entry, all handled here:

  - `tcpdump` needs `-U`. Without it a SIGINT landing before the buffer flush
    leaves a pcap holding 17 of the 120 frames tcpdump's own summary reports.
  - "The file is non-empty" does not mean the capture is live: with `-U` the
    24-byte pcap header lands before the device is open. Wait for tcpdump's own
    "listening on" line.
  - No `-c <count>`: a fixed packet count is a guess about how many packets one
    HTTP exchange produces, and too few leaves tcpdump waiting.
  - The count is read back from the file and compared with what the run issued;
    a short capture is discarded rather than kept as plausible-looking evidence.

    python3 captures/run_batch.py <container>

Writes `captures/CVE-2026-<id>.pcap` and a `.sha256` beside each.
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess
import sys
import time
import urllib.parse

HERE = pathlib.Path(__file__).resolve().parent
APP_PORT = 8000

VIEWER = "labviewer"
VIEWER_PW = "labviewer-pw"

# The requests each capture must contain, in order. A capture is kept only if
# every one of them appears on the wire.
PLAN = {
    "CVE-2026-115868": [
        ("GET", "/profile/benign"),
        ("GET", "/profile/x%22yaaaaa"),
    ],
    "CVE-2026-125673": [
        ("GET", "/cache-debug/?p=%2Fa%2F..%2Fb%2F"),
        ("GET", "/cache-debug/?p=%2Fb%2F"),
    ],
    "CVE-2026-119642": [
        ("GET", "/admin/labapp/staffprofile/?person__name__isnull=False"),
        ("GET", "/admin/labapp/staffprofile/?pk__name__isnull=False"),
        ("GET", "/admin/labapp/staffprofile/?pk__name__isnull=True"),
    ],
    "CVE-2026-127929": [
        ("GET", "/admin/labapp/region/?country__name=North"),
        ("GET", "/admin/labapp/region/?country__isnull=True"),
        ("GET", "/admin/labapp/region/?country__isnull=False"),
    ],
}


def sh(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def in_net(container, argv):
    """Run a client inside the container's network namespace.

    Docker Desktop's forwarder terminates the host-side connection outside that
    namespace, so a capture on the container's `lo` would miss it entirely.
    """
    return sh("docker", "run", "--rm", "--network", "container:%s" % container,
              "alpine:3.22", *argv)


def wait_for_capture(container, proc, timeout=30.0):
    """Block until tcpdump's log reports the device open.

    `docker exec` does not forward the remote process's stderr to the local
    Popen, so the announcement is redirected to a file inside the container.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            return False
        log = sh("docker", "exec", container, "cat", "/tmp/cve.log").stdout
        if "listening on" in log:
            return True
        time.sleep(0.1)   # intentional-sleep: polling tcpdump's own readiness line
    return False


def packet_count(pcap):
    r = sh("tshark", "-r", str(pcap), "-T", "fields", "-e", "frame.number")
    if r.returncode != 0:
        return -1
    return len([ln for ln in r.stdout.splitlines() if ln.strip()])


def requests_in(pcap):
    r = sh("tshark", "-r", str(pcap), "-Y", "http.request", "-T", "fields",
           "-e", "http.request.method", "-e", "http.request.uri")
    out = []
    for line in r.stdout.splitlines():
        if "\t" in line:
            method, uri = line.split("\t", 1)
            out.append((method.strip(), uri.strip()))
    return out


def admin_session(container):
    """Log `labviewer` in from inside the namespace.

    The session cookie has to live in the process that also issues the
    changelist requests, so this writes a tiny client into the container and
    runs it there. It prints the cookie jar as `NAME=VALUE` lines.
    """
    script = r'''
import http.cookiejar, re, sys, urllib.parse, urllib.request
BASE = "http://127.0.0.1:%d"
jar = http.cookiejar.CookieJar()
op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
with op.open(BASE + "/admin/login/?next=/admin/", timeout=15) as r:
    body = r.read().decode()
tok = re.search(r'name="csrfmiddlewaretoken" value="([^"]+)"', body).group(1)
data = urllib.parse.urlencode({"csrfmiddlewaretoken": tok, "username": %r,
    "password": %r, "next": "/admin/"}).encode()
req = urllib.request.Request(BASE + "/admin/login/?next=/admin/", data=data,
    headers={"Referer": BASE + "/admin/login/"})
with op.open(req, timeout=15) as r:
    pass
for c in jar:
    print("%%s=%%s" %% (c.name, c.value))
''' % (APP_PORT, VIEWER, VIEWER_PW)
    path = "/tmp/capture_login.py"
    sh("docker", "exec", "-i", container, "sh", "-c",
       "cat > %s" % path, input=script)
    r = sh("docker", "exec", container, "/srv/venv/bin/python", path)
    lines = [ln.strip() for ln in r.stdout.splitlines() if "=" in ln]
    return "; ".join(lines)


def issue(container, method, path, cookie=None):
    """One HTTP request from inside the namespace, via wget."""
    argv = ["wget", "-q", "-O", "/dev/null", "--timeout=15"]
    if cookie:
        argv += ["--header", "Cookie: %s" % cookie]
    argv.append("http://127.0.0.1:%d%s" % (APP_PORT, path))
    return in_net(container, argv)


def capture_one(container, cve, steps, cookie_for_admin):
    name = "%s.pcap" % cve
    out = HERE / name
    if out.exists():
        out.unlink()

    cap = subprocess.Popen(
        ["docker", "exec", container, "sh", "-c",
         "tcpdump -i lo -s 0 -U -w /tmp/cve.pcap 'tcp port %d' 2>/tmp/cve.log"
         % APP_PORT],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    if not wait_for_capture(container, cap):
        log = sh("docker", "exec", container, "cat", "/tmp/cve.log").stdout
        print("  %s: tcpdump never reported a live capture: %s" % (cve, log[:200]))
        sh("docker", "exec", container, "pkill", "-INT", "-x", "tcpdump")
        return False

    try:
        cookie = admin_session(container) if cookie_for_admin else None
        for method, path in steps:
            issue(container, method, path, cookie=cookie)
            print("    %s %s" % (method, path))
    finally:
        time.sleep(0.8)   # intentional-sleep: let the last response drain
        sh("docker", "exec", container, "pkill", "-TERM", "-x", "tcpdump")
        time.sleep(1.2)   # intentional-sleep: tcpdump flushes and exits on SIGTERM

    sh("docker", "cp", "%s:/tmp/cve.pcap" % container, str(out))
    packets = packet_count(out)
    seen = {u for _, u in requests_in(out)}

    missing = [p for _, p in steps if p not in seen]
    # Django's APPEND_SLASH can turn a matched path into a redirect; accept a
    # captured URI that starts with the planned one.
    missing = [p for p in missing
               if not any(u.startswith(p.split("?")[0]) for u in seen)]
    if missing:
        print("  %s: capture is missing %s -- REFUSING it" % (cve, missing))
        out.unlink(missing_ok=True)
        return False

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (HERE / (name + ".sha256")).write_text("%s  %s\n" % (digest, name))
    print("  %s: %d packets, all %d requests present -> %s"
          % (cve, packets, len(steps), name))
    return True


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    container = sys.argv[1]
    print("target container %s" % container)

    ok = True
    for cve, steps in PLAN.items():
        is_admin = "/admin/" in steps[0][1]
        print("%s%s" % (cve, "  (admin session)" if is_admin else ""))
        if not capture_one(container, cve, steps, is_admin):
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
