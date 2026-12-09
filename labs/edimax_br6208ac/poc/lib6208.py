#!/usr/bin/env python3
"""Shared helpers for the BR-6208AC (v1.32) PoCs.

Everything here exists because a naive check produces false results on this
firmware. Each gotcha below was hit for real during this work:

  * The error page is also HTTP 200. Page size is not a verdict; the firmware's
    own <ERR_MSG> page and a successful 96-byte redirect both look "fine".
  * /index.asp answers 401 on this build, so probing it for liveness reports a
    healthy daemon as dead.
  * br0 must exist AND carry an address. The port-forward / QoS / virtual
    server validators ioctl(SIOCGIFADDR,"br0") and treat every address as
    out-of-subnet when the interface is missing or has no inet addr.
  * chroot /tmp is a symlink to /var, so a file the PoC creates at /tmp/x is
    /fw/var/x seen from the container's root.
  * showText(OK) is the dismiss button on EVERY error page and is not an error
    name; collecting it makes a refusal test pass on an accepted request.
"""
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

LAN_IF = "br0"
LAN_ADDR = "192.168.2.1"
LAN_MASK = "255.255.255.0"

XSS = "<img src=x onerror=alert(1)>"


class NoProxy(urllib.request.ProxyHandler):
    def __init__(self):
        super().__init__({})

OPENER = urllib.request.build_opener(NoProxy)


# ------------------------------------------------------------------ docker
def _exec(container, cmd, timeout=60):
    r = subprocess.run(["docker", "exec", container, "sh", "-c", cmd],
                       capture_output=True, text=True, timeout=timeout)
    return (r.stdout or "") + (r.stderr or "")


def exists(container, hostpath):
    """Does a path exist inside the container? Accepts the host-side spelling so
    /tmp/x can be tested as /fw/var/x without the caller juggling both."""
    p = hostpath.replace("/tmp/", "/fw/var/", 1) if hostpath.startswith("/tmp/") \
        else hostpath
    return "No such file" not in _exec(container, "ls %s 2>&1" % p)


def rm(container, hostpath):
    p = hostpath.replace("/tmp/", "/fw/var/", 1) if hostpath.startswith("/tmp/") \
        else hostpath
    _exec(container, "rm -f %s" % p)


def prepare(container):
    """Create br0 with an address so the IP validators can pass.

    Returns (lan_ok, detail). Idempotent. A dummy link WITHOUT an address is not
    enough -- measured: with the link but no inet addr the handlers still
    answer aspformQoSInvIpStart.
    """
    _exec(container,
          "busybox ip link add %s type dummy 2>/dev/null; "
          "busybox ip addr add %s/24 dev %s 2>/dev/null; "
          "busybox ip link set %s up 2>/dev/null"
          % (LAN_IF, LAN_ADDR, LAN_IF, LAN_IF))
    out = _exec(container, "busybox ip addr show %s 2>/dev/null | grep 'inet '" % LAN_IF)
    return (LAN_ADDR in out), (out or "").strip().splitlines()[:1]


def segv_count(container, log="/var/log/br6208-boot.log"):
    r = _exec(container,
              'grep -ac "caught SIGSEGV" %s 2>/dev/null || echo 0' % log)
    v = (r or "0").strip().splitlines()
    return int(v[-1]) if v and v[-1].isdigit() else 0


# ------------------------------------------------------------------ http
def post(target, path, fields, timeout=25):
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request("http://%s%s" % (target, path), data=data,
                                 method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with OPENER.open(req, timeout=timeout) as f:
            return f.status, f.read().decode("latin1", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.read() or b"").decode("latin1", "replace")
    except Exception:                                        # noqa: BLE001
        return 0, ""


def get(target, path, timeout=25):
    try:
        with OPENER.open("http://%s%s" % (target, path), timeout=timeout) as f:
            return f.status, f.read().decode("latin1", "replace")
    except urllib.error.HTTPError as e:
        return e.code, (e.read() or b"").decode("latin1", "replace")
    except Exception:                                        # noqa: BLE001
        return 0, ""


def alive(target, page="/inter_dnsproxy.asp", tries=3):
    for _ in range(tries):
        st, _ = get(target, page, timeout=6)
        if st == 200:
            return True
        time.sleep(1)
    return False


def errmsg(html):
    """The firmware's error token, or None.

    showText(OK) is on every error page as the dismiss button; it is not an
    error name and must not be collected.
    """
    if "ERR_MSG" not in html:
        return None
    names = [n for n in re.findall(r"showText\((\w+)\)", html) if n != "OK"]
    return ",".join(names) or "unknown"


def in_td(html, needle, win=80):
    """Is `needle` emitted as text inside a table cell rather than as a quoted
    attribute value?"""
    i = html.find(needle)
    if i < 0:
        return False
    head = html[max(0, i - win):i]
    tail = html[i + len(needle):i + len(needle) + 40]
    if re.search(r'(value|title|alt)\s*=\s*["\'][^"\']*$', head):
        return False
    return ">" in head and "</td>" in tail[:20]


def context(html, needle, w=130):
    i = html.find(needle)
    return html[max(0, i - w):i + w].replace("\n", " ") if i >= 0 else ""


# ------------------------------------------------------------------ report
def report(cid, rows, lines, result=None):
    """Print the shared table, the verdict block, and one machine-readable line.

    `result` is the CASE_RESULT word; it defaults to REPRODUCED / NOT_REPRODUCED
    from the row outcomes. It exists because for two of these records the true
    finding is "the record is wrong", and passing every row there means the
    record was refuted, not that the bug was reproduced. Collapsing both into
    "PASS" would let a reader take the wrong conclusion from an honest run.
    """
    print("%-9s %-54s %-28s %s" % ("kind", "check", "observed", "verdict"))
    print("-" * 122)
    for kind, check, obs, ok in rows:
        print("%-9s %-54s %-28s %s"
              % (kind, check, obs[:28], "OK" if ok else "MISMATCH"))
    print()
    ok_all = all(r[3] for r in rows)
    print("REPRO_VERDICT: %s %s" % ("PASS -" if ok_all else "FAIL -", lines[0]))
    for ln in lines[1:]:
        print("               " + ln)
    if result is None:
        result = "REPRODUCED" if ok_all else "NOT_REPRODUCED"
    print()
    print("CASE_RESULT: %s" % result)
    return 0 if ok_all else 1
