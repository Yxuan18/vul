"""Shared plumbing for the nine PoCs in this directory.

Nothing in here knows about any CVE. It carries the three things every PoC in this
lab has to do identically, so that the nine scripts cannot drift apart on them:

  * find the target. The host port is never a constant: it comes from
    `docker port <container> 8080/tcp`, or from TARGET when the lab runs elsewhere.
    `--start` runs the image with exactly the launch contract, `docker run -itdP`.

  * wait for readiness. First boot of a JVM webapp is 20-40 s. We block on the
    container's own "Server startup in" line -- `docker logs -f C | grep -m1` returns
    the instant Tomcat prints it and does no polling at all.

    Why not the HEALTHCHECK event: `docker events --filter event=health_status` only
    streams events emitted AFTER the listener attaches. There is a window between
    `docker run` returning and the event stream opening, and a container that boots
    inside that window emits its healthy event into the void -- the caller then blocks
    until its deadline on a condition that already holds. That race cost a whole PoC
    run here. `docker logs -f` replays the container's log from the start, so a line
    already printed is still delivered and cannot be missed. Measured both ways in
    report/CVE-2026-133636.md.

    The log line is also the more honest criterion. The HEALTHCHECK opens a TCP
    connection and reads the status line, which proves the listener is up; it does not
    prove the WAR deployed. `Server startup in` is printed after the context is
    available, so it is the event that actually corresponds to "the app answers".

  * report. One line per request, one verdict, exit 0 only on a match.

`--expect 7.4.0|7.5.0` selects which build's behaviour is required.
"""

from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONTEXT = "/batch"
CONTAINER_PORT = 8080

IMAGES = {
    "7.4.0": "struts:7.4.0",
    "7.5.0": "struts:7.5.0",
}

# Readiness: Tomcat answers the context root only after the WAR is deployed. The
# HEALTHCHECK in the Dockerfile opens a TCP connection, which proves the listener is
# up but not that the webapp is deployed. Both are needed, so this follows the health
# event with a single GET of the app root -- one request, not a poll loop.
READY_DEADLINE = 180.0


class LabError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Port discovery
# --------------------------------------------------------------------------- #
def docker_port(container: str, port: int = CONTAINER_PORT) -> str:
    """Ask Docker which host address:port is published for a container port."""
    out = subprocess.run(
        ["docker", "port", container, f"{port}/tcp"],
        capture_output=True, text=True, timeout=30,
    )
    if out.returncode != 0:
        raise LabError(f"docker port {container} {port}/tcp failed: {out.stderr.strip()}")
    candidates = [line.strip() for line in out.stdout.splitlines() if line.strip()]
    if not candidates:
        raise LabError(f"docker port {container} {port}/tcp returned nothing "
                       f"(is {port} EXPOSEd in the image?)")
    v4 = [c for c in candidates if re.match(r"^\d+\.\d+\.\d+\.\d+:\d+$", c)]
    chosen = v4[0] if v4 else candidates[0]
    host, _, hport = chosen.rpartition(":")
    host = host.strip("[]") or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    return f"{host}:{hport}"


def start_container(image: str) -> str:
    """docker run -itdP <image> -- exactly the launch contract, nothing added."""
    out = subprocess.run(
        ["docker", "run", "-itdP", image],
        capture_output=True, text=True, timeout=300,
    )
    if out.returncode != 0:
        raise LabError(f"docker run -itdP {image} failed: {out.stderr.strip()}")
    lines = [l.strip() for l in out.stdout.splitlines() if l.strip()]
    if not lines:
        raise LabError("docker run produced no container id")
    return lines[-1]


# --------------------------------------------------------------------------- #
# Readiness -- event driven, never a poll loop
# --------------------------------------------------------------------------- #
def _readline_with_deadline(proc: subprocess.Popen, seconds: float):
    """readline() on a pipe with a deadline, via select on the fd (no busy loop)."""
    import select
    ready, _, _ = select.select([proc.stdout], [], [], seconds)
    if not ready:
        return None
    line = proc.stdout.readline()
    return line.strip() if line else None


def _tail_logs(container: str, lines: int = 25) -> str:
    out = subprocess.run(["docker", "logs", "--tail", str(lines), container],
                         capture_output=True, text=True, timeout=30)
    return (out.stdout or "") + (out.stderr or "")


READY_LINE = "Server startup in"
DEPLOY_FAILED = "Deployment of web application archive"


def wait_webapp(container: str, timeout: float = 120.0) -> None:
    """Block until Tomcat logs that it finished starting, or that the WAR failed.

    Tomcat prints `Server startup in [N] ms` once, after the context is available.
    `docker logs -f` replays the log from the container's first line, so this cannot
    miss a line printed before the pipe opened, and `grep -m1` exits on the first
    match. No polling, no fixed delay.

    A WAR that fails to deploy prints `Deployment of web application archive ... has
    finished` only on success; on failure Tomcat logs the error and no startup line,
    so the second grep is what turns that into a diagnosis instead of a timeout.
    """
    pattern = f"{READY_LINE}|{DEPLOY_FAILED}.*[Ff]ailed|SEVERE.*[Dd]eploy"
    proc = subprocess.Popen(
        f"exec docker logs -f {shlex.quote(container)} 2>&1 | grep -m1 -E {shlex.quote(pattern)}",
        shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    try:
        line = _readline_with_deadline(proc, timeout)
        if line is None:
            raise LabError(
                f"{container} never logged {READY_LINE!r} within {timeout:.0f}s; "
                f"last log lines:\n{_tail_logs(container)}")
        if READY_LINE not in line:
            raise LabError(
                f"{container} did not deploy the WAR cleanly -- first problem line:\n"
                f"  {line}\nlast log lines:\n{_tail_logs(container)}")
    finally:
        proc.kill()
        proc.wait(timeout=10)


# --------------------------------------------------------------------------- #
# Request / result plumbing
# --------------------------------------------------------------------------- #
class Response:
    """The small part of a requests.Response these PoCs actually use.

    Standard library only, on purpose: `requests` is not present on a clean macOS /
    Debian Python and installing it needs --break-system-packages, so a PoC that
    imports it does not run on the reviewer's host. urllib covers this lab's needs
    (GET/POST form bodies, raw bytes, no redirect following).
    """

    def __init__(self, status_code: int, headers: dict, body: bytes):
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.text = body.decode("utf-8", "replace")

    def __repr__(self) -> str:
        return f"<Response {self.status_code} {len(self.body)}B>"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):        # a redirect is a result, not a detour
        return None


class _NoProxy(urllib.request.ProxyHandler):
    """Never use a proxy, whatever the environment says.

    urllib reads proxy settings from the environment and from the host's system
    configuration. On a host with a local HTTP proxy -- this lab was developed on one
    with 127.0.0.1:7897 -- every request to the lab silently goes through it instead of
    to the container. The requests still come back 200, so nothing looks wrong from the
    PoC's side; what breaks is the evidence. The proxy terminates the connection, so the
    host loopback capture contains none of the lab's traffic, and the headers a CVE like
    S2-080 turns on are whatever the proxy chose to forward, not what the PoC sent.

    An empty ProxyHandler disables proxying for all schemes. This is set in one place so
    a new PoC cannot accidentally reintroduce it.
    """

    def __init__(self):
        super().__init__({})


def build_opener(*handlers):
    """An opener with proxying off. Use this, not urllib's, for anything aimed at the lab."""
    return urllib.request.build_opener(_NoProxy(), *handlers)


_OPENER = build_opener(_NoRedirect)


def request(base: str, method: str, path: str, *, params=None, data=None,
            headers=None, timeout: float = 60, opener=None, **_ignored) -> Response:
    """Send one request to the lab. GET takes `params`, POST takes a form `data` dict.

    `opener` carries a cookie jar for the CVEs that need a session (S2-082 does: the
    defect is a session token being overwritten). The default opener keeps no cookies,
    which is what the stateless PoCs want.
    """
    url = f"{base}{CONTEXT}{path}"
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method.upper())
    if body is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with (opener or _OPENER).open(req, timeout=timeout) as fh:
            return Response(fh.status, dict(fh.headers), fh.read())
    except urllib.error.HTTPError as exc:        # 4xx/5xx are observations, not failures
        return Response(exc.code, dict(exc.headers or {}), exc.read())


def request_streaming(base: str, path: str, *, params=None, max_bytes: int,
                      timeout: float = 120) -> tuple[int, bytes, bool]:
    """One GET, reading at most `max_bytes` of the body.

    Exists for the amplification CVEs: the vulnerable response is the denial of service, so
    the evidence collector must not buffer it. Returns (status, bytes_read, truncated).
    """
    url = f"{base}{CONTEXT}{path}"
    if params:
        url = f"{url}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, method="GET")
    try:
        fh = _OPENER.open(req, timeout=timeout)
        status = fh.status
    except urllib.error.HTTPError as exc:
        fh = exc
        status = exc.code
    buf = bytearray()
    truncated = False
    with fh:
        while True:
            chunk = fh.read(8192)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) >= max_bytes:
                truncated = True
                break
    return status, bytes(buf), truncated


def field(body: str, key: str) -> str:
    m = re.search(rf"^{re.escape(key)}=(.*)$", body, re.M)
    return m.group(1).strip() if m else ""


class Run:
    """Collects rows, prints a table, owns the exit code."""

    def __init__(self, cve: str, expect: str, image: str, base: str, source: str):
        self.cve = cve
        self.expect = expect
        self.image = image
        self.base = base
        self.source = source
        self.rows: list[dict] = []

    def add(self, name: str, ok: bool, observed: str, expected: str, **extra) -> bool:
        # `ok` must be a real bool. Passing the observed *string* here (which a caller
        # can do by getting the argument order wrong) makes every row truthy and turns
        # the whole run into a pass, including its cross-build negative controls. That
        # happened once in this lab and silently invalidated a matrix, so it is now an
        # error rather than a footnote.
        if not isinstance(ok, bool):
            raise TypeError(
                f"{name}: ok must be a bool, got {type(ok).__name__} {ok!r}; "
                f"add(name, ok, observed, expected)")
        row = {"request": name, "observed": observed, "expected": expected,
               "ok": ok, **extra}
        self.rows.append(row)
        flag = "OK" if ok else "MISMATCH"
        print(f"  {name:<34}{observed:<28}{expected:<28}{flag}", flush=True)
        return ok

    def finish(self, headline_ok: bool, headline: str, json_path: str | None = None) -> int:
        ok = headline_ok and all(r["ok"] for r in self.rows)
        print()
        print(f"CVE            : {self.cve}")
        print(f"image          : {self.image}")
        print(f"target         : {self.base}{CONTEXT}/  ({self.source})")
        print(f"expected build : {self.expect}")
        print(f"HEADLINE       : {'CONFIRMED' if ok else 'NOT CONFIRMED'} -- {headline}")
        if json_path:
            with open(json_path, "w", encoding="utf-8") as fh:
                json.dump({"cve": self.cve, "image": self.image, "target": self.base,
                           "expect": self.expect, "headline": headline,
                           "confirmed": ok, "rows": self.rows}, fh, indent=2)
            print(f"raw results    : {json_path}")
        return 0 if ok else 1


def common_args(parser, cve: str) -> None:
    parser.add_argument("--expect", choices=sorted(IMAGES), default="7.4.0",
                        help="which build is under test (default 7.4.0)")
    parser.add_argument("--image", help="override the image reference")
    parser.add_argument("--json", metavar="PATH", help="also write raw results as JSON")
    parser.add_argument("--keep", action="store_true",
                        help="leave the container running (default: it is left running "
                             "only when the PoC started it and failed)")
    parser.description = f"{cve} -- live differential against the struts batch lab"


def resolve_target(args):
    """Return (base, source, container_id_or_None)."""
    import os
    target = os.environ.get("TARGET")
    if target:
        return f"http://{target}", f"TARGET environment variable ({target})", None
    image = args.image or IMAGES[args.expect]
    container = start_container(image)
    hostport = docker_port(container)
    return (f"http://{hostport}",
            f"docker port {container[:12]} {CONTAINER_PORT}/tcp -> {hostport}",
            container)


def boot(args, cve: str):
    """Everything a PoC needs before its first request: target, readiness, Run."""
    base, source, container = resolve_target(args)
    image = args.image or IMAGES[args.expect]
    try:
        if container:
            wait_webapp(container)
        # TARGET points at an already-running lab: its readiness is the caller's
        # problem, and there is no container to attach an event source to.
    except LabError:
        if container:
            sys.stderr.write(f"container kept for inspection: {container}\n")
        raise
    return Run(cve, args.expect, image, base, source), container
