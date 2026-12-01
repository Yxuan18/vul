"""Shared plumbing for the four ZoneMinder PoCs in this directory.

Nothing in here knows about any CVE. It carries what every PoC in this lab has to
do identically, so the four scripts cannot drift apart on it:

  * find the target. The host port is never a constant: it comes from
    `docker port <container> 80/tcp`, or from --target when the lab runs
    elsewhere. `--start` runs the image with exactly `docker run -itdP`.

  * wait for readiness. ZoneMinder's first boot initialises MariaDB, loads
    zm_create.sql and seeds the fixture event; measured 4-6 s warm, longer cold.
    We block on the web root answering, which is what the PoCs actually need --
    not on a fixed sleep.

  * report. One row per request, one verdict, exit 0 only on a match.

`--expect 1.38.1|1.38.5` selects which build's behaviour is required. Both images
are built from the same Dockerfile with only `ZM_VERSION` changed, so a
behavioural difference can only come from the ZoneMinder package itself.

Why both builds exist here and not in the trendnet lab: ZoneMinder's packaging
repository keeps every 1.38.x release in its pool, so the fixed build is
installable (`1.38.5+bookworm1`) even though it is not the current release. That
makes a real differential possible, and this lab uses it.

One caveat that belongs up front: 1.38.2 -- the release some advisories name for
CVE-2026-104198 -- was never published for amd64 in that pool (arm64 only) and
has no git tag, so it is not built here. The differential for that CVE is
1.38.1 -> 1.38.5, and the reports say so rather than claiming a 1.38.2 test.
"""

from __future__ import annotations

import http.cookiejar
import json
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

CONTEXT = "/zm"
CONTAINER_PORT = 80

IMAGES = {
    "1.38.1": "yixuan/zoneminder:1.38.1",     # vulnerable
    "1.38.5": "yixuan/zoneminder:1.38.5",     # fixed
}

READY_DEADLINE = 240.0


class LabError(RuntimeError):
    pass


# --------------------------------------------------------------------------- #
# Docker plumbing
# --------------------------------------------------------------------------- #
def docker(*args, timeout=300):
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          timeout=timeout)


def docker_port(container: str, port: int = CONTAINER_PORT) -> str:
    """Ask Docker which host address:port is published for the container port."""
    out = docker("port", container, f"{port}/tcp", timeout=30)
    if out.returncode != 0:
        raise LabError(f"docker port {container} {port}/tcp failed: {out.stderr.strip()}")
    candidates = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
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
    """docker run -itdP <image> -- the launch contract used for every capture here."""
    out = docker("run", "-itdP", image)
    if out.returncode != 0:
        raise LabError(f"docker run -itdP {image} failed: {out.stderr.strip()}")
    ids = [ln.strip() for ln in out.stdout.splitlines() if ln.strip()]
    if not ids:
        raise LabError("docker run produced no container id")
    return ids[-1]


def wait_ready(container: str, timeout: float = READY_DEADLINE) -> None:
    """Block until the ZoneMinder login page answers, or the container dies.

    First boot creates the MariaDB datadir, loads zm_create.sql and seeds the
    fixture event; on a warm host that is ~5 s, cold it is longer. We poll the
    login page rather than sleeping a fixed time, and we surface a dead
    container as a diagnosis instead of a timeout.
    """
    hostport = docker_port(container)
    deadline = time.time() + timeout
    last = "<no attempt>"
    while time.time() < deadline:
        alive = docker("inspect", "-f", "{{.State.Running}}", container, timeout=30)
        if alive.stdout.strip() != "true":
            logs = docker("logs", "--tail", "30", container, timeout=30)
            raise LabError(
                f"{container} is not running; last log lines:\n"
                f"{(logs.stdout or '') + (logs.stderr or '')}")
        try:
            with _OPENER.open(f"http://{hostport}{CONTEXT}/index.php?view=login",
                              timeout=5) as fh:
                if fh.status == 200:
                    return
                last = f"HTTP {fh.status}"
        except urllib.error.HTTPError as exc:
            last = f"HTTP {exc.code}"
        except Exception as exc:                       # noqa: BLE001
            last = f"<{type(exc).__name__}>"
        time.sleep(1.0)
    raise LabError(f"{container} never answered {CONTEXT}/index.php?view=login "
                   f"within {timeout:.0f}s (last: {last})")


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):        # a redirect is a result, not a detour
        return None


class _NoProxy(urllib.request.ProxyHandler):
    """Never use a proxy, whatever the environment says.

    urllib reads proxy settings from the environment. On a host with a local HTTP
    proxy -- this one has 127.0.0.1:7890 -- every request to a published container
    port silently goes through it instead of to the container. The requests still
    come back 200 so nothing looks wrong from the PoC's side, but the host capture
    then contains none of the lab's traffic. An empty ProxyHandler disables
    proxying for all schemes; it is set in one place so a new PoC cannot
    reintroduce the problem.
    """

    def __init__(self):
        super().__init__({})


_OPENER = urllib.request.build_opener(_NoProxy(), _NoRedirect)


class Response:
    """The small part of a requests.Response these PoCs use. Standard library only:
    `requests` is not on a clean Debian/macOS Python and installing it needs
    --break-system-packages, so a PoC that imports it does not run for a reviewer."""

    def __init__(self, status_code, headers, body: bytes):
        self.status_code = status_code
        self.headers = headers
        self.body = body
        self.text = body.decode("utf-8", "replace")

    def __repr__(self):
        return f"<Response {self.status_code} {len(self.body)}B>"


def request(base, method, path, *, params=None, data=None, headers=None,
            timeout=60, opener=None) -> Response:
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
    except urllib.error.HTTPError as exc:            # 4xx/5xx are observations
        return Response(exc.code, dict(exc.headers or {}), exc.read())


def session_opener():
    """An opener with a cookie jar, for the CVEs that need a logged-in session."""
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(_NoProxy(), _NoRedirect,
                                       urllib.request.HTTPCookieProcessor(jar))


def login(base, user="admin", password="admin"):
    """ZoneMinder's login form is not CSRF protected. Returns (ok, detail).

    Success is proven by the console rendering, not by the redirect alone: a
    failed login and a successful one both answer 302 here.
    """
    op = session_opener()
    r = request(base, "POST", "/index.php?view=login",
                data={"action": "login", "username": user, "password": password},
                opener=op)
    console = request(base, "GET", "/index.php?view=console", opener=op)
    ok = (console.status_code == 200 and "ZM - Console" in console.text
          and 'name="password"' not in console.text)
    return ok, op, f"login {r.status_code}, console {console.status_code}"


# --------------------------------------------------------------------------- #
# Result plumbing
# --------------------------------------------------------------------------- #
class Run:
    """Collects rows, prints a table, owns the exit code."""

    def __init__(self, cve, expect, image, base, source):
        self.cve = cve
        self.expect = expect
        self.image = image
        self.base = base
        self.source = source
        self.rows = []

    def add(self, name, ok, observed, expected, **extra):
        # `ok` must be a real bool. Passing the observed string here (easy to do
        # by getting the argument order wrong) makes every row truthy and turns
        # the run into a pass, including its negative controls. That happened
        # once elsewhere in this repository and silently invalidated a matrix,
        # so it is an error rather than a footnote.
        if not isinstance(ok, bool):
            raise TypeError(f"{name}: ok must be a bool, got {type(ok).__name__} "
                            f"{ok!r}; use add(name, ok, observed, expected)")
        self.rows.append({"request": name, "observed": observed,
                          "expected": expected, "ok": ok, **extra})
        print(f"  {name:<44}{observed:<26}{expected:<26}"
              f"{'OK' if ok else 'MISMATCH'}", flush=True)
        return ok

    def finish(self, headline_ok, headline, json_path=None):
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


def token(n=8):
    """A per-run marker so a stale file from an earlier run cannot be mistaken
    for this run's output. Two of the four CVEs here write a file to disk."""
    return secrets.token_hex(n)


def common_args(parser, cve):
    parser.add_argument("--expect", choices=sorted(IMAGES), default="1.38.1",
                        help="which build is under test (default 1.38.1, vulnerable)")
    parser.add_argument("--target", help="http://host:port of a running lab; omit to "
                                         "start the container here")
    parser.add_argument("--image", help="override the image reference")
    parser.add_argument("--container", help="container name, used only to read a file "
                                            "back out with docker exec")
    parser.add_argument("--json", metavar="PATH", help="also write raw results as JSON")
    parser.add_argument("--keep", action="store_true",
                        help="leave a container started by this script running")
    parser.description = f"{cve} -- ZoneMinder differential, 1.38.1 vs 1.38.5"


def resolve_target(args):
    """Return (base, source, container_id_or_None)."""
    if args.target:
        return args.target.rstrip("/"), "caller-supplied target", None
    image = args.image or IMAGES[args.expect]
    container = start_container(image)
    try:
        wait_ready(container)
    except LabError:
        sys.stderr.write(f"container kept for inspection: {container}\n")
        raise
    hostport = docker_port(container)
    short = container[:12]
    return (f"http://{hostport}",
            f"docker port {short} {CONTAINER_PORT}/tcp -> {hostport} "
            f"({image})", container)


def boot(args, cve):
    base, source, container = resolve_target(args)
    image = args.image or IMAGES[args.expect]
    run = Run(cve, args.expect, image, base, source)
    return run, container


def cleanup(run, container, args, code):
    """Leave the container up on failure so it can be inspected; remove it on pass."""
    if not container or args.keep:
        if container:
            print(f"container      : {container}  (docker rm -f {container})")
        return
    if code == 0:
        docker("rm", "-f", container, timeout=120)
    else:
        print(f"container      : {container}  (docker rm -f {container})")
