#!/usr/bin/env python3
"""Shared helpers for the VULN-* PoCs (stdlib only; HTTP proxies disabled).

Protocol contract (repro-verify.sh):
  - last stdout line: REPRO_VERDICT: PASS|FAIL|UNVERIFIED <one-line evidence>
  - exit 0 PASS / 1 FAIL / 4 UNVERIFIED
  - REPRO_NONCE from the environment is attached as X-Repro-Nonce to every
    HTTP request so the capture can be bound to this run.
"""
import base64
import json
import os
import ssl
import sys
import urllib.error
import urllib.request


def nonce():
    return os.environ.get("REPRO_NONCE", "").strip()


def http_request(url, method="GET", headers=None, data=None, timeout=25):
    """Return (status, body_text). Never raises; proxies are disabled."""
    handlers = [urllib.request.ProxyHandler({})]
    if url.startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(
            context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    if isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(url, method=method, data=data)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    n = nonce()
    if n and not any(k.lower() == "x-repro-nonce" for k in (headers or {})):
        req.add_header("X-Repro-Nonce", n)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 - evidence string is returned
        return 0, f"<request failed: {e}>"


def parse_target(target, default_scheme="http"):
    """Parse 'http://host:port' / 'https://host:port' / 'host:port'."""
    if "://" in target:
        scheme, rest = target.split("://", 1)
    else:
        scheme, rest = default_scheme, target
    hostport = rest.split("/", 1)[0]
    host, _, port = hostport.partition(":")
    if not port:
        port = "443" if scheme == "https" else "80"
    return scheme, host, int(port)


def jnap(host, port, action, body=None, creds=None, tls=False, timeout=30):
    """POST a JNAP action. Returns (http_status, parsed_json_or_None, raw_text)."""
    payload = json.dumps(body if body is not None else {}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Jnap-Action": "http://linksys.com/jnap/" + action,
    }
    if creds:
        headers["X-Jnap-Authorization"] = (
            "Basic " + base64.b64encode(creds.encode()).decode())
    scheme = "https" if tls else "http"
    url = f"{scheme}://{host}:{port}/JNAP/"
    st, txt = http_request(url, "POST", headers, payload, timeout=timeout)
    try:
        parsed = json.loads(txt)
    except Exception:  # noqa: BLE001
        parsed = None
    return st, parsed, txt


class Checks:
    """Collect assertions; every check must pass for a PASS verdict."""

    def __init__(self):
        self.items = []

    def add(self, name, ok, evidence=""):
        ok = bool(ok)
        self.items.append({"name": name, "ok": ok, "evidence": str(evidence)[:400]})
        print(("[PASS] " if ok else "[FAIL] ") + name
              + (": " + str(evidence)[:400] if evidence else ""))
        return ok

    @property
    def all_ok(self):
        return bool(self.items) and all(i["ok"] for i in self.items)


def finish(verdict, evidence, code=None):
    verdict = verdict if verdict in ("PASS", "FAIL", "UNVERIFIED") else "UNVERIFIED"
    evidence = str(evidence).replace("\n", " ").strip()
    if verdict == "PASS" and not evidence:
        verdict, evidence = "FAIL", "PASS without evidence"
    print(f"REPRO_VERDICT: {verdict} {evidence}")
    if code is None:
        code = 0 if verdict == "PASS" else (4 if verdict == "UNVERIFIED" else 1)
    sys.exit(code)
