#!/usr/bin/env python3
"""Shared helpers for the CVE PoCs in this project (stdlib only, SigV4 + verdict protocol)."""
import datetime
import hashlib
import hmac
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

ROOT_AK = os.environ.get("MINIO_ROOT_USER", "minioadmin")
ROOT_SK = os.environ.get("MINIO_ROOT_PASSWORD", "minioadmin123")
REGION = os.environ.get("MINIO_SITE_REGION", "us-east-1")


def nonce():
    return os.environ.get("REPRO_NONCE", "").strip()


def http_request(url, method="GET", headers=None, data=None, timeout=20):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, method=method, data=data)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    if nonce() and not any(k.lower() == "x-repro-nonce" for k in (headers or {})):
        req.add_header("X-Repro-Nonce", nonce())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, f"<request failed: {e}>".encode()


def as_text(b):
    return b.decode("utf-8", "replace") if isinstance(b, (bytes, bytearray)) else str(b)


def _sha256hex(b):
    return hashlib.sha256(b).hexdigest()


def _hmac(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _signing_key(secret, date, region, service):
    k = _hmac(("AWS4" + secret).encode("utf-8"), date)
    k = _hmac(k, region)
    k = _hmac(k, service)
    return _hmac(k, "aws4_request")


def _uri_encode(s, encode_slash=True):
    safe = "-_.~" if encode_slash else "-_.~/"
    return urllib.parse.quote(s, safe=safe)


class Client:
    def __init__(self, host, port):
        self.host = host
        self.port = port

    def url(self, path, query=None):
        qs = ("?" + urllib.parse.urlencode(query)) if query else ""
        return f"http://{self.host}:{self.port}{path}{qs}"

    def signed_request(self, method, path, query=None, body=b"", ak=ROOT_AK, sk=ROOT_SK,
                       extra_headers=None, token=None, service="s3"):
        query = query or {}
        now = datetime.datetime.now(datetime.timezone.utc)
        amzdate = now.strftime("%Y%m%dT%H%M%SZ")
        datestamp = now.strftime("%Y%m%d")
        headers = {"host": f"{self.host}:{self.port}", "x-amz-date": amzdate,
                   "x-amz-content-sha256": _sha256hex(body)}
        for k, v in (extra_headers or {}).items():
            headers[k.lower()] = v
        if token:
            headers["x-amz-security-token"] = token
        signed_headers = sorted(headers)
        canon_headers = "".join(f"{k}:{headers[k].strip()}\n" for k in signed_headers)
        canon_query = urllib.parse.urlencode(sorted(query.items())) if query else ""
        canon_request = "\n".join([
            method, _uri_encode(path, encode_slash=False), canon_query, canon_headers,
            ";".join(signed_headers), headers["x-amz-content-sha256"],
        ])
        scope = f"{datestamp}/{REGION}/{service}/aws4_request"
        string_to_sign = "\n".join(["AWS4-HMAC-SHA256", amzdate, scope,
                                    _sha256hex(canon_request.encode())])
        sig = hmac.new(_signing_key(sk, datestamp, REGION, service),
                       string_to_sign.encode(), hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, "
            f"SignedHeaders={';'.join(signed_headers)}, Signature={sig}"
        )
        return http_request(self.url(path, query), method=method, headers=headers,
                            data=body if method in ("PUT", "POST") else None)

    def ensure_bucket(self, bucket):
        st, _ = self.signed_request("PUT", f"/{bucket}")
        return st in (200, 409)

    def put_bucket_policy(self, bucket, policy_obj):
        body = json.dumps(policy_obj).encode()
        return self.signed_request("PUT", f"/{bucket}", query={"policy": ""}, body=body,
                                   extra_headers={"content-type": "application/json"})


class Checks:
    def __init__(self):
        self.items = []

    def add(self, name, ok, evidence=""):
        ok = bool(ok)
        self.items.append({"name": name, "ok": ok, "evidence": str(evidence)[:400]})
        print(("[PASS] " if ok else "[FAIL] ") + name + (": " + str(evidence)[:400] if evidence else ""))
        return ok

    @property
    def all_ok(self):
        return bool(self.items) and all(i["ok"] for i in self.items)


def finish(verdict, evidence, code=None):
    # Small grace delay so the packet capture (dumpcap) flushes the tail packets
    # of this run before repro-verify stops it (otherwise the last requests can
    # stay in dumpcap's buffer and be lost).
    if nonce():
        import time
        time.sleep(1.5)
    verdict = verdict if verdict in ("PASS", "FAIL", "UNVERIFIED") else "UNVERIFIED"
    evidence = str(evidence).replace("\n", " ").strip()
    if verdict == "PASS" and not evidence:
        verdict, evidence = "FAIL", "PASS missing evidence"
    print(f"REPRO_VERDICT: {verdict} {evidence}")
    if code is None:
        code = 0 if verdict == "PASS" else (4 if verdict == "UNVERIFIED" else 1)
    sys.exit(code)


def parse_target(ap):
    args = ap.parse_args()
    host, port = args.target, args.port
    if args.target.startswith("http://") or args.target.startswith("https://"):
        u = urllib.parse.urlparse(args.target)
        host = u.hostname or host
        if u.port:
            port = u.port
    elif port is None and args.target.count(":") == 1:
        host, p = args.target.rsplit(":", 1)
        port = int(p)
    if port is None:
        port = 9000
    print(f"target={host} port={port}")
    return args, host, port
