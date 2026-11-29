#!/usr/bin/env python3
"""Bring the lab up with `docker run -itdP` and resolve its published port.

`-P` maps the image's EXPOSE'd port to a random host port, so nothing may
hardcode 8080. This module owns that resolution so poc.py and the evidence
scripts all ask the same question the same way.

Two entry points:

    start()        run the image, wait for the app to answer, return (container, url)
    resolve(name)  find the published port of an already-running container

`TARGET` in the environment overrides both, for the case where the lab runs on
another host.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import urllib.request

IMAGE = os.environ.get("LAB_IMAGE", "cve-2026-138096-yii2cms:local")
CONTAINER_PORT = 80


def _docker(*args: str, check: bool = True) -> str:
    out = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check and out.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def resolve(name: str) -> str:
    """Host URL for a container's published port."""
    out = _docker("port", name, f"{CONTAINER_PORT}/tcp")
    if not out:
        raise RuntimeError(
            f"{name} publishes nothing on {CONTAINER_PORT}/tcp -- "
            "did the Dockerfile EXPOSE it?")
    host, port = out.splitlines()[0].rsplit(":", 1)
    # 0.0.0.0 and [::] are bind addresses, not connect addresses.
    if host in ("0.0.0.0", "::", "[::]"):
        host = "127.0.0.1"
    return f"http://{host}:{port}"


def wait_ready(url: str, timeout: float = 180.0) -> bool:
    """Poll until the front page answers.

    The entrypoint initialises MariaDB, runs migrations and seeds an admin
    before Apache starts, so the first 20-40 s legitimately refuse connection.
    """
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url + "/", timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(2)
    return False


def start(name: str | None = None) -> tuple[str, str]:
    name = name or f"cve-2026-138096-{int(time.time())}"
    _docker("rm", "-f", name, check=False)
    _docker("run", "-itdP", "--name", name, IMAGE)
    url = resolve(name)
    if not wait_ready(url):
        logs = _docker("logs", "--tail", "40", name, check=False)
        raise RuntimeError(f"{name} never answered on {url}\n{logs}")
    return name, url


def target() -> str:
    """TARGET if set; otherwise reuse a running lab container, else start one."""
    if os.environ.get("TARGET"):
        return os.environ["TARGET"]
    running = _docker("ps", "--filter", f"ancestor={IMAGE}",
                      "--format", "{{.Names}}", check=False).split()
    if running:
        return resolve(running[0])
    name, url = start()
    print(f"started {name} at {url}", file=sys.stderr)
    return url


if __name__ == "__main__":
    print(target())
