#!/usr/bin/env python3
"""Capture a pcap of each of the three CVE-2026-1400xx PoCs running.

One capture per CVE, host-side, so the file records what a real peer observes and
the lab image needs no capture tooling. This is the same rule the rest of the
lab follows: the evidence is the wire, not the container.

Each run starts a fresh container, so a crash left over from CVE-2026-140042
cannot be mistaken for a missing response in the next one.

    python3 capture_all.py            # writes ../captures/*.pcap

Requires dumpcap or tshark and BPF read permission (macOS:
`brew install --cask wireshark-chmodbpf`). preflight() below checks the device
rather than starting a throwaway capture -- a leaked capture process holds a BPF
device, and after a few the real run gets zero packets while looking healthy.
"""

import importlib.util
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SKILL = os.path.join(HERE, "..", "..", "..", "..", ".claude", "skills",
                     "docker-vuln-lab", "scripts", "host-capture.py")
CAPTURES = os.path.abspath(os.path.join(HERE, "..", "captures"))
IMAGE = "wavlink:M30BE1_V251117"
CONTAINER = "wavlink-capture"

CASES = [
    ("CVE-2026-140040", "CVE-2026-140040-port-forward-cmdi.pcap"),
    ("CVE-2026-140041", "CVE-2026-140041-mac-filter-cmdi.pcap"),
    ("CVE-2026-140042", "CVE-2026-140042-mac-filter-overflow.pcap"),
]


def load_capture():
    spec = importlib.util.spec_from_file_location("host_capture", SKILL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def container_port(name, port):
    out = subprocess.run(["docker", "port", name, "%d/tcp" % port],
                         capture_output=True, text=True, timeout=15)
    line = out.stdout.strip().splitlines()
    return line[0].rsplit(":", 1)[-1] if line else None


def wait_ready(name, port, ceiling=90):
    """Block until the front-end answers. The condition is an HTTP response,
    which is the thing the PoC needs -- not a timer."""
    start = time.time()
    while time.time() - start < ceiling:
        hp = container_port(name, port)
        if hp:
            r = subprocess.run(
                ["curl", "-s", "-m", "2", "-o", "/dev/null", "-w", "%{http_code}",
                 "http://127.0.0.1:%s/" % hp],
                capture_output=True, text=True)
            if r.stdout.strip() not in ("", "000"):
                return hp
        time.sleep(0.5)
    return None


def main():
    hc = load_capture()
    reason = hc.preflight()
    if reason:
        raise SystemExit("capture not usable: %s" % reason)
    print("[*] capture tool %s" % hc.capture_binary())

    os.makedirs(CAPTURES, exist_ok=True)
    failures = []

    for cve, filename in CASES:
        pcap = os.path.join(CAPTURES, filename)
        print("\n=== %s ===" % cve)

        subprocess.run(["docker", "rm", "-f", CONTAINER],
                       capture_output=True, timeout=60)
        subprocess.run(["docker", "run", "-dP", "--name", CONTAINER, IMAGE],
                       check=True, capture_output=True, timeout=120)
        hp = wait_ready(CONTAINER, 80)
        if not hp:
            print("  lab did not come up; skipping")
            failures.append(cve)
            continue

        # loopback only, port-limited: the pcap should hold this exchange and
        # nothing else that happens to be on lo0.
        bpf = "tcp and port %s" % hp
        proc = hc.start(pcap, bpf)
        if proc is None:
            print("  capture did not start; skipping")
            failures.append(cve)
            continue

        env = dict(os.environ, TARGET="127.0.0.1:%s" % hp)
        r = subprocess.run([sys.executable, os.path.join(HERE, cve + ".py")],
                           env=env, capture_output=True, text=True, timeout=600)

        # dumpcap buffers, and SIGINT can leave the last requests unwritten.
        # A quiet pause before stopping lets its flush timer fire; without it a
        # short run loses its tail and the pcap reads as if the PoC stopped
        # early -- an incomplete capture that looks like a failed exploit.
        time.sleep(2)

        verdict = [ln for ln in r.stdout.splitlines()
                   if ln.startswith(("Reproduces", "PARTIAL", "Payload did not",
                                     "Control failed", "No length"))]

        hc.stop(proc, pcap)
        size = os.path.getsize(pcap) if os.path.exists(pcap) else 0
        print("  poc exit %d  %s" % (r.returncode, verdict[0] if verdict else "?"))
        print("  %s  %d bytes" % (filename, size))
        if size < 1000:
            print("  capture is too small to contain the exchange")
            failures.append(cve)

        subprocess.run(["docker", "rm", "-f", CONTAINER],
                       capture_output=True, timeout=60)

    print("\n=== summary ===")
    for cve, filename in CASES:
        p = os.path.join(CAPTURES, filename)
        print("  %-16s %8d bytes  %s" % (cve, os.path.getsize(p) if os.path.exists(p) else 0,
                                         filename))
    if failures:
        print("\nfailed or thin: %s" % ", ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
