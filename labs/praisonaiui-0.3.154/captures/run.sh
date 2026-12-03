#!/bin/sh
# Capture CVE-2026-140348's traffic host-side while the PoC drives the lab.
#
# Host capture rather than in-container: the pcap then records what a real peer
# observes, and the lab image carries no capture tooling. Traffic to a -P
# published port arrives over the host's loopback, so the interface is lo0 on
# macOS and lo on Linux -- capturing a physical NIC sees nothing.
#
# Usage: ./run.sh <base-url> <output.pcap>
set -eu

BASE="${1:?usage: run.sh <base-url> <outfile>}"
OUT="${2:?usage: run.sh <base-url> <outfile>}"
PORT=$(printf '%s' "$BASE" | sed -E 's#.*:([0-9]+).*#\1#')

case "$(uname -s)" in
    Darwin) IFACE=lo0 ;;
    *)      IFACE=lo ;;
esac

# Check the real gate before capturing: /dev/bpf0 must be openable. Probing by
# "start a capture and see if it errors" leaks one BPF device per attempt, and
# after a dozen the capture still starts, still prints "Capturing", and delivers
# zero packets -- indistinguishable from a broken filter.
if ! python3 -c "import os; os.close(os.open('/dev/bpf0', os.O_RDWR))" 2>/dev/null; then
    echo "WARN: host capture unavailable (no BPF permission on /dev/bpf0)" >&2
    echo "      to enable: brew install --cask wireshark-chmodbpf" >&2
    exit 2
fi

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"

dumpcap -i "$IFACE" -f "tcp port $PORT" -w "$OUT" -q &
CAP=$!

# The pcap header is written before libpcap installs the filter, so wait for
# bytes and then give the filter time to attach; a request sent in that window
# is silently not captured.
i=0
while [ "$i" -lt 50 ]; do
    [ -s "$OUT" ] && break
    i=$((i + 1))
    sleep 0.1   # intentional-sleep: bounded probe for the capture file's first bytes
done
sleep 0.6       # intentional-sleep: filter installation lags the header write

python3 poc/poc.py -u "$BASE" --expect vulnerable || true

sleep 0.8       # intentional-sleep: let buffered packets reach the file
# SIGINT, not SIGTERM: a capture stopped with SIGTERM can be truncated to its
# 24-byte header, which reads as an empty capture.
kill -INT "$CAP" 2>/dev/null || true
wait "$CAP" 2>/dev/null || true

echo "capture: $OUT"
echo "POST requests: $(tshark -r "$OUT" -Y 'http.request' -T fields -e http.request.method 2>/dev/null | grep -c POST || true)"
