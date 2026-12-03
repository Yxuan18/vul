#!/bin/sh
# Capture the same matrix against the fixed build, for the differential.
#
# The point of the pair is that the request bytes are identical and only the
# response differs. Anyone can check that claim without trusting this file:
# `tshark -r ... -Y http.request -T fields -e http.request.uri` prints the same
# URIs for both captures, and the status codes are what changed.
#
# Usage: ./run-fixed.sh <base-url-of-0.3.155> <output.pcap>
set -eu

BASE="${1:?usage: run-fixed.sh <base-url> <outfile>}"
OUT="${2:?usage: run-fixed.sh <base-url> <outfile>}"
PORT=$(printf '%s' "$BASE" | sed -E 's#.*:([0-9]+).*#\1#')

case "$(uname -s)" in
    Darwin) IFACE=lo0 ;;
    *)      IFACE=lo ;;
esac

if ! python3 -c "import os; os.close(os.open('/dev/bpf0', os.O_RDWR))" 2>/dev/null; then
    echo "WARN: host capture unavailable (no BPF permission on /dev/bpf0)" >&2
    exit 2
fi

mkdir -p "$(dirname "$OUT")"
rm -f "$OUT"
dumpcap -i "$IFACE" -f "tcp port $PORT" -w "$OUT" -q &
CAP=$!
i=0
while [ "$i" -lt 50 ]; do
    [ -s "$OUT" ] && break
    i=$((i + 1))
    sleep 0.1   # intentional-sleep: bounded probe for the capture file's first bytes
done
sleep 0.6       # intentional-sleep: filter installation lags the header write

python3 poc/poc.py -u "$BASE" --expect patched || true

sleep 0.8       # intentional-sleep: let buffered packets reach the file
kill -INT "$CAP" 2>/dev/null || true
wait "$CAP" 2>/dev/null || true
echo "capture: $OUT"
