#!/bin/sh
# Capture the traffic for the CVE-2026-142340 run.
#
# dumpcap, not tcpdump: this host has no passwordless sudo and tcpdump cannot
# open the capture device; dumpcap carries cap_net_admin,cap_net_raw=eip.
set -u
PCAP=${1:-evidence/CVE-2026-142340.pcap}
LOG=${PCAP%.pcap}.dumpcap.log
PORT=${PORT:-18092}

mkdir -p evidence
rm -f "$PCAP" "$LOG"
dumpcap -i lo -f "tcp port $PORT" -w "$PCAP" >"$LOG" 2>&1 &
CAP=$!
# Wait for dumpcap's own "Capturing on" line: the pcap header appears the
# instant it opens the file, so the file existing proves nothing.
timeout 30 sh -c "until grep -q 'Capturing on' '$LOG' 2>/dev/null; do sleep 1; done" \
    || echo "WARNING: dumpcap never reported Capturing on"
echo "$CAP" > /tmp/cap.pid
echo "capturing -> $PCAP (pid $CAP)"
