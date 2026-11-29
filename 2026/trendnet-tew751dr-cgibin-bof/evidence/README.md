# Evidence

## `tew751dr-gena-notify-overflow.pcap`

A host-side capture of the threshold sweep against the emulated device, taken with
dumpcap on the loopback interface while the requests were sent to the published
container port.

It records the binary search for the overflow boundary: the `Callback` values of
increasing length, including the pair that brackets the transition. Reading it back:

```sh
tshark -r tew751dr-gena-notify-overflow.pcap -Y 'tcp.len > 0' \
  -T fields -e tcp.payload | python3 -c "
import sys
seen = set()
for row in sys.stdin:
    row = row.strip()
    if not row: continue
    text = bytes.fromhex(row.replace(':','')).decode('utf-8','replace')
    for line in text.replace('\r','').split('\n'):
        if line.lower().startswith('callback:'):
            n = line.count('A')
            if n not in seen:
                seen.add(n); print('URI filler length', n)
"
```

The crash itself is not visible on the wire — httpd answers `200 OK` even when the
CGI it spawned has already died. The authoritative record is httpd's own log line
`child process N killed by signal 11`, which is what the PoC counts.

## Why the pcap is included rather than the crash dump

A pcap shows exactly what a network peer sends; it can be replayed against any
device running the affected firmware. A crash dump would only show one emulated
run. Everything asserted about remote reachability in section 4.3 is reproducible
from this capture plus a live device.
