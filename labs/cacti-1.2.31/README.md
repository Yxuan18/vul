# Cacti 1.2.31 — "4HTTP2ROOT" unauthenticated guest → command execution

Four unauthenticated HTTP requests take a stock Cacti 1.2.31 to command execution as
the web-server user. Published by ek0ms savi0r on 2026-11-26; not found here. The
analysis is in [`report/4http2root.md`](report/4http2root.md).

The chain was re-verified step by step against the 1.2.31 source tree and against a
running instance. The verified command execution is **4HTTP2SHELL**, not
4HTTP2**ROOT** — see "Where it stops".

## No CVE, and no fixed build

**Cacti has not released 1.2.32 and this issue has no CVE.** So unlike the
`zoneminder-1.38` and `struts-s2088` entries in this repository, this lab has no
fixed build to diff against.

What it has instead is a **negative control**. `--expect clean` disables the guest
user — the mitigation — and shows the same four requests then stop at step 1. That
proves guest identity is a necessary condition of the chain. It does **not** prove a
patch works, because no patch exists. The evidence grade is genuinely lower than the
two labs that run a real fixed build, and the report says so instead of letting the
pass line imply otherwise.

## The chain

| # | Request | What it gets you |
|---|---|---|
| 1 | `GET auth_profile.php` | anonymous guest session + CSRF token |
| 2 | `POST auth_profile.php?action=update_data` | arbitrary string into a numeric setting; the store does not type-check |
| 3 | `GET graph_view.php?action=preview&clear=1` | `clear=1` falls back to the stored default, the default path skips `FILTER_VALIDATE_INT`, and the value reaches `LIMIT` — PDO runs the stacked `UPDATE` |
| 4 | `GET graph_realtime.php?action=init` | the poller hands `poller_item.arg1` to `popen()` |
| 5 | `GET cache/4http2root-proof.txt` | the injected command's output — this is the verdict |

The row a guest can write (step 2) is the row the poller executes (step 4). That is
what turns four small trust gaps into takeover.

No prior state is needed, which is worth saying because the sibling `drupal` work in
this repository does need a race. A freshly created container is exploitable in four
requests — measured on the container the capture was taken from.

## Running it

```bash
docker run -itdP --name cacti-lab yixuan/cacti:1.2.31
PORT=$(docker port cacti-lab 80/tcp | head -1 | sed 's/.*://')
# first boot takes 60-90 s: 113 tables and 30 templates

python3 poc/4http2root.py --expect exploit --target http://127.0.0.1:$PORT/cacti
```

Measured:

```
  1  GET auth_profile.php (anonymous)    guest session        guest session            OK
  2  POST update_data (stacked SQL)      HTTP 200, 0B         HTTP 200                 OK
  3  GET graph_view preview&clear=1      HTTP 200, preview    HTTP 200, not denied     OK
  4  GET graph_realtime init (popen)     HTTP 200, graph=1    JSON with local_graph_id OK
  5  GET the injected command's output   uid=33(www-data) …   uid= in body             OK
HEADLINE : CONFIRMED -- anonymous guest reached popen() in four requests and the
           command's output was read back over HTTP: uid=33(www-data) gid=33(www-data)
```

`--expect` is required to be `exploit` or `clean`, and the script exits non-zero when
the instance disagrees with what was asked for. Pointing `--expect clean` at an
exploitable instance fails with `MISMATCH` and exit 1 — so it cannot pass by
guessing which state the target is in.

The verdict is end-to-end and trusts no status code: step 2 writes `id > cache/…`
into `poller_item.arg1`, step 4 makes the poller run it, and step 5 fetches that file
back over HTTP and requires `uid=` in the body. Nothing runs inside the container to
check the result.

## Where it stops

**"ROOT" is conditional; this lab demonstrates SHELL.** The public name is
4HTTP2ROOT because the original author's lab ran the web tier as `root` and their
screenshot reads `uid=0`. In an ordinary deployment the web tier is unprivileged —
here Apache runs as `www-data`, so the command does. Escalating from `www-data` to
root needs a different vulnerability and is not part of this chain. Reporting
`uid=33(www-data)` as "root" would be dishonest.

**No lateral movement, no persistence, no webshell.** Reading SNMP strings, device
credentials or `include/config.php` is something any shell can do afterwards; it is
not a property of this chain, and it was not demonstrated. The PoC writes a static
output file rather than the author's `<?php system($_GET['c']);?>` webshell, because
command execution is already proven and a webshell only adds risk to whoever runs the
lab.

**The logging is a detection gap, not a defence.** Each of the four requests leaves
junk in `log/cacti.log` — including a non-numeric `PHP ERROR WARNING` from
`graph_view.php` — but none of it stops the chain, and the author's point is that
almost nobody alerts on that warning.

## Captures

| File | What it shows |
|---|---|
| `captures/4http2root.pcap` | 68 packets, one full run: guest session, the stacked-SQL POST, preview, realtime poll, and the readback |
| `captures/4http2root.txt` | raw transcript of one run |

The POST body carries the stacked SQL in clear text and the final GET's response body
carries `uid=33(www-data)`, so both the injection and its effect are in the same
file.

```
cd captures && sha256sum -c 4http2root.pcap.sha256
```

## Layout

```
poc/4http2root.py      the reproducer; --expect exploit|clean
captures/              one pcap and its transcript
report/4http2root.md   per-link analysis against the 1.2.31 source, measured impact,
                       and an explicit statement of what was not demonstrated
docker/                the image definition: Dockerfile, entrypoint, install and
                       lab-state scripts
```

`docker/` is here because this lab's image is small enough to include and a reader may
want to rebuild it. The Cacti source tree itself is **not** vendored — the Dockerfile
takes it from the upstream 1.2.31 release, which is where a reviewer should compare
against anyway.

## Warning

Deliberately vulnerable, with default credentials (`admin`/`admin`) **and** an
anonymous RCE chain. Bind to loopback (`-p 127.0.0.1:8088:80`) or keep it on a
host-only network, and destroy the container when done. Never expose it.
