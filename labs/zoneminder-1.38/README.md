# ZoneMinder 1.38.1 — four reproductions, with a real differential

Four vulnerabilities in ZoneMinder **1.38.1**, reproduced against the vendor package
and re-run against **1.38.5**, where each one is fixed. None of them were found here.
The advisories are the source, and each report links its own.

Two have CVE identifiers; two only ever had a GHSA. The files and reports are named
after whichever identifier actually exists — a GHSA-only issue is not renumbered to
look like a CVE.

## Why this lab has a differential and the trendnet one does not

ZoneMinder's Debian pool keeps every 1.38.x release on disk, so the fixed build is
installable even though it is not current:

```
https://zmrepo.zoneminder.com/debian/release-1.38/bookworm/
zoneminder_1.38.1-bookworm2_amd64.deb       <- vulnerable
zoneminder_1.38.5+bookworm1_amd64.deb       <- fixed
```

Both images are built from one Dockerfile with only `ZM_VERSION` changed, on the same
`debian:bookworm-slim` base, with the same Apache, PHP and MariaDB. A behavioural
difference between them can only come from the ZoneMinder package.

That is the repository's rule 2 satisfied as written: each reproducer runs against
the vulnerable build and the fixed one, and exits non-zero if either build fails to
behave the way its version says it should.

**One release is missing and it is stated, not skipped:** the advisory for
`CVE-2026-104198` names **1.38.2** as the fix. There is no `1.38.2` git tag, and the
pool publishes `zoneminder_1.38.2-bookworm1_arm64.deb` only — no amd64 package. That
build is therefore not in this lab, and the differential for that CVE is
1.38.1 → 1.38.5. The report quotes 1.38.5's source, which is what was run.

## The four

| Identifier | Endpoint | Type | Auth | Fixed | Reproduced |
|---|---|---|---|---|---|
| [CVE-2026-102607](report/CVE-2026-102607.md) | `exportFile` in event export | OS command injection | any `View Events` | 1.38.3 | yes — 1.38.1 executes, 1.38.5 sanitises |
| [CVE-2026-104198](report/CVE-2026-104198.md) | `?token=` | auth-gate bypass (+ unauth DoS) | none | 1.38.5 (advisory says 1.38.2, see above) | yes — 1.38.1 fatal, 1.38.5 challenged |
| [GHSA-vvw3-j4p4-4rgx](report/GHSA-vvw3-j4p4-4rgx.md) | `view=none&request=stats` | unauth event-metadata disclosure | none | 1.38.5 | yes — 1.38.1 returns a row, 1.38.5 401 |
| [GHSA-pfph-4j9j-7cv7](report/GHSA-pfph-4j9j-7cv7.md) | `Event[DefaultVideo]` → `zmvideo.pl` | RCE from `Events=Edit` | `lowpriv` | 1.38.5 | yes — 1.38.1 executes, 1.38.5 refuses |

CVSS is not asserted for any of them. Where an advisory published a score it is
quoted as the advisory's; none was computed here, and an empty cell is worth more
than an invented vector.

## Where it stops

Three limits are set out rather than buried in the individual reports.

**The fixed-build runs do not always isolate which fix is responsible.**
`CVE-2026-102607`'s 1.38.3 change adds both a `preg_replace` sanitiser and
`escapeshellarg()`; 1.38.5 carries both, and this lab cannot say one alone would
suffice. `GHSA-pfph-4j9j-7cv7` is fixed in three independent places — a validation
rule, a per-monitor ACL, and the removal of the shell in `Event.pm` — and on 1.38.5
the write is refused before the trigger runs, so the `Event.pm` layer is never
exercised on the fixed build. Isolating it would mean writing the row into the
database directly on 1.38.5; that was not done.

**A fixed-build pass can be a silent pass for the wrong reason.** 1.38.5 answers a
rejected `DefaultVideo` with **HTTP 200** and `{"message":"Error"}`. Any reproducer
that trusted the status code would report a successful write on the fixed build. The
scripts here assert on response bodies and on files that must exist, not on codes.

**The captures do not contain everything the reports claim.** Three of the four
prove their point inside the pcap. `GHSA-pfph-4j9j-7cv7`'s command output is written
to a file inside the container and read back with `docker exec`, which is not on the
wire — the capture proves the request and the write, and the `uid=` line comes from
the container. Each report says which of the two it is quoting.

Not covered anywhere in this lab:

- Real hardware and non-Debian installs. Everything ran in this container.
- ZoneMinder's Perl daemons (`zmc`, `zma`, `zmwatch`). They are not started here, so
  the CVEs whose sink is in a daemon are out of scope for this lab and are not
  listed above as reproduced.
- The remaining parameters on each endpoint (`connkey`, `eids[]`, `Name`, …) that
  reach the same sinks. Only the parameter each advisory names was exercised.

## Running one

```bash
# let the script start and tear down the container
python3 poc/CVE-2026-102607.py --expect 1.38.1
python3 poc/CVE-2026-102607.py --expect 1.38.5

# or point it at a lab you started yourself
docker run -itd --name zm-lab -p 127.0.0.1:8099:80 yixuan/zoneminder:1.38.1
python3 poc/CVE-2026-102607.py --expect 1.38.1 --target http://127.0.0.1:8099
```

`--expect` is required to be one of the two builds. There is no "auto-detect", on
purpose: a script that guesses which build it is talking to can guess wrong and
report the opposite of what happened.

The image definition is not in this directory — it lives with the lab environment.
What a reader needs to check the claims against a build they have is in the reports:
the `file:line` of each sink, the exact request shape, and the source of the fix.

## Captures

| PCAP | Packets | What it shows |
|---|---|---|
| `captures/CVE-2026-102607.pcap` | 60 | control export, injected `exportFile`, and the readback body carrying the command's output |
| `captures/CVE-2026-104198.pcap` | 20 | baseline 302 vs `?token=…` → 500 |
| `captures/GHSA-vvw3-j4p4-4rgx.pcap` | 20 | `view=console` 302 vs anonymous `view=none&request=stats` → 200 with the full row |
| `captures/GHSA-pfph-4j9j-7cv7.pcap` | 122 | admin control write, low-priv write with the injected `DefaultVideo`, video trigger |

All four are plaintext HTTP, taken host-side with `dumpcap` on the published port; no
instrumentation inside the container, so the traffic is what a network observer would
see.

```
cd captures && sha256sum *.pcap
b2f18374a980e8ef24887fa0aebd9f2bb997a375f110daca0d525a2b31d61b90  CVE-2026-102607.pcap
a4fbfe58af7bf6fa6527047a99e242d33a609c76b7effd263a70790d0eda17d6  CVE-2026-104198.pcap
2b7b00e890d3564fbb043c80722d6b390160ed9a33821dda23d942bb4a585393  GHSA-pfph-4j9j-7cv7.pcap
502967b787724286d4654d89fba9547ed628ce0847c33b4672be66358b756732  GHSA-vvw3-j4p4-4rgx.pcap
```

## Warning

These images are **deliberately vulnerable** and ship default credentials
(`admin`/`admin`, `lowpriv`/`lowpriv`). Anyone who can reach port 80 gets remote code
execution as `www-data` on 1.38.1. Bind to loopback (`-p 127.0.0.1:8088:80`) or keep
it on a host-only network, and destroy the container when you are done.
