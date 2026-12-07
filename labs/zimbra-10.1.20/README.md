# zimbra-10.1.20 — CVE-2026-93648

Stored XSS in the Zimbra Classic Web Client. A calendar invitation's organizer
address is written through `innerHTML` when the recipient opens **Propose New
Time**, so an unauthenticated SMTP sender can put script into the recipient's
session. The finding is the vendor's; this directory reproduces it.

- Advisory: CVE-2026-93648
- Affected: Zimbra Collaboration 10.1.0 – 10.1.22 (no fixed release at the time
  of writing; see the report's evidence grading)
- Target build: `10.1.20_GA_4200001.UBUNTU22_64.20260820122323`
- Report: `report/CVE-2026-93648.md`

## Target provenance — read this before trusting the build

The tarball is the **community FOSS rebuild** of Zimbra 10.1.20 (`maldua/zimbra-foss`,
release `zimbra-foss-build-ubuntu-22.04/10.1.20.p1`), produced by Zimbra's own
`Zimbra/zm-build` at tag `10.1.20` from Zimbra's own component repositories at tag
`10.1.20`. The Classic client JavaScript inside it is genuine 10.1.20 source at
that commit.

It is **not** a Synacor-signed Network Edition installer. `files.zimbra.com`
returns S3 `NoSuchKey` for every 10.x release directory; the NE binaries are
behind the support portal.

```
sha256 48da60421d9e291033680dd0bbdc0f51ce24124ab9687c0018d913d657d736c5
size   236128304 bytes
```

The image verifies that hash at build time and again at first boot, so a wrong
or truncated file fails loudly rather than producing a lab around other bytes.

## Run it

```bash
docker run -itdP zimbra:10.1.20
docker port <container>            # never assume a port
docker logs -f <container>         # blocks until "[entrypoint] ZIMBRA READY"
```

First boot installs the vendor packages and configures LDAP, MariaDB and the CA
inside the container — several minutes on an emulated CPU. The install happens at
first boot rather than at build time because `docker build` supplies `/etc/hosts`
read-only with a hostname of `localhost`, and Zimbra's `install.sh` refuses to run
without a resolvable FQDN. Neither `--hostname` nor any capability is needed.

Single container, no compose, no volumes, no `--cap-add`. Publishes 25 (MTA),
8080 (Classic client), 7071 (admin console).

**Give it memory.** mailboxd's JVM is sized from the *host's* RAM, and Docker
Desktop's VM is smaller than a typical Mac's memory. With another lab container
resident, the kernel OOM killer takes mailboxd mid-startup — silently, with no
shutdown line in `mailbox.log`. The answer file caps the heap
(`MAILBOXDMEMORY=1024`); the rest is headroom. Measured on an 8.3 GB VM: fine
alone, OOM-killed alongside a second Zimbra container.

The entrypoint also disables `amavis`/`antispam`/`antivirus` through `zmprov` on
first boot. Under Rosetta the vendor's `zmamavisdctl` locates its own child by
`ps axo` field position, and the `/run/rosetta/rosetta` argv prefix moves the
name out of that field, so the script reports failure and never starts amavisd;
postfix routes every message to it, so mail would defer forever with `10024:
Connection refused`. Antivirus is not on this CVE's path.

Withdrawing the service is not sufficient on its own: the content filter lives in
both `master.cf` (per listener) and `main.cf` (global default), and zmconfigd
rewrites them about 20 s apart. The entrypoint waits for both, then reloads the
MTA through the vendor's own `zmmtactl reload` and prints `mta reloaded through
zmmtactl: rc=0`. Both halves are needed and both failed once: the file check can
pass while the running master still holds the old settings, and
`/opt/zimbra/common/sbin/postfix reload` run directly exits 1 without printing
anything, so an `|| true` on that line hid the failure and mail queued forever
on `10024: Connection refused`. Measured evidence, and four corrections to
earlier explanations in this lab, are in the report's Fidelity section.

## Verify it

Two scripts, two different verdicts. Neither one carries both.

```bash
# 1. Reflection: unauthenticated SMTP delivery + the payload coming back intact.
#    Standard library only. Prints the two subject markers to hand to script 2.
python3 poc/poc.py -u http://127.0.0.1:<8080 port> --smtp-port <25 port>

# 2. Execution: a real browser drives the Classic client and clicks Propose New
#    Time. Needs Playwright and a Chrome binary.
python3 poc/browser_verify.py -u http://127.0.0.1:<8080 port> \
    --control-marker <ctl-...> --payload-marker <pay-...>
```

With no arguments, `poc.py` starts the image itself with `docker run -itdP`,
resolves the ports with `docker port`, and blocks on the entrypoint's own
`ZIMBRA READY` line — so `python3 poc/poc.py` alone is a complete run. `-u`
always wins over a discovered port, because the same script has to be pointable
at a device it did not start.

`browser_verify.py` needs Playwright. Where it is not installed in the
interpreter, `uv run --with playwright python3 poc/browser_verify.py …` works
without a virtualenv; it drives the system Chrome, so no browser download is
needed.

Exit codes: **0 verified, 1 not vulnerable, 2 inconclusive**. Exit 1 requires
that both invitations were read back and the payload genuinely lacked its
handler; a run where delivery never completed, or where only one message could be
read, exits 2 and names the missing side. `tests/smtp_sink.py` exercises that
path for real — it answers `250 Ok: queued as …` and discards the message, which
is the accept-then-never-deliver state an MTA with a stalled queue shows.

A reflection verdict is not the CVE. `poc.py` establishes the transport and the
server-side representation; `browser_verify.py` measures script execution in the
scheduler view, with a benign organizer in the same run that must not execute.

## Evidence

`captures/CVE-2026-93648.pcap` — the SMTP injection and the HTTP exchange that
returns the payload. Capture runs **inside** the container (`captures/run.py`,
`tcpdump` on `any`), because Docker Desktop's userspace port forwarder means a
host-side `lo0` capture records a valid pcap with zero packets; `labs/django-5.2.19`
measured the same thing. It needs no added capability — Docker's default set
includes `NET_RAW`, so `docker run -itdP` is still the whole invocation.

Publish a capture only after reading its record stream, never after checking its
length or its frame count. Two ways this driver produced a plausible file that
was not evidence are recorded in the report's §7.3: two writers on one path
(interleaved records, a checksum that verifies, `tshark` refusing the file), and
a `SIGINT` delivered before `tcpdump` had drained its ring — `98 captured / 212
received`, so the file ends at 0.11 s of a 3 s run while its process is still
alive and nothing looks wrong. `run.py` now sweeps stale writers, uses a per-run
path, waits for the file to stop growing before signalling, and refuses to
publish anything `tshark` will not read back.
