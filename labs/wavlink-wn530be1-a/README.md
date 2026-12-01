# WAVLINK WL-WN530BE1-A — six CVEs on firmware M30BE1_V251117

Reproduction of three vulnerabilities in the WAVLINK WL-WN530BE1-A (BE3600 Wi-Fi 7
router), firmware **M30BE1_V251117** (2025-11-28). None were found here. The
public advisories are the source, and each report links its own.

The lab runs the firmware's **own** userland: `lighttpd`, `bin/ioos`, `bin/mu` and
`/cgi-bin/ExportAllSettings.cgi`, all taken unmodified out of the vendor squashfs.
Nothing in the request path is a reimplementation.

| CVE | Component | Class | Published | Measured here |
|---|---|---|---|---|
| CVE-2026-120198 | `ioos`, `opt=wireguard_cli_group` | command injection | 10.0 unauthenticated | **authenticated**, root |
| CVE-2026-113802 | `ioos`, `opt=openvpn_cli_group` | command injection | 10.0 unauthenticated | **authenticated**, root |
| CVE-2026-109109 | `/cgi-bin/ExportAllSettings.cgi` | stack overflow | 10.0 unauthenticated | **unauthenticated** crash, no controlled PC |
| CVE-2026-140040 | `mu`, `opt=port_forward` | command injection | 9.4 `AV:N` | **authenticated** injection; execution confirmed only with local access |
| CVE-2026-140041 | `mu`, `opt=mac_filter` | command injection | 9.4 `AV:N` | **authenticated**, root |
| CVE-2026-140042 | `ioos`, `opt=mac_filter` | stack overflow | 9.4 `AV:N` | **authenticated** crash, no controlled PC |

## The one thing the advisories get wrong

All three carry a CVSS 3.1 base score of 10.0 as *unauthenticated*. The two `ioos`
injections are not.

The claimed bypass is `IP-FROM: 127.0.0.1`. In this firmware that header never
reaches `ioos` as the client sent it: lighttpd's `mod_proxy` overwrites it with the
peer's real address before proxying to `127.0.0.1:81`, and `ioos` acts on what the
front-end supplies. Measured on the vendor binaries, with the client's forged
header present in the request:

```
ERROR:[con_check_read_finish :229]-----con->ip_from == ::ffff:192.168.65.1
```

`192.168.65.1` is the caller's real address; the forged `127.0.0.1` was discarded.
A valid `token` is required and the command executes as `uid=0(root)`.

The CGI overflow is different and the advisory holds for it: `main` copies the
Cookie at `0x1097c`, the auth IPC request is at `0x109dc`, so the overwrite happens
before any credential is examined. That one genuinely needs no authentication.

**What this does not establish** is a lower CVSS. No vector is computed here. What
is established is that the *unauthenticated* half of the rating is an artefact of
running the back-end on loopback — the trap the `docker-vuln-lab` skill documents
under "the lab can manufacture an unauthenticated finding".

## Deterministic mode, and how the evidence is read

The two `ioos` injections are **blast-blind**: the HTTP response to the injection
carries only `{"success":1}`, which says the handler accepted the request, not that
a shell ran the string. The reproducers therefore give the command a return path —
it writes `id` output into lighttpd's document root and the PoC fetches it back
with a plain `GET`:

- `GET /<marker>.txt` → `404` means the target never served it
- `GET /<marker>.txt` → `200` plus a `uid=` line means the command ran there

**Every verdict comes back over the wire.** Nothing is read out of the container to
decide a case, so the same script gives the same answer against a real device as
against the lab.

The CGI overflow kills the process, so there is no body to fetch. Its verdict is
the front-end's status plus content length, stable in three states:

| response | meaning |
|---|---|
| `403 / 91` | the CGI ran and refused authentication |
| `200 / 25` | the CGI ran to completion |
| `500 / 365` | the CGI produced no valid response — died |

A `500` alone proves nothing, because that is also what a CGI that exits early
produces. The evidence is the **transition**: one sweep in one capture, `403`/`200`
below the boundary and `500` above it.

## No fixed build to diff against

WAVLINK publishes `M30BE1_V251117` as the current release for this model, and no
advisory names a fixed version. So unlike `struts-s2088`, `zoneminder-1.38` and
`vite-8.4.0`, this entry has **no live differential**.

What replaces it:

- **In-run negative controls.** For the injections: no credentials, a forged
  `IP-FROM` through the front-end, and a forged `IP-FROM` straight at the back-end
  must all fail while the credentialed case succeeds. For the overflow: a control
  length that must survive, below a sweep that must die.
- **Instruction-level pinning.** Each sink is named by address in the vendor
  binary, so any build that fixes it has to change one of those instructions.

What that does **not** replace is proof that a fixed build refuses the payload.
There is no fixed build to run, and the reports say so rather than letting a pass
line imply otherwise.

## Measured deviations from the advisories

Recorded rather than smoothed over:

1. **`IP-FROM: 127.0.0.1` does not bypass authentication.** The two `ioos` CVEs are
   authenticated. The published payloads fail; the real exploit needs a token.
2. **`127.0.0.1` is not an auth literal in `ioos` at all.** The only such string in
   `bin/ioos` sits beside `/tmp/ipc_ioos` and `bind fail %s` — it is the listening
   address. A forger cannot guess a comparison that does not exist.
3. **CVE-2026-109109 is two defects, not one.** The advisory describes the stack
   overflow. There is also an unchecked `strstr` result at `0x10990` that makes the
   CGI die at *any* Cookie length when the literal `token=` is absent. That is a
   NULL dereference, not a controllable overflow, and the two must not be conflated.
4. **The overflow threshold through the front-end is higher than direct.** Survives
   to 308 bytes of Cookie, dies from 338. Direct invocation of the CGI turns over
   near 264, matching the 128-byte buffer at `sp+136` and the saved return address
   264 bytes away. lighttpd's own header framing accounts for the difference.
5. **No controlled PC was established for CVE-2026-109109.** The saved return
   address is overwritten — direct invocation of a 268-byte Cookie raises
   `Illegal instruction`, consistent with `0x41414140` — but that is a crash class,
   not a characterised offset. The report does not call it RCE.
6. **The three 1400xx CVEs are not remote either.** All three are published as
   `AV:N`; all three need a session token. The same `mod_proxy` header overwrite
   that defeats the bypass for 120198/113802 defeats it here. The researcher's own
   advisory says so explicitly — "These are local / loopback issues, not remote" —
   so this is the CNA disagreeing with the reporter, not a lab artefact.
7. **CVE-2026-140042 needs a session token, contrary to its description.** With no
   token, a 1200-byte `device_name` — five times the buffer — answers `error 10007`
   and does not crash. The copy is behind the login gate on this build.
8. **CVE-2026-140042's 684 is the first crashing length, not a ceiling.** Longer
   values crash too. A crash invalidates the session, so a sweep that reuses one
   token sees 200 above 684 and calls those lengths safe; the pcap shows them
   dying when the token is re-issued.
9. **CVE-2026-140040's `name` field is capped at 15 bytes.** That is a length
   check, not a filter: every shell metacharacter was accepted at 15 bytes. The cap
   is small enough to block every HTTP-served write path, so its execution could
   not be confirmed over the wire — that entry's PoC reports `PARTIAL` and says
   so, rather than closing the gap with a `docker exec`.
10. **CVE-2026-140041's `mac` field is exactly 32 bytes on the ioos→mu hop.**
    31 and 33 do not execute. The padding/truncation on either side lands inside
    the constructed shell string, so a payload that is one byte off looks like a
    non-vulnerable build.

## Layout

| Directory | Contents |
|---|---|
| [`report/`](report/) | Per-CVE analysis: the sink with `.rodata` address or instruction address, attack path, payload, evidence, and what was not demonstrated |
| [`poc/`](poc/) | Per-CVE reproducer plus `ioos_common.py`, the shared login / wire-evidence / control-matrix machinery |
| [`captures/`](captures/) | Per-CVE pcap of the actual run, captured host-side on `lo0`, with `captures.sha256` |
| [`docker/`](docker/) | `Dockerfile`, the vendor-boot `entry.sh`, and `build-rootfs.sh` |

The image is **not** in this repository. `docker/build-rootfs.sh` regenerates the
rootfs from the vendor image, which must hash-match first:

```
MD5     6dbe0d886c03898e69a31d9c8f0ac60d
SHA-256 aeb92a6539b2b90e70cd7ec0997b2d1fa57657f616ab8c2e47bce4229a0bb805
```

`WN530BE1_WAVLINK-WO-2025-11-17-8fdfa208c7_tclinux.bin`, 37,772,288 bytes, from
`https://dl.wavlink.com/firmware/RD/` via `docs.wavlink.xyz/Firmware/`. Kept out of
the repository deliberately: the vendor blob is per-CVE data and a redistributed
firmware image is not something this directory should carry.

## Running one

```sh
./docker/build-rootfs.sh                       # once, from the vendor .bin
docker build -t wavlink:M30BE1_V251117 docker/

docker run -itdP --name wavlink wavlink:M30BE1_V251117    # the launch contract
python3 poc/CVE-2026-120198.py                            # starts its own lab if TARGET unset
python3 poc/CVE-2026-113802.py
python3 poc/CVE-2026-109109.py
python3 poc/CVE-2026-140040.py
python3 poc/CVE-2026-140041.py
python3 poc/CVE-2026-140042.py

# or aim at an already-running lab / real device
TARGET=host:port BACKEND=host:port python3 poc/CVE-2026-113802.py
```

`BACKEND` (`81/tcp`) feeds the back-end control case only; a real device has no
second published port.

## Fidelity limits

**Emulation.** The target is ARM32 EABI5/musl; the host used here is arm64 and
Apple Silicon provides no AArch32 EL0, so execution goes through the host's
registered `binfmt_misc` qemu-arm handler. The emulator version is part of the
result: a different qemu-user major can change signal handling and unaligned-access
behaviour, which matters most for the overflow threshold. The image installs no
emulator of its own.

**Missing hardware.** `mu` logs `get_mac_addr: ioctl fail`, `Failed to connect to
ubus` and mtd errors because there is no MT76 radio or flash. Those are
absent-hardware noise and do not sit between the HTTP entry point and any sink.
The vendor's `ifconfig lo up` is omitted rather than worked around: in a container
it opens a netlink socket the default capability set does not grant, and loopback
is already up.

**Back-end supervision.** `ioos` initialises UCI state before binding and exits
without a listener when that is slow, leaving lighttpd to answer 503 while the
container looks healthy. The entrypoint waits for the listener and restarts `ioos`
if it dies. Without this the lab intermittently reports "the CVE does not
reproduce" against a dead back-end — the most misleading failure mode in this work.

**Not covered.** Whether a valid token can be obtained without the admin password
(default `admin` per `etc/config/winstar`; `UserInit 0` means the device is
un-provisioned on first boot) is out of scope. If a deployment ships the default
password, both injections become effectively unauthenticated through a different
door, and that would be the finding to lead with. Also not exercised: the
`rm -rf /etc/openvpn/client/%s` and `grep "group_id='%s'"` sinks visible in
CVE-2026-113802's handler.

## Source of the analyses

- CVE-2026-120198, CVE-2026-113802 — public advisories, plus
  <https://www.iotsec-zone.com/article/568> (皮皮先生, 2026-11-10), which analyses the
  same firmware and reaches the same authentication conclusion independently.
- CVE-2026-109109 — public advisory. The overflow/non-overflow split and the two
  instruction addresses are this lab's reading of the vendor binary; the advisory
  describes only the overflow.
