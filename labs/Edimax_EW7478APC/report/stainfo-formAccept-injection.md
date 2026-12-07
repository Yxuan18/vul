# EW-7478APC v1.04 — command injection in stainfo and formAccept

**Not CVE-2026-19959.** This is a separate, real finding in the same firmware.
It was mislabelled as CVE-2026-19959 in my first pass; the actual CVE is a
stack overflow in `/goform/formWanTcpipSetup` (see
`report/CVE-2026-19959.md`). Kept here because it stands on its own.

| endpoint | parameter | result |
|---|---|---|
| `/goform/stainfo` | `interface` | **executes as root** |
| `/goform/formAccept` | `submit-url` | **executes as root** |
| `/goform/mp` | `command`, `band` | handler never reached |

Both live endpoints require the admin password; with no header or a wrong
password they return 401.

```
  control  stainfo with WRONG password      HTTP 401                       HTTP 401             OK
  exploit  stainfo (/goform/stainfo)        b7e60d8210e3                   hostname on stdout   OK
  exploit  formAccept (/goform/formAccept)  b7e60d8210e3                   hostname on stdout   OK
REPRO_VERDICT: PASS command injection confirmed on stainfo,formAccept (auth: required)
```

## Sinks

```asm
; stainfo 0x4765dc
0x0047660c  jalr websGetVar        ; websGetVar(conn, "interface", "")
0x0047662c  jalr printf            ; printf("interface = %s", value)
0x00476648  jalr sprintf           ; sprintf(buf, "iwpriv %s show stainfo", value)
0x00476660  jalr system            ; system(buf)

; formAccept 0x4713e8
0x00471414  jalr websGetVar        ; websGetVar(conn, "submit-url", "")
0x00471430  jalr system            ; system(value)   -- no format string
```

`formAccept` has no format string, so the value **is** the command; a leading
`;` is a shell syntax error there.

## mp is a dead end

The unescaped `sprintf("/bin/rftest.sh %s %s > /tmp/rftest.out")` + `system()`
at `0x476c28`/`0x476c44` really exists, but `/goform/mp` is on
`auth_authorize`'s pre-dispatch allow-list (`0x40673c`, `0x406760`) and is
answered with a 302 before the form dispatcher runs. `strace` shows no
`execve` at all. Re-check this on newer firmware: if `mp` leaves that list,
it becomes exploitable with no other change.

Two further mp details: `0x476b28` skips the sink block entirely when
`command` is empty, and `0x476b30`/`0x476b4c` truncate the value at the first
`;`, so semicolon injection there cannot work even if reachable.

## Readback traps

The firmware busybox has **no `id`/`uname`/`whoami`**, so `id>/tmp/x`
produces an EMPTY file — which looks like a failed injection but is not. Use
`hostname`. Conversely `cat: ... No such file` arrives on stderr and is a
non-empty string, so `if output:` marks a failed injection as success; the
first `poc-injection-NO-CVE.py` did exactly that and now requires clean stdout only.

## Evidence

```
evidence/injection-stainfo-formAccept.pcap        271 packets, both auth states, plaintext payloads
evidence/strace-execve.txt   execve("/bin/sh",{"sh","-c","iwpriv 1;hostname>...;..."})
```

Run it with `poc-injection-NO-CVE.py --target host:port --readback 'docker exec <c> cat /fw/tmp/%s'`.
