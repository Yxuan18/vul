# Request fields each handler actually branches on

Every row here was read from the disassembly of `bin/webs`, not from the
handler's `.asp` page. The page says what a browser posts; it does not say what
the C handler tests before it reaches the interesting code. Sending the CVE's
parameter without these fields makes the handler return early, which is
indistinguishable from a patched firmware if you only look at the response.

Addresses are file-relative vaddrs in `bin/webs` (SquashFS at offset
`0x120000`, binary base `0x400000`).

## rootAPmac handlers — CVE-2026-13561 / 19960 / 13581

All three reach the same sink shape:

```asm
sprintf(buf, "echo '%s' > /tmp/apclii0_rootMAC", value)   ; 0x4bafb4
system(buf)
```

`formiNICbasic` — gate chain, in order:

| address | instruction | meaning |
|---|---|---|
| `0x4579bc` | `beqz r2, 0x457b98` | `doConnectTest` must be non-empty |
| `0x457a0c` | `beqz r2, 0x457a84` | `rootAPmac` must be non-empty |
| `0x457a1c` | `beq r3, 59 (';')` | a `;` ends the copy — `sb zero,(r5)` at `0x457880` NULs it |

`formWlbasic` — same structure at `0x496044` (getVar), `0x4960b0` (sprintf),
`0x4960c8` (system), format string shared.

`formStaDrvSetup` — a different producer. `rootAPmac` is read at `0x491828`
but the `sprintf` at `0x4918fc` takes `a2 = s2`, a fixed sentinel, not the
request value:

```
0x4918f8  move a2, s2        ; NOT rootAPmac
0x4918fc  jalr t9            ; sprintf(buf, "echo '%s' > /tmp/apcli0_rootMAC", sentinel)
0x491914  jalr t9            ; system(buf)
```

The handler builds that command to *probe* the link and then writes what came
back into the `apmib_set` container at `0x491a70` (`apmib_get(0x6f)` /
`apmib_set`). Its gate before the block is

| address | instruction | meaning |
|---|---|---|
| `0x491814` | `bne r2, 0, 0x491a4c` | `strcmp(websGetVar("WISPMANU"), "0")` must equal 0 |
| `0x491704` | `beqz r2, 0x491728` | `iqsetupclose` short-circuits an `apmib_set` |

So on this build `rootAPmac` is *not* the value that reaches `system()` in
`formStaDrvSetup`: the probe command is compiled with a sentinel. Whether the
recorded CVE refers to a different revision or to the probe path was not
established. This is recorded as "not reproduced by this parameter" rather than
"not vulnerable", and the distinction is the whole point of this file.

## formQoS — CVE-2026-13580

`0x49ccd8`, size 8608. It reads 34 parameters, none named `selSSID`; the
`selSSID` name appears only in the site-survey handlers. Its only `strcpy`
calls copy constants (`0.0.0.0`) or `apmib_get` results, and no
`system`/`popen` is reached with a request value. The suite drives
`selSSID` as recorded and observes no length-dependent death, which is
consistent with the field not being read at all.

## formUSBAccount / formUSBFolder — CVE-2026-13582 / 13583

`formUSBFolder` (`0x49bfc4`) reads exactly these six:

```
addFolder  editFolder  ShareName  SelectName  configNum  AllF
```

`formUSBAccount` (`0x49c794`) reads:

```
editFolder  UserName  Password  USBReadWrite  configNum  Share  Required
```

Both have real unbounded copies of request data:

```asm
; formUSBAccount
0x49c9b8  strcpy(sp+0x18, s3)      ; s3 = websGetVar("UserName")
0x49c9f8  strcpy(sp+0x36, s4)      ; s4 = websGetVar("Password")
```

`formUSBAccount`'s copies are into **stack** buffers (`sp+0x18`, `sp+0x36`,
18 bytes apart). That is the shape of a stack overflow, and the value is the
request parameter.

Thresholds measured with `trace-one.py`, one fresh container each:

| handler | parameter | safe | kills |
|---|---|---|---|
| formUSBAccount | `UserName` | 100 | 200 |
| formUSBFolder | `ShareName` | 200 | 400 |
| formUSBFolder | `SelectName` | 200 | 400 |

One more trap showed up here and is worth knowing: these handlers never answer
the request they crash in, so the HTTP client sees a **timeout (status 0)**
rather than 200. A test that requires a 200/302 on the safe request skips the
row before it ever tries the crashing length, and reports "threshold not
observed" for a handler that overflows perfectly well. `cve-suite.py` now gates
on "the daemon was still alive after the safe request" instead.
