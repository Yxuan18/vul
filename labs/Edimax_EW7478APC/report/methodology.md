# Why the first passes were wrong, and what made the difference

This file exists because the same batch of 13 CVEs produced three different
answers on three passes, and only the last one is supported. Anyone re-testing
this firmware should know exactly which mistakes were made and which one
actually mattered, because all three are easy to repeat.

## The three passes

| pass | tally | what was wrong |
|---|---|---|
| 1 | 4 / 13 | shared container polluted by earlier rows; guessed `.asp` field names |
| 2 | 7 / 13 | isolation fixed, but still guessed which fields gate each handler |
| 3 | 8+ / 13 | gates read from the disassembly, not guessed; sinks proven statically |

The jump from 7 to 8+ is not a better payload. It is the difference between
*guessing* which request fields a handler needs and *reading* which ones it
actually branches on.

## Mistake 1: a shared emulation container is not a neutral test bed

The overflow rows do not only crash the daemon. `apmib_set` writes the values
back through `/dev/mtdblock3`, and the config blob keeps the daemon's own
settings in the same region. After one overflow row the live flash no longer
matched the vendor `config.bin` (303 differing bytes, first at `0x16408`, the
payload's `A` run), and a later row tested against that container came back
`daemon was already down` — which reads as a negative result but is the
previous row's damage.

Fix: one fresh container per CVE (`run-suite.sh`). The container's flash is
discarded, never reused.

**But the correlation was not the cause.** An overflow was suspected of moving
the web port, so it was tested directly (`docker/port-after-overflow.sh`):
5000 bytes into `formPPPoESetup` crashed the daemon, the supervisor restarted
it, and it came back on **:80** with `flash diff = 0`. The port change seen
earlier came from the lab's own `SIGSTOP`-the-supervisor setup, not from the
payload. Recording this because the tidy story ("the overflow corrupts the
config and moves the port") is false, and it was one measurement away from
being written down as a finding.

## Mistake 2: missing gate fields read as "not vulnerable"

`formiNICbasic`, `formWlbasic` and `formStaDrvSetup` all read `rootAPmac`, and
all three feed it to

```asm
sprintf(buf, "echo '%s' > /tmp/apclii0_rootMAC", value)
system(buf)
```

which is injectable. Two earlier passes reported all three as unreproduced.
The reason is a single field: the handler checks `doConnectTest` **before** it
touches `rootAPmac`:

```asm
0x4579bc  beqz  r2, 0x457b98     ; r2 = websGetVar("doConnectTest")[0]
```

Send only `rootAPmac` and the handler answers 200 in a few milliseconds having
done nothing. That is indistinguishable from a patched firmware if the only
evidence you look at is the status code.

The gate chains are in `report/gates.md`, each with the address it was read
from. They were obtained by disassembly, not from the `.asp` pages — the pages
tell you what the browser posts, not what the handler branches on.

## Mistake 3: "a shell ran" is not "the parameter reached the shell"

`formiNICbasic` genuinely executes

```
execve("/bin/sh", {"sh","-c","echo 1 > /tmp/show_reboot_info"})
```

on every request. A test that greps the trace for `execve` calls it a hit. It
is a constant command; the parameter is nowhere in it. The evidence has to be
the *marker file written by the injected command*, and the marker has to be
read from the right place — inside this chroot, `/tmp` is `/fw/tmp`.

## Mistake 4: the shell metacharacters that work here are not the obvious ones

The sink is `echo '%s' > /tmp/apclii0_rootMAC` — the value is **single-quoted**.
Two payloads that look right and fail:

| payload | result |
|---|---|
| `1;hostname>/tmp/x;` | the handler copies the value up to the `;` and NULs it there (`0x457880 sb zero,(r5)`), so the command is truncated before the injection point |
| `1';hostname>/tmp/x;'` | reaches the shell as `echo '1'' > /tmp/...` — unterminated quote, with the intended command already truncated away |
| ``'`hostname>/tmp/x`' `` | closes the quote and uses command substitution, which needs no separator at all — **this works** |

The trace shows it:

```
execve("/bin/sh", {"sh","-c","echo ''`hostname>/tmp/injI`'' > /tmp/apclii0_rootMAC"}) = 1177
```

and `/tmp/injI` inside the chroot then contains the hostname.

A test that tries only the `;` form will report three real CVEs as absent.

## Mistake 5: it is not true that the GOT cannot be read

An earlier note in this repo said static analysis of the call graph was
impossible because "the GOT2 slots live in `.bss`, past EOF". The *values* in
the global GOT are indeed past EOF, but three facts make the call graph fully
recoverable anyway:

1. This ELF has **no relocation tables** — `.got` is already resolved on disk,
   so `lw t9, -N(gp)` yields a real address.
2. gp is `lui + addiu +` the function's own vaddr, because of the
   `addu gp, gp, t9` that follows. Omitting that step makes every lookup miss
   and produces a confident "no indirect calls" for a function full of them.
3. Every libc call goes through a `.MIPS.stubs` PLT entry whose last
   instruction is `addiu t8, zero, <dynsym index>` — an authoritative name for
   the call, with no reliance on radare2's `str.xxx` annotations (wrong at most
   sites).

`docker/sink-scan.py` and `docker/handler-map.py` implement this. They are what
turned "no marker appeared" into "the handler never reads this field" or "the
handler reads it and passes it to `sprintf`".

## The rule that came out of pass 1, restated

Pass 1 attached CVE-2026-19959 to a bug that was real but was not that CVE, and
wrote a caveat saying the ID mapping was unverified. The caveat was accurate
and the conclusion was still wrong. An unverified ID→bug mapping is **no result
yet**, not a result with a caveat.

The same applies in the other direction, which is what passes 2 and 3 kept
getting wrong: "I did not reproduce it" is not "it is not there" until the
gate fields and the sink have been read rather than guessed.

## Mistake 6: an empty capture looks exactly like a capture

`run-capture.sh` originally treated "the pcap file is non-empty" as "the
capture is live". dumpcap writes its 360-byte pcapng header the moment it opens
the file, which can be before the interface is actually capturing; a request
that completes quickly then lands entirely outside the window. The result is a
file that is non-empty, parses as a valid pcapng, and contains **zero packets**.

Three captures came out this way (13560, 13580, 19963) and would have shipped
as evidence. They are indistinguishable from real ones by `ls -l`; only the
packet count shows it. Auditing every capture with `capinfos -c` is what caught
it, and that is now part of the run:

* wait for dumpcap's own `Capturing on` line, not for the file to exist;
* gate on the packet count, and quarantine a zero-packet file instead of
  recording a checksum for it.

A related point: `summarize.py` has to keep the **last** row per CVE, because a
recapture appends a fresh row and the pcap on disk is from the later run.
Taking the first occurrence attributes the verdict to a run whose capture is no
longer the one being shipped.
