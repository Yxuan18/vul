# Proof of concept

Both scripts target the emulated device described in section 8 of the advisory and
use only the Python standard library.

## `poc_gena_overflow.py` — the overflow, with a self-calibrating boundary

Sends the same `SUBSCRIBE` twice: once at a length that should leave saved `$ra`
intact, once one byte past it. Success is the difference between the two, not the
absolute number.

The boundary is `548 - base`, and `base` includes the width of the CGI's pid, which
changes between runs. Rather than assert a constant, the script predicts from a
constant, and if the control step fails it binary-searches for the real boundary and
prints the number it actually used. That is deliberate: a hard-coded threshold
produces a PoC that stops working for no visible reason.

Crash oracle is httpd's own `child process N killed by signal 11` log line. Status
codes are useless here — httpd answers `200 OK` even when the CGI it spawned is dead,
because the request itself was well formed.

```sh
CONTAINER=tew751dr TARGET=http://127.0.0.1:<published-port> ./poc_gena_overflow.py
```

## `poc_gena_rce.py` — code execution

Builds a payload whose bytes at URI index 454 overwrite saved `$ra` with the address
of shellcode placed earlier in the same URI.

The shellcode is `open()` on a path the firmware itself wrote and NUL-terminated
(`/var/run/OSInfo1_<pid>.sh`), addressed relative to `$sp`. Two constraints shape it,
and both are load-bearing rather than stylistic:

- **No `0x00` byte anywhere.** The payload travels as a C string; `sprintf` stops at NUL.
- **No `0x09`, `0x0a`.** httpd truncates a header value at TAB or LF.
- **`$sp`-relative, not absolute.** An absolute `lui`/`ori` pair needs a `0x09`
  immediate, and it shifts whenever the environment block changes size.

Verification does not need a debugger: the payload truncates the firmware's generated
script to 0 bytes, and that script would normally delete itself, so a surviving
0-byte file is the signature of the write. The control run leaves a ~700-byte script.

```sh
CONTAINER=tew751dr ./poc_gena_rce.py
```

## What these do not do

Neither script achieves unauthenticated remote code execution. Section 7 of the
advisory explains why, with measurements: the return-address value cannot be made
position-independent in this binary, because all 126,936 code addresses across
`cgibin`, `libuClibc` and `httpd` encode with a `0x00` byte.
