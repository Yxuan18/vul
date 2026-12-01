# TRENDnet TEW-713RE v1.02 — CVE-2026-5183 / CVE-2026-5184

Reproduction of two command-injection vulnerabilities in the TRENDnet TEW-713RE
repeater, firmware **1.02** (the last release; the product is discontinued).
Neither was found here. The public advisories are the source, and each report
links its own.

The lab runs the firmware's **own** web server — `bin/goahead`, an unstripped-path
MIPS/uClibc ELF taken unmodified out of the vendor image — under `qemu-mipsel`.
The binary is the one from the device. Nothing in the request path is a
reimplementation.

## Two facts that shape everything below

**There is no fixed firmware to diff against.** TRENDnet shipped exactly one
firmware for this product (1.02), the product is discontinued, and no advisory
names a fixed version. The struts lab in this repository can put the same
reproducer against `7.4.0` and `7.5.0`; this one cannot. The differential that
would normally carry the finding is therefore replaced by two things, and the
difference in evidence grade is stated in each report rather than papered over:

- **Code-level**: the injection point is pinned to `file:line` in the vendor
  binary — the store to the stack buffer, the `popen`/`system` call — read out of
  the disassembly, not inferred from behaviour. Any build that fixes this must
  change one of those instructions.
- **In-run negative control**: in the same process and the same capture, a benign
  value for the same parameter is shown **not** to execute. That rules out "the
  endpoint always returns 200 and something else ran the command".

What this cannot prove is that a fixed build would refuse the payload, because no
fixed build exists to run.

**The two modes are not equivalent, and the mode is printed on every run.** The
`popen`/`system` path forks and executes `/bin/sh`. `qemu-user` only intercepts
syscalls inside the process it launched, so a child `execve` of a MIPS ELF
returns `ENOEXEC` unless `binfmt_misc` is registered for mipsel.

| | `--privileged` (mode A) | unprivileged (mode B) |
|---|---|---|
| `goahead` itself | vendor MIPS binary | vendor MIPS binary |
| `/bin/sh` that runs the injected command | vendor MIPS busybox | x86 static busybox |
| binfmt_misc | registered by the entrypoint, unregistered on exit | unavailable |

Mode A is the faithful one and is what the captures here were taken on where the
**architecture of the shell** matters. Mode B changes only the shell that receives
the already-injected command; the injection itself happens in vendor code either
way. Each report states which mode produced its evidence.

## The two

| CVE | Endpoint | Parameter | Type | Vendor code | Reproduced |
|---|---|---|---|---|---|
| [CVE-2026-5183](report/CVE-2026-5183.md) | `/goform/addRouting` | `dest` | stack overflow + command injection | `sub_421494` `0x421494` | yes — both; injection shown running on the vendor MIPS shell |
| [CVE-2026-5184](report/CVE-2026-5184.md) | `/goform/setSysAdm` | `admuser` | command injection | `sub_43BED0` `0x43BED0` | yes — with one measured deviation from the advisory, see below |

No CVSS vector is asserted for either: none has been published, and one invented
to fill the column would be worth less than the empty space. Neither advisory
carries a vendor severity word.

## Where it stops

**CVE-2026-5184's published payload does not produce output.** The advisory's
payload is `admuser=;ls > /2.txt&admpass=aaaa`. Measured, the command that
actually reaches `system()` is:

```
chpasswd.sh ;ls > /2.txt aaaa
```

The `;` does break out of the command — but `admpass` lands on the same line, so
`ls` receives `> /2.txt` **and** `aaaa` as two path arguments. `aaaa` does not
exist, `ls` exits non-zero, and the redirect has already created the file: the
result is a **zero-byte `/2.txt`**. The advisory's payload therefore demonstrates
that the injection happens but shows no command output. Adding one trailing
semicolon (`admuser=;ls / > /2.txt;`) isolates `admpass` and the output becomes
visible. Both variants run in the reproducer and both appear in the capture. The
vulnerability is real; the advisory's payload is weaker than it looks.

**The first `doSystem` call is not the injection point for a bare `;`.** The
function makes four calls:

```
sed -e 's/^%s:/%s:/' /etc/passwd > /etc/newpw     <- admuser lands inside single quotes
cp /etc/newpw /etc/passwd
rm -f /etc/newpw
chpasswd.sh %s %s                                  <- admuser and admpass concatenated bare
```

In call 1 the `;` sits inside a single-quoted `sed` expression and does not break
the command; measured, `sed` simply errors. The injection that executes is call 4.
A report that pointed at call 1 would be pointing at the wrong instruction.

**`addRouting`'s stack overflow is shown to crash, not to be exploitable.** The
return address is overwritten and the process dies with SIGSEGV (rc=139, visible
in the entrypoint's restart log). No attempt was made to control the overwritten
return address; there is no ROP chain and no claim of one.

Not covered:

- Real hardware. The emulation has no MTD flash, no wireless device and no GPIO;
  `nvram` reads back empty, which is the factory-default state. `addRouting` and
  `setSysAdm` do not read nvram on their vulnerable paths, so this does not affect
  them — but it does mean the device's configured state is not modelled.
- The remaining `websGetVar` parameters (`hostnet`/`netmask`/`gateway` in
  `addRouting`, `admpass` in `setSysAdm`) were not each tested for injection.
- Authentication. Neither endpoint required an `Authorization` header in this
  build, and the advisories' `admin:admin` basic-auth header was measured to be
  unnecessary. Whether that is also true of a device with a configured password is
  not tested here.
