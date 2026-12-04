# vul — project instructions

> **Single source of truth.** `CLAUDE.md` carries the Claude Code header and imports this
> file, so Claude Code, Codex CLI and `agy` share one context (workspace rule: instructions
> go in `AGENTS.md`). Edit here.

Repository of CVE work: original findings on one side, reproductions of other people's
published vulnerabilities on the other. There is no build system, no test suite and no
CI. What plays the role of tests is a PoC run against a real container, and what plays the
role of fixtures is the pcap committed beside it.

## The split that the whole repo is organised around

| | `2026/` | `labs/` |
|---|---|---|
| Contains | bugs found by this repo's author | reproductions of disclosed bugs |
| Citable as first publication | yes — a CVE `references` field may point here | **no, never** |
| Layout | `README.md` (the advisory), `poc/`, `evidence/`, sometimes `LICENSE` | `README.md`, `report/<CVE>.md`, `poc/`, `captures/`, sometimes `docker/` |
| Index | table in root `README.md` | entry list in `labs/README.md` |
| pcap directory | `evidence/` | `captures/` |

The two names are not interchangeable: `labs/` uses `captures/`, `2026/` uses `evidence/`.
A pcap loose in an entry's root directory is out of place in both — it belongs under one of
those two, with a `.sha256` beside it.

Directory names are `<app>-<version>` (`cacti-1.2.31`, `vite-8.4.0`), not `<app>_<bug>`
and not `<app>-<cve>`. The version is what a reader needs in order to know which build the
PoC was run against, and it is cheap to get right while the build is in hand.

Mixing the two would make the citation unreliable, so the separation is enforced in the
READMEs rather than left as etiquette. A write-up that is reproduction-plus-original-
root-cause-analysis still goes in `labs/`; environment and harness work never becomes a
`2026/` entry. Adding a directory in either place means updating that index in the same
commit — the root table lists all six `2026/` directories, including the three whose
`Disclosure state:` is "vendor notified, not yet submitted"; the Record column says which
state each is in rather than implying everything there has an ID.

## Anatomy of an entry

**`labs/<app>-<version>/report/<CVE>.md`** — numbered sections, in this order in practice:
summary; affected product and version (advisory URL); the defect with `file:line` in the
shipped source plus the fix; attack path; the exact payload; reproduction; evidence; what
the differential does and does not show; remediation; references. The first paragraph of
the lab `README.md` names the vendor advisory, the CVE and the fix version — "the
finding is theirs" — before any analysis of ours.

Two entries have no `report/`: `labs/drupal-11.3.21` and `labs/geoserver-3.0.0`. Both say
so in their own README and in their line in `labs/README.md`. The absence is a recorded gap,
not a licence to add the next entry without one — an entry with only a PoC and a pcap is
weaker evidence, and a reader is entitled to see that difference before trusting either.

**`2026/<slug>/README.md`** — the advisory itself. Header block with `Target:`, `Class:`,
`Proposed severity:`, `Disclosure state:` (vendor contacted / CNA / CAN- or CVE id), then
numbered sections ending in an **Evidence grading** table that lists each claim with a
grade and its basis, plus a "not claimed" row when a capability was measured and stopped.

## Commands

Every PoC is Python 3, standard library almost everywhere (the yii2 entry needs `requests`).
It never imports the vulnerable application and never reads state out of the container: the
verdict arrives over HTTP. A `--start` flag may boot a container, but the assertion is always
made against the network surface.

Commands run from inside one entry directory (`cd labs/praisonaiui-0.3.154`), so `poc/` and
`captures/` are relative to it.

```bash
# start a lab — the launch contract, and nothing else
docker run -itdP praisonaiui:0.3.154
docker port <container>                                  # never assume a port; -P assigns one

# verify a build
python3 poc/poc.py -u http://127.0.0.1:<port> --expect vulnerable
python3 poc/poc.py --start --expect patched               # some PoCs boot their own lab
python3 poc/CVE-2026-102607.py --expect 1.38.1            # labkit resolves the port itself
```

Exit codes are part of the interface: **0 verified, 1 not vulnerable, 2 inconclusive**.
`--expect <build>` is required wherever two builds exist and never auto-detects — a script
that guesses which build it is talking to can report the opposite of what happened. Where
`labkit.py` exists, `--start` also boots a container with `docker run -itdP` and resolves
its port itself.

```bash
# lint a PoC (also runs automatically — see "Hooks" below)
python3 /Users/xuan/SEC/chat/.claude/skills/poc-contract/scripts/lint_poc.py labs/*/poc/*.py

# capture: the driver lives in the entry's own captures/ dir, if it has one
./captures/run.sh http://127.0.0.1:<port> captures/CVE-2026-140348.pcap  # praisonaiui
python3 captures/run.py docker_ps_name                                   # django, in-container
cd captures && sha256sum -c captures.sha256
```

## The conventions that carry the evidence

- **The verdict comes back over the wire.** No `docker exec`, no reading a file out of the
  container to prove a write landed. The linter rejects `docker exec` in any PoC; the wavlink
  CVE-2026-140040 report prints its execution gap as `PARTIAL` instead of closing it that way.
- **A control runs in the same capture as the payload.** Row 1 must not trigger; only the
  payload row may differ, so a difference cannot be blamed on the harness.
- **Check the trigger, not just the version.** In `labs/vite-8.4.0` the trigger request
  answers 200 on both the vulnerable and the fixed build — the verdict row is the follow-up
  read. A test written against the trigger calls both builds vulnerable.
- **A negative result is published as a negative result**, and a differential that does not
  exist is stated rather than manufactured: trendnet-tew713re and cacti-1.2.31 have no fixed
  build at all and say so; struts S2-082 is listed as **not reproduced**.
- **No CVSS unless one was published.** Vendor severity words are quoted as the vendor's
  ("Low/Moderate/Important"); an invented vector is worth less than an empty cell.
- **What is scaffolded is named.** If the lab application had to declare the trigger
  condition, the report says which part is the lab's and which part is untouched vendor code.
- **Evidence grades A/B/C/D** (official record / credible secondary / active-unverified /
  not anchorable) follow the author's global rule; `labs/praisonaiui-0.3.154/report/*.md`
  §10 is the shape to copy. Report prose is subject to the overclaim-language rules: no
  `knew`, `deliberately`, `lied`, `caused`, `proves`, `clearly` without a citation.
- **pcaps are the evidence, committed with a `.sha256` beside them.** A report whose quoted
  payload does not appear in its own capture is broken — `commit bcdcb15` exists because
  that happened. Verify packet **count**, never file size: a 372-byte pcap with zero packets
  is indistinguishable from evidence by size alone.
- **Vendor firmware is never committed** (it is per-CVE data and redistribution is a
  separate question). The build scripts hash-verify it instead —
  `labs/wavlink-wn530be1-a/docker/build-rootfs.sh` refuses to run on an MD5 mismatch.
- **Images live outside the repo**, in `chat/docker-images-export/` (`<app>-<version>.tar`
  plus `.sha256`). In-repo `docker/` appears only where the lab ships its own build context
  (cacti, wavlink). Packing is `pack-lab.sh <app:version>` from the `docker-vuln-lab` skill;
  the tag names the build, never the verdict (`:vuln`, `:latest` are refused).

## Per-lab harness, not a shared library

`labs/struts-s2088/poc/labkit.py`, `labs/zoneminder-1.38/poc/labkit.py`,
`labs/wavlink-wn530be1-a/poc/ioos_common.py` and `2026/weison-yii2cms-rbac-anon-write/poc/lab.py`
are near-copies of each other by design: port discovery via `docker port`, one readiness
gate, one reporting format. They are deliberately not factored into a shared module — an
entry has to stand on its own, and a lab must not depend on another lab's directory to run.
When adding one, copy the nearest `labkit.py` and change only what the target needs.

Readiness always blocks on an event, never a sleep: `docker logs -f <c> | grep -m1 '<line the
app prints when ready>'`. The `docker events --filter event=health_status` alternative has a
race — a container that becomes healthy between `docker run` returning and the listener
attaching emits its event into the void. A TCP-open `HEALTHCHECK` is also insufficient: it
proves the listener is up, not that the application deployed.

## Hooks and skills

- `.claude/settings.json` in `chat/` installs a `PostToolUse` hook on `Write|Edit` that runs
  the `poc-contract` linter against any edited `**/poc/*.py`. It warns (exit 2) rather than
  blocks; the write has already happened. Leave a first-line
  `# poc-contract: exempt -- <reason>` to keep a legacy PoC as it is. **Most PoCs in this
  repo currently fail that linter** (`--target` instead of `-u/--url`, `--expect` instead of
  `--class`); they predate the contract and are exempt in effect, not by marker. New PoCs
  should either satisfy it or start from `.claude/skills/poc-contract/templates/poc.py`.
- `.claude/skills/` in `chat/`: `docker-vuln-lab` (lab recipes, capture helpers,
  `pack-lab.sh`), `cve-record-check` (run the CVE Record JSON through it before submitting —
  exit 1 means do not submit), `mips-audit` (reachability closure over stripped MIPS32-LE
  firmware binaries), `poc-contract` (the PoC shape and its linter).
- The `docker-vuln-lab` agent (`chat/.claude/agents/docker-vuln-lab.md`) owns building labs.
  Hand a new CVE lab to it instead of writing a Dockerfile inline; it carries the launch
  contract, the firmware-first gate and the failure catalogue.

## Environment notes

Host is `arm64` macOS. `dumpcap` needs one-time BPF permission
(`brew install --cask wireshark-chmodbpf`); the capture scripts preflight `/dev/bpf0` rather
than starting a throwaway capture, because a leaked capture process holds a BPF device and
after a few runs the real capture silently receives zero packets. Capture on `lo0`, not a
physical NIC: `-P` published ports are forwarded through loopback. Inside a container the
same rule becomes the opposite — capture on `any` filtered to the app port, which is what
`labs/django-5.2.19/captures/run.py` does because Docker Desktop's userspace forwarder means
no packet crosses `lo0` in a host-capturable form.
