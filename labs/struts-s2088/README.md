# Apache Struts S2-080 … S2-088 — nine-CVE reproduction lab

Reproduction of nine Apache Struts vulnerabilities disclosed together on **2026-11-30**.
All nine are fixed in **7.5.0** (and 6.13.0 on the 6.x line). None of them were found here;
the vendor advisories are the source, and each report links its own.

The lab runs one application against two framework builds — `struts:7.4.0` (vulnerable) and
`struts:7.5.0` (fixed) — with the application source, the JRE, the Tomcat version and every
third-party dependency pinned identically, so a behavioural difference can only come from the
`struts2-*` jars. Each reproducer runs against both and exits non-zero unless the observed
behaviour matches the build it was told to expect.

This directory carries the reports, the reproducers and the captures. The image definition
and the demo application are not here; the reports describe the endpoints each reproducer
expects, which is what a reader needs to check the claims.

## The nine

| CVE | Advisory | CWE | Vendor severity | Reproduced |
|---|---|---|---|---|
| [CVE-2026-133636](report/CVE-2026-133636.md) | [S2-080](https://cwiki.apache.org/confluence/display/WW/S2-080) | CWE-346 | Low | yes |
| [CVE-2026-133637](report/CVE-2026-133637.md) | [S2-081](https://cwiki.apache.org/confluence/display/WW/S2-081) | CWE-917 | Moderate | yes — expression evaluation, not RCE |
| [CVE-2026-133638](report/CVE-2026-133638.md) | [S2-082](https://cwiki.apache.org/confluence/display/WW/S2-082) | CWE-352 | Moderate | **no** — see below |
| [CVE-2026-133639](report/CVE-2026-133639.md) | [S2-083](https://cwiki.apache.org/confluence/display/WW/S2-083) | CWE-79 | Low | yes |
| [CVE-2026-133640](report/CVE-2026-133640.md) | [S2-084](https://cwiki.apache.org/confluence/display/WW/S2-084) | CWE-405 | Moderate | yes — 8 B request, 100 029 B response |
| [CVE-2026-133641](report/CVE-2026-133641.md) | [S2-085](https://cwiki.apache.org/confluence/display/WW/S2-085) | CWE-405 | Moderate | yes — same via the number tag |
| [CVE-2026-133642](report/CVE-2026-133642.md) | [S2-086](https://cwiki.apache.org/confluence/display/WW/S2-086) | CWE-436 | Important | yes — path divergence shown, not an ACL bypass |
| [CVE-2026-133643](report/CVE-2026-133643.md) | [S2-087](https://cwiki.apache.org/confluence/display/WW/S2-087) | CWE-79 | Low | yes |
| [CVE-2026-133644](report/CVE-2026-133644.md) | [S2-088](https://cwiki.apache.org/confluence/display/WW/S2-088) | CWE-863 | Low | yes |

Severity is Apache's own wording. **No CVSS vector has been published for any of these as of
2026-12-01**, and none is asserted here — a score invented to fill the column would be worth
less than the empty space.

## Where it stops

Three entries need their limits stated plainly rather than buried in the report.

**CVE-2026-133638 is not reproduced, and is not claimed to be.** The defect is that the
Token interceptor is bypassed when it is declared *after* Execute and Wait — and that is a
property of the interceptor stack an application configures, present on both builds. The
7.4.0 → 7.5.0 change re-arms a validated token instead of generating a fresh one, which is
invisible unless an application validates a token and then reaches the wait branch in the
same request. That application shape is not in this lab. The report lists what was measured
and rejected as an explanation, and the reproducer deliberately exits non-zero on both builds
rather than being weakened until it passes.

**CVE-2026-133637 reaches expression evaluation, not command execution.** The trigger — a
constraint whose message template interpolates the submitted value — is declared by the lab
application, because hibernate-validator 9.0.1's stock `@Size` / `@Pattern` messages do not
interpolate. What that supplies is the precondition. The `getMessage()` → `getText()` path
that evaluates it is untouched vendor code. The OGNL allowlist is enabled in this lab, which
is why evaluation stops where it does.

**CVE-2026-133642 shows the path disagreement, not an access-control bypass.** Struts 7.4.0
derives its action path from the raw request URI while the container reports a normalised
one; the reproducer records the two disagreeing and the fixed build recording agreement. The
`/admin` mapping stays behind the container filter on both builds. The advisory is explicit
that authorization enforced inside Struts is not bypassed — claiming an ACL bypass here would
overstate a real finding.

## Reproducers and captures

```bash
# one CVE, one build; exits 0 only on a match
python3 poc/CVE-2026-133636.py --expect 7.4.0

# the reverse must fail, or the assertion is not testing anything
python3 poc/CVE-2026-133636.py --expect 7.5.0 --image struts:7.4.0    # exit 1
```

The reproducers need `requests` and a running lab image. `poc/labkit.py` holds the shared
plumbing: port discovery through `docker port` (never a hardcoded port), readiness through the
container's own health event, and the result table.

Each `captures/CVE-2026-1336XX.pcap` was taken host-side during the run its report describes.
The traffic is plain HTTP, so no keylog is needed. Each file holds **both halves** of the
differential, one per host port — so a merged capture shows the vulnerable request and the
fixed build's refusal of the same request side by side:

```bash
tshark -r captures/CVE-2026-133644.pcap -Y "http.request" \
       -T fields -e tcp.dstport -e http.request.method -e http.request.uri
```

## Evidence grading

Per report. In summary: the affected ranges, fix version and severity are grade **A** (vendor
advisory, matching the CNA record); the vulnerable code fragments are grade **A** (verbatim
from the published `-sources.jar` at the tag named in the report); the version differentials
are grade **A** (live, both builds, wire capture, images pinned by SHA-256). Claims about a
real deployment's exposure are **not claimed** — the demo application is synthetic, and what
an attacker actually gains depends on what a real action does and what else sits in its
interceptor stack.
