# Jira Software Data Center 10.3.26 — CVE-2026-21607, fix located, reproduction not completed

Atlassian published CVE-2026-21607 / GHSA-gp6r-fg39-2rw4 on 2026-11-17 as a
"Path Traversal (Arbitrary Read/Write)" in Jira DC, CVSS 4.0 8.7, fixed in 10.3.27.
The advisory carries no technical detail and the two Jira issues behind it do not add
any. **This entry locates the fix from the vendor's own bytecode; it does not reproduce
an exploit, and it says so plainly rather than shipping a pcap of a licence wall.**
Analysis: [`report/CVE-2026-21607.md`](report/CVE-2026-21607.md).

## What is here

```
analysis/fix-locate.sh       three-way class diff over the vendor images; prints the fix set
analysis/service-trace.txt   the six call sites, traced from the new guard to a file read
analysis/diff-*.json         the raw diff data the report quotes
report/CVE-2026-21607.md     full analysis, evidence grades, and where it stopped
```

No `poc/`. No `captures/`. The absence is the finding: see "Why it stopped".

## What the fix is

`com.atlassian.jira.web.util.ServletResourcePaths` exists only in 10.3.27. It rejects a
string containing a backslash, `WEB-INF`, `META-INF`, or a `..` path segment, and
`isSafeResourcePath` additionally requires a leading `/` and rejects `%` and `;`.

Six classes call it, all changed in the fixing release. Four are administrator forms that
now refuse a traversal sequence in an icon URL. The one with a file read behind it is the
mail path:

```java
// MailAttachments$ImageAttachment, 10.3.27
if (!ServletResourcePaths.isSafeResourcePath(this.imagePath)
        || !MailAttachments.isImageMimeType(ctx.getMimeType(this.imagePath)))
    throw new IOException("Not an inlinable image resource");
```

The value comes from a priority's stored icon URL. That is the trace; whether an
unauthenticated attacker can set that value is exactly what was not established.

## Why it stopped

Jira DC will not finish its setup wizard without a licence key, and until the wizard
finishes it serves nothing but `/login.jsp`. Measured on 10.3.26: the PostgreSQL step
**did** complete (401 upgrade tasks, `dbconfig.xml` written), and every subsequent route
still answered `302` to setup or `503`. The licence step redirects to
`/login.jsp?permissionViolation=true`.

Two further obstacles, both measured:

- the container was **OOM-killed** (`ExitCode 137`) on restart — Jira's default heap is
  2 GB and the lab contract `docker run -itdP` carries no JVM tuning;
- the image is **2.21 GB** against this repo's 400 MB ceiling. The install tree alone is
  796 MB. Meeting the ceiling means deleting product code, and for this CVE that code is
  the finding.

## Two things worth carrying forward

**`TemplateImageServlet` at `/secure/templateimage/*` is byte-identical across 10.3.25,
10.3.26 and 10.3.27** and joins `request.getPathInfo()` onto a directory with no
normalisation. If it is exploitable it is a *different*, still-unfixed defect. Not tested,
not claimed — recorded so the next attempt does not rediscover it.

**CVE-2026-21606 looks more tractable than this one.** It was disclosed from the same
bulletin, its wording ("disclose protected resources outside declared resource
directories") fits the `atlassian-plugins-webresource` `isInDirectory()` guard added in
10.3.26 far better than 21607's mail path, and that guard sits behind
`/download/resources/*`, which needs no login. Testing it is a different CVE and was not
started.

## Evidence grade

**A** for the fix (vendor bytecode, three versions, reproducible script) and for the
environment findings. **B** for the call trace — read, not run. **C** for the
identification of this fix as CVE-2026-21607 specifically: it is elimination, not a
vendor statement. `PR:N` is neither supported nor contradicted here.

## Reproducing

```bash
docker pull atlassian/jira-software:10.3.25   # baseline
docker pull atlassian/jira-software:10.3.26   # vulnerable
docker pull atlassian/jira-software:10.3.27   # fixed
./analysis/fix-locate.sh /tmp/jira-diff
```

Requires `cfr.jar` from Maven Central; the report's §10 gives the URL and the manual
invocations.
