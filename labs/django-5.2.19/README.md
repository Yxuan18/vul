# CVE-2026-132092 — Django `range` lookup SQL injection

Two request-controlled inputs to an ordinary report endpoint make Django 5.2.19
build a query whose parameters no longer line up with its placeholders; the
misalignment lets a parameter land inside a quoted identifier and reach
PostgreSQL as SQL. Fixed in 5.2.20. Published by the Django Security Team on
2026-12-02; not found here. Analysis in
[`report/CVE-2026-132092.md`](report/CVE-2026-132092.md).

## What the lab shows

```bash
docker run -itdP --name djlab django:5.2.19
PORT=$(docker port djlab 8000/tcp | head -1 | sed 's/.*://')

python3 poc/poc.py -u "http://127.0.0.1:$PORT"      # exit 0
```

The image is packed at `docker-images-export/django-5.2.19.tar`; load it with
`docker load -i` before the run. Its build context — the application, the
entrypoint and the pinned sdist — sits beside the tar as
`docker-images-export/django-5.2.19-build/`, not in this directory, following the
same split as `vite-8.4.0`: what is here is the evidence, what is next door is the
environment. That split is why a reader can check this entry without rebuilding
anything, and why the source is kept where the archive is rather than deleted with
it.

Measured on the run this entry was written from:

```
  request                                              observed                   expected                             verdict
  ----------------------------------------------------------------------------------------------------------------------------
  control   endpoint answers (2 bounds, plain column)  HTTP 200 3 rows            HTTP 200 rows                        OK
  control   plain column returns fixture rows          berlin,lima,oslo           berlin,lima,oslo                     OK
  control   percent alias alone (2 bounds)             HTTP 400 ProgrammingError  request refused (no rows)            OK
  exploit   payload (3 bounds + percent alias)         HTTP 200 MARKER RETURNED   HTTP 200 'lab-fixture-value-9f2c41'  OK
  control   3 bounds, benign third value               HTTP 200 marker absent     HTTP 200 marker absent               OK

HEADLINE: CONFIRMED -- a surplus range bound carried SQL into the statement and the
response returned a value the endpoint never selects.
```

The marker is a fixture row in `lab_secret`, a table the endpoint never selects
from. It reaches the response through the injected `UNION`; the statement
PostgreSQL actually parsed is in the report.

`poc/` uses only the standard library and needs no access to the container.

## What is here

| Directory | Contents |
|---|---|
| `poc/poc.py` | Reproducer. `-u` required, exit `0` verified / `1` not vulnerable / `2` inconclusive |
| `captures/` | `CVE-2026-132092.pcap` — both requests and both responses, plus `run.py` that produces it |
| `report/` | Per-CVE analysis: vulnerable source with `file:line`, the parsed statement, measured impact, and what was not demonstrated |

## Constraints worth knowing before reading the report

- **PostgreSQL, not SQLite.** SQLite rejects the mismatch with its own error on
  both builds, so a sqlite lab reports the wrong verdict. The database lives in
  the same image and is started by the entrypoint; there is no compose file and
  no second container.
- **Only the `range` half is reproduced.** The advisory also names `in`, which is
  unreachable in stock Django for two independent reasons — see the report.
- **No fixed-build image.** The patch is evidenced by the released diff and by
  the `ValueError` the same request raises on 5.2.20, not by a second container.
- **Capture runs inside the container.** Docker Desktop's port forwarder keeps
  the traffic off the host's `lo0`; a host capture produced a valid pcap with zero
  packets. The report says what that cost and how the script detects it.
