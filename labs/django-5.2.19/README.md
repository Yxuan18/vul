# Django 5.2.19 — the 5.2.20 security release, CVE by CVE

Django 5.2.20 shipped on 2026-12-02 with seven security fixes. 5.2.19 is
vulnerable to all seven, and this directory covers them. They live together
because they share a build, not because they share a mechanism — six distinct
defects across the ORM, the template engine, the cache, the GIS layer and the
admin. None was found here.

| CVE | What it is | Severity | Image | Report |
|---|---|---|---|---|
| CVE-2026-132092 | `range` / `in` lookup SQL injection | high | `django:5.2.19` | [`report/`](report/CVE-2026-132092.md) |
| CVE-2026-124827 | `RasterField` server-side file write → code execution | high 8.7 | `django-gis:5.2.19` | [`report/`](report/CVE-2026-124827.md) |
| CVE-2026-115868 | XSS in `truncatechars_html` | moderate 6.1 | `django-gis:5.2.19` | [`report/`](report/CVE-2026-115868.md) |
| CVE-2026-125673 | cache poisoning via dot segments | low 3.7 | `django-gis:5.2.19` | [`report/`](report/CVE-2026-125673.md) |
| CVE-2026-119642 | admin changelist leak via the `pk` alias | low 2.7 | `django-gis:5.2.19` | [`report/`](report/CVE-2026-119642.md) |
| CVE-2026-127929 | admin changelist leak via reverse relations | low 2.7 | `django-gis:5.2.19` | [`report/`](report/CVE-2026-127929.md) |
| CVE-2026-132809 | `OGRGeometry.wkb` heap overflow | low 5.3 | — | [`report/`](report/CVE-2026-132809.md) |

**Six are reproduced and differenced on two real builds. One is not.**
CVE-2026-132809 needs a geometry whose WKB exceeds 4 GiB before the size
truncation can undersize the buffer; measured here, 210 MB of geometry already
costs 0.81 GiB of RSS and a union over it is OOM-killed against ~1.9 GB
available. The report carries the mechanism, the measurement that stopped the
attempt, and the gap — it does not dress up an unreached sink as a finding.

Two images, for one reason: CVE-2026-132092 needs a database but no GIS
extension, and a plain PostgreSQL image is a third of the size of the GIS one.
Everything else is in `django-gis:*` because the admin, template and cache
defects ride along in the same application, and the GIS one has to be there
anyway for CVE-2026-124827.

Both are Path A entries: the vulnerable code is upstream Django, so the genuine
part is the interpreter's copy of `django/`, installed from the pinned sdist.
The lab's own views are named as scaffolding in each report.


## What each lab shows

### CVE-2026-132092 — `range` lookup SQL injection

Two request-controlled inputs to an ordinary report endpoint make Django 5.2.19
build a query whose parameters no longer line up with its placeholders; the
misalignment lets a parameter land inside a quoted identifier and reach
PostgreSQL as SQL.

```bash
docker run -itdP --name djlab django:5.2.19
PORT=$(docker port djlab 8000/tcp | head -1 | sed 's/.*://')

python3 poc/poc.py -u "http://127.0.0.1:$PORT"      # exit 0
```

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

### CVE-2026-124827 — `RasterField` server-side file write

`RasterField` has no `formfield()` override, so the admin renders it as a free-text
`CharField`. The string submitted there is stored verbatim and converted to a
`GDALRaster` on read; `GDALRaster.__init__` passes the definition's `name` to
GDAL's `create_ds`, which creates a file at that path with attacker-chosen
content.

```bash
docker run -itdP --name gislab django-gis:5.2.19
PORT=$(docker port gislab 8000/tcp | sed 's/.*://')

python3 poc/CVE-2026-124827.py -u "http://127.0.0.1:$PORT" --expect vulnerable  # exit 0
```

Measured on 5.2.19, driving both the admin form and a JSON ingest endpoint:

```
  admin  exploit   non-MEM definition with absolute name  HTTP 200 Select layer to change…  OK
  admin  exploit   written bytes served back              HTTP 200 MARKER RETURNED          OK
  admin  exploit   served bytes carry a PNM header        framing matches                   OK
  api    exploit   non-MEM definition with absolute name  HTTP 200 saved id=11              OK
  api    exploit   written bytes served back              HTTP 200 MARKER RETURNED          OK
  api    exploit   served bytes carry a PNM header        framing matches                   OK

HEADLINE: VULNERABLE -- the data definition named an absolute path, GDAL created
the file there, and the target served the attacker's bytes back from it.
```

The verdict is the *content* of the written file, fetched from the target's own
media route — not a 200 from the write endpoint, which only says the request was
accepted. The same script against `django-gis:5.2.20` with `--expect patched`
reports NOT VULNERABLE and exits 0; against the vulnerable build it exits 1.

**`PR:L` holds for the default configuration only.** The only entry point present
without application code is the admin, and that needs a staff account. The JSON
endpoint the PoC also drives is the lab's own scaffolding; reaching the bug that
way is unauthenticated, and the report says so rather than letting it strengthen
the advisory's rating. Which half is Django's and which is the lab's is set out in
§8 of the report.

### CVE-2026-115868 — XSS in `truncatechars_html`

`TruncateCharsHTMLParser.process` appends the input to its output **without
escaping** on one branch: when the text is fully consumed and its length equals
the truncation limit — that is, when nothing is actually truncated. Every other
path through the parser escapes.

```bash
python3 poc/CVE-2026-115868.py -u "http://127.0.0.1:$PORT" --expect vulnerable  # exit 0
```

```
5.2.19   'x"yaaaaa' -> <span title="x"yaaaaa">profile</span>          raw quote
5.2.20   'x"yaaaaa' -> <span title="x&quot;yaaaaa">profile</span>     escaped
```

The lab's template renders the filter inside a `title=` attribute, which is the
advisory's stated precondition, and disables autoescaping — because with
autoescaping on, the input is already `&quot;` when the filter sees it, the
character counter measures entities, and the defect is unreachable. That
template is scaffolding and the report says so.

### CVE-2026-125673 — cache poisoning via dot segments

`build_absolute_uri()` routed a schemeless location through `urljoin()`, which
**resolves** `.` and `..`. The cache middleware keys on that URI, so two paths a
proxy treats as different resources collapse onto one cache entry.

```
5.2.19   key(/a/../b/) == key(/b/)          collide;  uri(/a/../b/) = http://host/b/
5.2.20   key(/a/../b/) != key(/b/)          distinct; uri(/a/../b/) = http://host/a/../b/
```

Django's resolver strips dot segments before any view runs, so the lab's
diagnostic view takes the raw path as a query parameter and reconstructs the
request object a proxy would forward. The key derivation is Django's own
`learn_cache_key` / `get_cache_key`; the reconstruction is scaffolding.

### CVE-2026-119642 / CVE-2026-127929 — admin changelist leaks

The same guard, `ModelAdmin.lookup_allowed`, reached two ways.

**`pk` alias.** `get_field("pk")` raises `FieldDoesNotExist`, so the walk stops,
the relation count stays under the threshold, and the lookup is allowed
unconditionally — including the traversal `pk` was standing in for:

```
5.2.19   person__name__isnull=False  -> DisallowedModelAdminLookup
         pk__name__isnull=False      -> allowed, 1 row
         pk__name__isnull=True       -> allowed, 0 rows
5.2.20   both spellings              -> refused
```

**Reverse relations.** A reverse accessor steps to another model without
incrementing the hop count:

```
5.2.19   country__isnull=True/False  -> permitted, 0 vs 1 rows
5.2.20   all four probes             -> refused
```

Both are enumeration oracles, both need only `is_staff` plus a view permission,
and both are driven by a `labviewer` account the entrypoint creates with view
permission and no more.

**One measurement worth carrying forward:** `lookup_allowed` allowing a lookup
does not mean the lookup executes. `pk__salary__gt` is allowed on 5.2.19 and then
raises `FieldError` in the ORM, which the changelist turns into an error page —
no traversal, no leak. `__gt` on a reverse relation behaves the same way, which
is why the upstream test's own `country__gt` does not enumerate. Only a lookup
that is *both* allowed and executable is exploitable; `isnull` and a traversal to
a field on the related model are the shapes that work.

### CVE-2026-132809 — not reproduced

`OGRGeometry.wkb` allocates from `capi.get_wkbsize`, whose ctypes prototype
declares `restype = c_int` against a GDAL function returning `size_t`. A geometry
over 4 GiB gets its size truncated and the buffer undersized — but the geometry
has to exist first. Measured here: 210 MB of WKB costs 0.81 GiB RSS, and a union
over it is OOM-killed against ~1.9 GB available; 4 GiB would need on the order of
16 GiB resident. No PoC, no capture. The report gives the mechanism, the
measurement, and what closing the gap would take.

`poc/` uses only the standard library and needs no access to the container.

## Where the images are

Each image is packed at `docker-images-export/<app>-<version>.tar` with a
`.sha256` beside it; load with `docker load -i` before the run. Each build
context sits next to its tar (`django-5.2.19-build/`, `django-gis-5.2.19-build/`),
not in this directory, following the same split as `vite-8.4.0`: what is here is
the evidence, what is next door is the environment. That split is why a reader can
check this entry without rebuilding anything, and why the source is kept where the
archive is rather than deleted with it.

## What is here

| Directory | Contents |
|---|---|
| `poc/poc.py` | CVE-2026-132092 reproducer. `-u` required, exit `0` verified / `1` not vulnerable / `2` inconclusive |
| `poc/CVE-2026-124827.py` | CVE-2026-124827 reproducer, same interface plus `--expect vulnerable\|patched` and `--entry admin\|api\|both` |
| `poc/CVE-2026-115868.py` | CVE-2026-115868 reproducer, `-u` and `--expect` |
| `poc/CVE-2026-125673.py` | CVE-2026-125673 reproducer, `-u` and `--expect` |
| `poc/CVE-2026-119642.py` | CVE-2026-119642 reproducer; logs in as `labviewer`, `-u` and `--expect` |
| `poc/CVE-2026-127929.py` | CVE-2026-127929 reproducer; logs in as `labviewer`, `-u` and `--expect` |
| `captures/` | One pcap per reproduced CVE, each with a `.sha256`: `run.py` → 132092, `run_124827.py` → 124827, `run_batch.py` → 115868 / 125673 / 119642 / 127929. No pcap for 132809 — it was not reproduced. |
| `report/` | Seven reports, one per CVE: vulnerable source with `file:line`, the measured differential, and what was not demonstrated |

### Running all of them

```bash
docker run -itdP --name gis19 django-gis:5.2.19
docker run -itdP --name gis20 django-gis:5.2.20
P19=$(docker port gis19 8000/tcp | sed 's/.*://')
P20=$(docker port gis20 8000/tcp | sed 's/.*://')

for c in 115868 119642 124827 125673 127929; do
  python3 poc/CVE-2026-$c.py -u "http://127.0.0.1:$P19" --expect vulnerable
  python3 poc/CVE-2026-$c.py -u "http://127.0.0.1:$P20" --expect patched
done    # all ten exit 0
```

Wait for the app, not the port: `docker logs -f gis19 | grep -m1 'starting gunicorn'`.

## Constraints worth knowing before reading the reports

- **PostgreSQL, not SQLite** (132092). SQLite rejects the mismatch with its own
  error on both builds, so a sqlite lab reports the wrong verdict.
- **PostGIS, not just PostgreSQL** (124827). A `RasterField` needs a backend whose
  `supports_raster` is true, and the `raster` type lives in a separate extension
  from the geometry one: `CREATE EXTENSION postgis` alone leaves `migrate` failing
  with `type "raster" does not exist`.
- **One container per lab.** The database lives in the image and is started by the
  entrypoint; there is no compose file and no second container.
- **Only the `range` half of 132092 is reproduced.** The advisory also names `in`,
  which is unreachable in stock Django for two independent reasons — see that
  report.
- **Both builds exist for the five GIS-image CVEs** (`django-gis:5.2.19` and
  `:5.2.20`), so every differential is measured on two containers, in both
  directions: `--expect vulnerable` exits 0 on 5.2.19 and 1 on 5.2.20, and
  `--expect patched` the reverse. For 132092 only the vulnerable build was
  containerised; its patch is evidenced by the released diff and by the
  `ValueError` the same request raises on 5.2.20.
- **Capture runs inside the container** for every CVE here. Docker Desktop's port forwarder
  keeps the traffic off the host's `lo0`; a host capture produced a valid pcap with
  zero packets. `run_124827.py` also refuses to keep a capture that is missing any
  request it issued or either marker — `tcpdump` needs `-U`, and a `SIGINT` before
  the flush silently drops most of the frames.
