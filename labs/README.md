# Labs — reproductions of disclosed vulnerabilities

Everything under `labs/` is a **reproduction of someone else's disclosed vulnerability**.
Nothing here is an original finding, and nothing here should be cited as the place a
vulnerability was first published.

That distinction is the whole reason this directory is separate from `2026/`. A CVE
record's `references` field is supposed to point at where a finding first appeared; if
reproductions sat beside original findings, that field would stop meaning anything and a
reviewer would have to take the author's word for which is which. `2026/` keeps its
original-findings rule. This directory holds the other thing: workbenches that let a third
party check a published claim against real traffic.

## What a lab entry contains

| Directory | Contents |
|---|---|
| `report/` | Per-CVE analysis: the vulnerable source with `file:line`, the request/response evidence, measured impact, and an explicit statement of what was not demonstrated |
| `poc/` | Per-CVE reproducer. Takes `--expect <version>`, exits 0 only when the observed behaviour matches the build under test, and carries a negative control in the same run where one exists |
| `captures/` | Per-CVE pcap of the actual run, captured host-side. Readable with no keylog where the traffic is plaintext |

Each report states the evidence grade for its own claims, and each pcap is the file the
report's payload section was written from — a report whose payload does not appear in its
own capture is broken, and that is checkable here rather than takeable on trust.

`report/` is the one row that has exceptions, and they are named rather than silently
absent: `drupal-11.3.21` and `geoserver-3.0.0` ship `poc/` and `captures/` without a
per-CVE analysis. An entry without one is weaker evidence than an entry with one, so the
absence is stated in that entry's own README and repeated in its line below.

The reverse also exists and is also named: `jira-10.3.26` ships a `report/` and a
reproducible `analysis/` without a `poc/`, because the target could not be brought up —
the vendor's licence gate. An entry with no reproducer cannot be checked by a reader the
way the others can, which is a real difference and not a matter of degree.

## Entries

- [`struts-s2088`](struts-s2088/) — Apache Struts S2-080 … S2-088, nine CVEs disclosed
  together on 2026-11-30. Reports, reproducers and captures only; the image and application
  source live with the lab environment, not here.
- [`trendnet-tew713re`](trendnet-tew713re/) — TRENDnet TEW-713RE firmware 1.02,
  CVE-2026-5183 and CVE-2026-5184. Runs the firmware's own `bin/goahead` under
  `qemu-mipsel`. **One release exists for this product and it is discontinued, so there is
  no fixed build to diff against** — see that entry's README for what carries the finding
  instead, and for a measured deviation from CVE-2026-5184's published payload.
- [`zoneminder-1.38`](zoneminder-1.38/) — ZoneMinder 1.38.1, four issues: CVE-2026-102607,
  CVE-2026-104198, and two that only ever received a GHSA
  (GHSA-vvw3-j4p4-4rgx, GHSA-pfph-4j9j-7cv7). Each reproducer runs against 1.38.1 and
  1.38.5, so this entry **does** carry a live differential. Two limits are stated in its
  README: 1.38.2 — the release one advisory names — was never published for amd64 and is
  not tested, and the fixed-build runs do not always isolate which of several fixes is
  responsible for the observed change.

- [`cacti-1.2.31`](cacti-1.2.31/) — Cacti 1.2.31, the public "4HTTP2ROOT" chain:
  anonymous guest to command execution in four requests. **No CVE and no fixed
  release**, so `--expect clean` is a negative control (guest user disabled), not a
  patched build — see that entry's README for what that does and does not prove. The
  verified impact is shell as `www-data`, not root; the public name overstates it and
  the report says so.
- [`vite-8.4.0`](vite-8.4.0/) — Vite dev server, CVE-2026-140098 /
  GHSA-qppr-rxr4-jjq2: two unauthenticated GETs make 8.4.0-beta.1 return a file
  outside `server.fs.allow`. 8.4.0-beta.2 is the fixed build and both are run, so the
  entry carries a live differential — **but the trigger request answers 200 on both
  builds**, and only the follow-up read differs; a test that checks the trigger would
  call both vulnerable. Two further limits are stated in its README: `server.fs.deny`
  is *not* bypassed (a real constraint on the claim, tested), and the fix is read from
  the released source rather than isolated by bisection.

- [`django-5.2.19`](django-5.2.19/) — Django 5.2.19 and **the whole 5.2.20 security
  release**: seven CVEs, six reproduced and differenced on two builds, one (132809)
  reported as not reproduced with the measurement that stopped it. **CVE-2026-132092**:
  an ordinary report endpoint whose selectable columns and range bounds come from the
  query string makes `batch_process_rhs` pair the wrong parameter with a placeholder,
  and a `UNION` reaches PostgreSQL inside a quoted identifier. **Only the `range` half is
  reproduced** — the advisory also names `in`, which is unreachable in stock Django
  for two independent reasons stated in the report. No fixed-build image: the patch is
  evidenced by the released diff and by the `ValueError` the same request raises on
  5.2.20. A sqlite lab would report the wrong verdict in both directions, so
  PostgreSQL is required and lives in the same image. **CVE-2026-124827**: a
  `RasterField` data definition reaches `capi.create_ds` with an attacker-chosen `name`,
  so GDAL creates or truncates a file at that path; on 5.2.19 the write lands and the
  target's own media route serves the attacker's bytes back, on 5.2.20 it is refused.
  This one needs PostGIS (not just PostgreSQL) and has both builds — `django-gis:5.2.19`
  and `django-gis:5.2.20`. **CVE-2026-115868** (XSS in `truncatechars_html` when the
  text fits the limit exactly), **CVE-2026-125673** (cache key collision via dot
  segments), **CVE-2026-119642** (`pk` alias bypasses the admin changelist's relational
  whitelist) and **CVE-2026-127929** (a reverse accessor does the same) all ride in the
  GIS image, so they cost no extra build. Two images rather than one because 132092
  needs no GIS extension and is a third of the size. Images and build contexts live with
  the lab environment (`docker-images-export/django-5.2.19.tar`,
  `django-gis-5.2.19{,.20}.tar` and their `-build/` directories), not here.

- [`wavlink-wn530be1-a`](wavlink-wn530be1-a/) — WAVLINK WL-WN530BE1-A firmware
  M30BE1_V251117, six CVEs: CVE-2026-120198, CVE-2026-113802, CVE-2026-109109 and
  the VulDB trio CVE-2026-140040 / 140041 / 140042. Runs the
  vendor's own `lighttpd`, `bin/ioos` and `ExportAllSettings.cgi` unmodified. **All
  three 10.0-rated ones are published as unauthenticated; the two `ioos` command
  injections are not** — lighttpd's `mod_proxy` overwrites the `IP-FROM` header the
  claimed bypass depends on, so they need a real token, and the measured log shows
  the caller's peer address winning over the forged one. The CGI overflow genuinely
  is unauthenticated, because the `strcpy` at `0x1097c` precedes the auth IPC call at
  `0x109dc`. Three
  further limits are stated in its README: no fixed build exists to diff against,
  CVE-2026-109109 turns out to be two defects (an unchecked `strstr` crash at any
  length, separate from the length-driven overflow), and no controlled PC was
  established, so it is a crash and not RCE. The three 1400xx CVEs are published
  as `AV:N` and are likewise not: all three need a session token. Two of them come
  with a narrow input budget that is itself the finding — `port_forward`'s `name`
  is capped at 15 bytes, too small to reach any HTTP-served write path, so that
  entry reports `PARTIAL` and leaves the execution gap visible instead of closing
  it with a `docker exec`; `mac_filter`'s `mac` field is exactly 32 bytes, so a
  payload one byte off reads as a non-vulnerable build.

- [`praisonaiui-0.3.154`](praisonaiui-0.3.154/) — PraisonAIUI `aiui` < 0.3.155,
  CVE-2026-140348: `AuthEnforcementMiddleware` gates the path prefix `/api/`
  while the same handlers are mounted unprefixed, so `AUTH_ENFORCE=true` closes
  `/api/sessions` and leaves `/sessions`, `/run`, `/agents` and `/teams` open.
  **The advisory names four routes; fourteen unprefixed handlers answer**, and
  the entry lists all of them with content types so an SPA-catch-all 200 is not
  counted as a handler. Carries a live differential — 0.3.154 and 0.3.155 from
  one Dockerfile, both captured. Two limits are stated in its README: `VC:H` is
  supported but `VI:H` is only conditional on the deployed agent holding tools,
  and `/v1/*` is reachable yet 503 in this image because the layer it wraps is
  absent. The execution proof requires the stub model's own prefix in the reply,
  because the provider's no-agent fallback echoes the input without calling a
  model and would otherwise pass.

- [`drupal-11.3.21`](drupal-11.3.21/) — Drupal 11.3.21, CVE-2026-132165 /
  SA-CORE-2026-017 ("Fail2Install"). An anonymous `GET /core/install.php` reaches the
  configure-site form when three error paths in `install.core.inc` swallow a database
  failure, and the form writes **user 1** — so the attacker sets the administrator
  account instead of creating one. CWE-636, not failing securely. Carries a live
  differential: 11.3.22 rejects the same request with `AlreadyInstalledException`, and
  the control row shows the old `admin/admin` credentials stop working. **The
  precondition is scaffolded and the README says so**: `LAB_MODE=stuck` plants
  `install_task=install_install_profile`, and the resource-exhaustion race that
  manufactures that state remotely (PostgreSQL `max_connections`, TIME_WAIT via
  `authorize.php`) is *not* implemented or verified. The SQLite → `.php` →
  `__halt_compiler()` RCE path is likewise not reproduced, because this image uses
  PostgreSQL. The advisory says "site takeover or remote code execution"; the first
  is what the PoC proves.

- [`geoserver-3.0.0`](geoserver-3.0.0/) — GeoServer 3.0.0, five pre-auth CVEs disclosed
  together on 2026-11-23 (129244, 129243, 120705, 129245, 129242), chaining from a stored
  query to JDBC deserialisation RCE; fixed in 3.0.2 / 2.28.6 / 2.27.7. **This entry has
  no `report/`** — the other eight carry a per-CVE analysis with `file:line`, and this one
  ships the PoC, the split captures and an index instead. The gap is stated in its README
  rather than papered over. Two properties of the captures are worth knowing before
  reading them: the files are cut from one 209-frame source, so **frame numbers restart at
  1 in every split file** and only the "source frame range" column refers to the original;
  and the `05a`/`05b` boundary falls **inside** a request — `payload.properties`'s PUT line
  is `05a`'s last frame and its response is `05b`'s first, so the payload is checked
  byte-for-byte against the unsplit `05_CVE-2026-129242` capture, not the split one.
  `02` and `03` overlap by 8 frames on purpose: the 129243 bypass *is* the precondition
  for 120705, so both CVEs share one CreateStoredQuery.

- [`zimbra-10.1.20`](zimbra-10.1.20/) — Zimbra Collaboration 10.1.20, CVE-2026-93648: a
  calendar invitation's `ORGANIZER` address is written through `innerHTML` when the
  recipient opens **Propose New Time**, so an unauthenticated SMTP sender gets script into
  the victim's Classic-client session. Two sinks on one view
  (`ZmFreeBusySchedulerView.js:447` via the `calendar.Appointment#AttendeeName` template,
  and `:1024` via string concatenation); `AjxEmailAddress.prototype.toString` does RFC 5322
  quote-escaping and **no HTML encoding**, while the same compiled template encodes
  `data.organizer` correctly for the appointment summary at `Appointment.template.js:1057`
  — the vendor has the escaper and does not apply it here. `proposeNewTime` takes its
  `else` branch when the invitation has no appointment id, so **no pre-existing meeting is
  required** and the lab does not create one. **There is no differential**: 10.1.20 and
  10.1.21 are byte-identical at the vulnerable function and the advisory's range runs to
  10.1.22 with no fixed release, so the headline evidence grade is source (`A`) plus
  measured execution (`B`), not a patched build. The two verdicts are deliberately split:
  `poc/poc.py` is a *reflection* verdict (stdlib only, unauthenticated SMTP delivery plus
  the organizer returning with its handler intact) and `poc/browser_verify.py` is the
  *execution* verdict (Playwright drives Propose New Time; control row must stay clean).
  The target is the community FOSS rebuild of 10.1.20 — genuine tagged source, **not** a
  Synacor-signed NE installer — and its README and report both say so. Install runs at
  first boot, because `docker build` supplies `/etc/hosts` read-only with hostname
  `localhost` and `install.sh`'s `checkRequired` has no skip flag; no `--hostname` and no
  capability is used. Under Rosetta `zmcontrol status` reports `mta Stopped` while postfix
  is listening and delivering, because `zmamavisdctl` matches its child by `ps axo` field
  position and the `/run/rosetta/rosetta` argv prefix moves the name out of that field —
  so nothing in the lab reads it, and the `HEALTHCHECK` requests the Classic client's own
  entry point instead.

- [`jira-10.3.26`](jira-10.3.26/) — Jira Software Data Center 10.3.26,
  CVE-2026-21607 / GHSA-gp6r-fg39-2rw4: Atlassian's "Path Traversal (Arbitrary
  Read/Write)", CVSS 4.0 8.7, fixed in 10.3.27. **Fix located, exploit not
  reproduced — this entry has no `poc/` and no `captures/`, and says so.** The
  advisory and both Jira issues behind it carry no technical detail, so the fix
  was isolated by three-way class diff over the vendor images (10.3.25 / .26 /
  .27): one new class, `ServletResourcePaths`, with six call sites, of which the
  only one that reads a file is the mail inline-image path
  (`MailAttachments$ImageAttachment.openImageResource` ← a priority's stored icon
  URL). The reproduction stopped at Jira DC's licence gate — the PostgreSQL step
  of the setup wizard completes and every route afterwards is still `302`/`503`.
  Three things this entry records for the next attempt: `TemplateImageServlet` at
  `/secure/templateimage/*` is byte-identical across all three builds and has the
  same un-normalised `getPathInfo()` join; the container was OOM-killed on
  restart at Jira's default 2 GB heap; and **CVE-2026-21606, from the same
  bulletin, fits the pre-auth `/download/resources/*` webresource guard far
  better and was not tested**.

- [`litellm-1.82.0`](litellm-1.82.0/) — BerriAI LiteLLM proxy 1.82.0, CVE-2026-145676 /
  GHSA-69x8-hrgq-fjj8: `LiteLLM_UserTable.password` holds an unsalted SHA-256 digest and
  `/v2/login` accepts a login when the **submitted string** equals that column, so the
  stored digest is the credential — no cracking step exists. Reproduced end to end: a
  non-admin key reads another user's digest from `GET /spend/users`, posts it, and gets a
  session JWT carrying a freshly minted `sk-` virtual key for the victim which then
  authenticates as them; 1.83.0 returns the row with no `password` and refuses the replay.
  **Three corrections to the advisory, measured.** The digest reaches the column through
  `/onboarding/claim_token` (`hash_token(token=data.password)`), not the admin UI — the
  shipped `_next` bundle posts passwords in the clear, and its only SHA-256 is the MCP OAuth
  PKCE challenge. `/user/info` answers 403 to the cross-user read on *both* builds, so of
  the three endpoints the advisory names, `/spend/users` is the one that answers. And the
  1.83.0 fix has three independent parts (compare `sha256(input)`, strip `password` from
  responses, store scrypt), any one of which breaks the chain alone. The lab had to correct
  its own model twice before it could measure this: every intermediate finding is recorded
  in the report rather than only the final one.

- [`litellm-1.84.0`](litellm-1.84.0/) — BerriAI LiteLLM proxy 1.84.0, CVE-2026-145674 /
  GHSA-hhww-mrg2-969h: IdP claims are serialised with `json.dumps`, which does not escape
  `</`, and interpolated into an inline `<script>` on the unauthenticated
  `/sso/debug/callback`, so a claim carrying a closing script tag and a following one closes
  the block and runs in the proxy's origin. Reproduced **in a real browser**: the injected
  script ran and a benign claim in the same browser on the same page did not; 1.85.0 does
  not execute. Two measured details the advisory does not say: `/sso/debug/callback` has no
  licence gate while its sibling `/sso/debug/login` answers 403, and **the payload cannot
  contain a double quote** — the claim is serialised as a JSON string, so `"` comes back as
  `\"`, and `\"` inside a script body is a parse error rather than a string opener; a
  payload of `window.X="executed"` produces the script tag and never runs it. That is the
  difference between a reflection and an execution and it cost a round of measurement here.

- [`litellm-1.88.5`](litellm-1.88.5/) — BerriAI LiteLLM proxy 1.88.5, CVE-2026-145673 /
  GHSA-g5ff-637f-6q2m: `/utils/transform_request`'s blocklist lists `vertex_credentials`
  and omits `vertex_ai_credentials`, which the Vertex transformer also reads
  (`main.py:3503-3506`), so an authenticated caller supplies a Google `external_account`
  credential whose `credential_source.file` google-auth opens and POSTs to the credential's
  `token_url`. Both capabilities in the advisory's title are reproduced — arbitrary file
  read, and command execution via `credential_source.executable` — with the verdict read off
  a sink's bytes rather than the proxy's error. **Two corrections to the advisory, both
  measured.** The RCE half is gated on `GOOGLE_EXTERNAL_ACCOUNT_ALLOW_EXECUTABLES=1`, read
  by google-auth, not by LiteLLM: unset, the credential still reaches google-auth and is
  refused there, so a vulnerable build is file-read-only by default and `poc/exec_probe.py`
  reports three states rather than two. And the 1.88.6 patch — one line adding the field —
  is undone wholesale by `general_settings.allow_client_side_credentials: true`, which is
  the documented way to permit client-supplied credentials: measured, 1.88.6 with that flag
  set reproduces, exit 0, same PoC. The lab's own trap worth knowing: `--deliver-url` must
  be the container-side sink address, because the host-published port means the proxy dials
  a closed port inside its own netns and the run reads exactly like "not vulnerable".

- [`litellm-1.106.4`](litellm-1.106.4/) — BerriAI LiteLLM proxy 1.106.4,
  CVE-2026-145672 / GHSA-w4c7-34wj-hqm8. **Status: code path confirmed, network exploit not
  reproduced**, and the entry is filed under that verdict rather than the flattering one.
  `get_gcs_logging_config()` in 1.106.4 read a caller-named path out of
  `standard_callback_dynamic_params` and built a Vertex instance from it; 1.106.5 deletes
  that branch. Measured with an in-process probe across two version pairs, the canary file's
  contents reach the credential's `token_url` on 1.103.9 and 1.106.4 and not on 1.103.10 or
  1.106.5. What could not be shown is a request that reaches the params: the field is in
  `_request_blocked_callback_params` and is stripped from the body and every client metadata
  slot by `_strip_client_callback_credentials` — with and without
  `allow_client_side_credentials: true` — and `GCSBucketLogger.__init__` refuses without an
  Enterprise licence. Manufacturing a licence would test a configuration no customer runs,
  so the entry says what is missing instead. It has no `captures/`: there is no network
  exchange to record, and a pcap of the probe's own sink call would be the harness.

- [`litellm-1.106.8`](litellm-1.106.8/) — BerriAI LiteLLM proxy 1.106.8,
  CVE-2026-145671 / GHSA-2rwg-2wh4-7c4f: the request-body blocklist omits the six Azure
  Entra credential parameters, so an authenticated caller sets `tenant_id` to
  `os.environ/<NAME>` and the proxy resolves it through `get_secret` and hands the value to
  the Azure SDK as a tenant ID, which quotes it back inside an authority URL
  (`llms/azure/common_utils.py:124` → `ClientSecretCredential` → CWE-209). **The
  disclosure is narrower than the advisory says, and the narrowing is the entry's
  finding.** `LITELLM_MASTER_KEY` — the advisory's headline impact, "full proxy
  administrator control" — is not disclosable: the client-facing error passes through a
  shape-based redactor (`litellm_core_utils/secret_redaction.py`) that turns any `sk-…`
  into the literal `REDACTED`, and a `postgresql://user:pass@host` `DATABASE_URL` with it.
  Only **one** of the six parameters is a read primitive; `client_id`/`client_secret` set
  to a secret reference leak nothing. What does come back is any env var whose value is
  URL-safe alphanumerics/`.-` matching no redactor pattern — hex tokens, UUIDs, Stripe- and
  Slack-shaped keys. Report §8 puts every measured shape on one table. The differential is
  real: 1.106.9 answers `Rejected Request: tenant_id holds a secret reference…` even with
  `allow_client_side_credentials: true`. Two properties of the lab worth knowing: the
  vendor `CMD` is `--port 4000` alone so a config file in the image is **never read** and
  `/v1/models` answers 200 with an empty list while everything looks alive — the image
  extends `CMD` with `--config` and the `HEALTHCHECK` asks for the model list, not
  `/health/liveliness`; and Postgres is **embedded**, because a DB-less proxy answers
  `No connected db.` for *any* bearer token, making the advisory's "the attacker is
  authenticated" prerequisite vacuous.

- [`litellm-1.106.11`](litellm-1.106.11/) — BerriAI LiteLLM proxy 1.106.11,
  CVE-2026-145675 / GHSA-4xm2-x5g5-wc8q: `_can_user_query_key_info` tests
  `key_info.user_id == user_api_key_dict.user_id`, and a key created without a `user_id` has
  `None` on both sides, so `None == None` authorizes any userless key to read any other
  userless key's record across teams. Reproduced end to end: a key on `team-attacker` read
  the `team-victim` key's alias, team, `max_budget` and a metadata canary; 1.106.12 answers
  403. The fix is one term, `(key_info.user_id and …)`. The PoC asserts three things a
  weaker test would miss — that the record read is the victim's and not the attacker's, that
  the token itself is never echoed, and that a non-userless key is not readable — so a build
  that simply returned everything to everyone would fail rather than pass. Postgres is
  embedded because the bug is a comparison against a table column; `/key/generate` also
  requires the two teams to exist first, and the lab creates them before the keys.

- [`dolibarr_24_0_4`](dolibarr_24_0_4/) — Dolibarr 24.0.4, three reports rather than one.
  CVE-2026-142691 (published by VulnCheck): an unauthenticated write into any directory the
  web process reaches, by uploading to the WebDAV public dir and then moving the file with a
  `Destination` header the server never authorises. Reproducing it needs
  `DAV_ALLOW_PUBLIC_DIR` on, which is off by default and which the vendor's own vector marks
  `AT:P`; the lab turns it on and says so rather than presenting a default install as
  vulnerable. `report/Dolibarr-24.0.4-hashp.md` covers a second, un-CVE'd issue found here —
  an unauthenticated file read via an emptied `hashp` whose fix (PR #44033) reached
  `master` but never the 24.0 branch; no CVE matches it, and the class resembles
  CVE-2026-89013 only up to that record's "before 24.0.1". `report/post-24.0.4-fixes.md`
  reads three post-release commits the vendor labelled "FIX" and separates the one real
  vulnerability from two functional bugs. **Deviation worth flagging:** `poc/poc.py` closes
  its on-disk read-back through a caller-supplied `--exec docker exec …`, where the wavlink
  entry prints the same gap as `PARTIAL` instead. The captures verify against
  `captures/captures.sha256`.

- [`Edimax_BR_6288ACL`](Edimax_BR_6288ACL/) — EDIMAX BR-6288ACL firmware 1.12, which the
  vendor never superseded for this model, so there is a vulnerable build and no fixed one to
  diff against. This lab emulates the **real vendor binary**: `bin/webs` in the container is
  the byte-for-byte `bOA 0.94.14rc21` MIPS-I big-endian executable from the official 1.12
  image under `qemu-user`, with `system()` children running the firmware's own MIPS `/bin/sh`.
  CVE-2026-145768: `tftpsIP` reaches an unescaped `sprintf` and then `system()` before any
  auth check, and runs twice per request because the same pair is repeated with `md5file`.
  `report/four-more-cves.md` measures four further reported IDs and finds **two execute and
  two do not** — CVE-2026-145767 (`/goform/formAccept`, `submit-url`) and CVE-2026-145769
  (`/goform/formWlanMP`, `e2pTxFreqOffset`) run as root, while CVE-2026-145770 and
  CVE-2026-145771 land a stored value on a sink that never executes. **Two gaps in the
  entry:** `captures/captures.sha256` covers five pcaps but not `CVE-2026-145768.pcap`, and
  the README links `docker/EXTRACT.md` plus four `imgs/*.png` that are not in the directory.

- [`Edimax_EW7478APC`](Edimax_EW7478APC/) — EDIMAX EW-7478APC firmware 1.04, one emulation
  image and 14 measured CVEs rather than 14 labs. CVE-2026-19959 is a stack overflow in the
  vendor `webs` daemon: a long `pppUserName` to `/goform/formWanTcpipSetup` overwrites the
  saved return address, and `si_addr` tracks the payload byte for byte, which is the proof of
  *control*; no shell was built, and the entry says so instead of implying one. Auth is
  **required** — the circulated public PoC omits the header, gets 401, and never enters the
  handler, which is a correction to that PoC. `report/CVE-2026-suite.md` walks the other 13
  records one by one: five run as root, four overflow the daemon, and two do not reproduce.
  **That suite went through three passes and the first two were wrong**; `report/gates.md`
  holds the per-handler gate chains and `report/methodology.md` holds what changed. Layout
  deviates from the convention: reproducers sit in the entry root instead of `poc/`, the
  captures sit in `evidence/`, and **none of the 13 pcaps has a `.sha256`**.

- [`totolink_a7100ru_v74cu2313`](totolink_a7100ru_v74cu2313/) — TOTOLINK A7100RU
  v7.4cu.2313_B20191024. Unauthenticated command injection as root in
  `/cgi-bin/cstecgi.cgi` action `exportOvpn`, parameter `Username`, which reaches
  `snprintf(cmd, 0x100, "openvpn-cert build_user %s config", value)` and then `system()`
  with no quoting; exploitation and read-back are plain HTTP. 38 reproducers under `poc/`
  and 60 pcaps under `evidence/` across four probe batches. **This is the weakest entry in
  the directory and the gaps are load-bearing:** it has no `report/` at all, its README
  (written in Chinese) links `REPORT.md`, `EXTRACT.md`, `REPORT-batch2.md`,
  `REPORT-batch3.md`, `REPORT-batch4.md`, `probe.py`, `probe2.py`, `probe3.py`,
  `run-capture.sh` and `poc-batch4/CVE-2026-5678.py` — **none of which exist in the
  repository** — and no pcap has a `.sha256`. Read it as a reproducer collection, not as a
  report; the drupal and geoserver entries are the only other ones without a per-CVE
  analysis, and they state the absence themselves, which this one does not.

## Rules for adding one

1. **Provenance is stated in the first paragraph.** Which vendor advisory, which CVE, which
   fix version. Not "we found" — the vendor did.
2. **The differential is the deliverable.** A reproduction shows the vulnerable build doing
   the thing and the fixed build refusing it. Where a control exists (a second endpoint that
   must behave identically on both builds, a request that must be rejected on both), it runs
   in the same capture, so a difference cannot be blamed on the harness.
3. **A negative result is published as a negative result.** If the two builds turn out
   indistinguishable, the entry says so and shows what was measured. Tightening the claim
   until it passes converts an honest gap into a false one.
4. **No CVSS unless one was published.** Vendor severity words (Low / Moderate / Important)
   are quoted as the vendor's; a vector is not invented to fill the space.
5. **What is scaffolded is named.** If the trigger condition had to be declared by the lab
   application rather than inherited from the framework's defaults, the report says which
   part is the lab's and which part is untouched vendor code.
