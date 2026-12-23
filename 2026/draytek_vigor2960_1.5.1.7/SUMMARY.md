# Hunt Summary — DrayTek Vigor2960 1.5.1.7 (round 2, deeper coverage)

- Workspace: `/home/kali/ai/draytek_vigor2960_1.5.1.7_hunt2/` (`hunt/` is the hunt workspace; this is not a repro-delivery directory).
- Round 1 archive (read-only): `/home/kali/ai/draytek_vigor2960_1.5.1.7_build/hunt/` (28 items, 4 findings).
- Round 1 delivery (untouched): `/home/kali/ai/draytek_vigor2960_1.5.1.7/`.
- Date: 2026-12-21 (UTC).
- Status: complete — 20/20 items terminal, `HUNT_PLAN: PASS items=20 workers=4`, `HUNT_CHECK: PASS 8/8`, all evidence bundles sealed and verified.

## 1. Target, Scope, Authorization

- Target: `http://127.0.0.1:18096` (local Docker emulation of DrayTek Vigor2960 1.5.1.7, local build image `draytek-vigor2960:1.5.1.7`, container `vigor2960-1517`, `-p 127.0.0.1:18096:80`).
- `hunt/scope.json`: `authorization_confirmed: true`; `allowed_hosts: ["127.0.0.1", "localhost"]`; `allowed_ports: [18096]`; `allowed_schemes: ["http"]`; `max_requests_per_minute: 300`; `allowed_read_roots` include the build directory, the 1.5.1.6 builds and this workspace.
- The scope file was created once after the container was up and never modified; sha256 `74c322d2748e40d79dfb8efd6e9f916b74d34be86d76a4f54806daccc0579b9e` (same `scope_sha256` in every sealed event).
- Credentials: firmware factory default admin credentials (username/password `admin`/`admin`, known from the build handoff), used only against the local emulation. The derived `SESSION_ID_VIGOR` cookie value used in probe commands is not written into any file; the `hunt_probe.py` event store redacts it to `[REDACTED]`.
- All HTTP probing went through `hunt_probe.py` (scope-enforced, proxy-disabled, per-request rate limit, redacted evidence). No external network access was made (the outbound registration path of `activate.cgi` was deliberately left untested because it leaves scope).

## 2. Inventory Coverage (this round)

- Items: 20 total — `AS-015`..`AS-025` (11 attack surfaces) and `FP-015`..`FP-017`, `FP-019`..`FP-024` (9 feature points; `FP-018` not used). All are terminal:
  - **done: 18**
  - **blocked: 2** (`AS-017` lighttpd reverse proxy — backend daemons absent; `FP-023` password change/reboot — dynamic testing disabled by rule)
  - **not-applicable: 0**
  - **pending/in-progress: 0**
- Round-1 items (28, `AS-001`..`AS-014`, `FP-001`..`FP-014`) remain in the round-1 archive and were not repeated; only the 4 round-1 UNVERIFIED items were re-tested under `FP-024` and `FP-021`.
- Gate: `HUNT_PLAN: PASS items=20 workers=4` (from `hunt-plan-check.sh --root /home/kali/ai/draytek_vigor2960_1.5.1.7_hunt2`).

### 2.1 The 46 previously-untouched actions — all covered

Round 1 never sent a request for these 46 entries from `work/actions17_full.json` (verified against the 606 events of the round-1 evidence tree; list in `work/missing_actions.txt`). All are covered this round:

| Action(s) | Covered by | Outcome |
|---|---|---|
| `commandTable` | W2 `AS-019` | none (injection rejected); SUSPECTED CSRF (Referer existence-only check) |
| `related_rename_table`, `uci_add_table_avm` | W2 `AS-022` | none (sanitized/validated; `uci_add_table_avm` has no shell call, write path not exercised) |
| `get_config`, `get_config_grouping`, `get_multiconfig`, `get_multisubconfig`, `get_mixconfigoptions`, `get_valuelist`, `configcount` | W2 `FP-016` | none (unknown `config` reproduces round-1 `VULN-unknown-config-crash`, not new) |
| `get_sysloglist`, `dumpSyslog`, `get_cert_content`, `sms_log_export`, `get_items` | W2 `FP-021` | **`VULN-cert-content-injection` CONFIRMED** (`get_cert_content`); `dumpSyslog` SUSPECTED; others none |
| `autodiscovery_clear`, `autodiscovery_account`, `update_url_lib` | W2 `FP-022` | none |
| `pingtrace`, `packet_monitor`, `ldap_search_dn` | W3 `AS-020` | **`VULN-ldap-search-dn-cmdinj` CONFIRMED**; **`VULN-pingtrace-null-param-crash` CONFIRMED**; `packet_monitor` none |
| `download_ovpn`, `doCfgExport`, `doswmbackup`, `download_auto_backup_config`, `getSyslogFile` | W3 `AS-023` | **`VULN-cfgexport-path-traversal` CONFIRMED** (`doCfgExport`); `getSyslogFile` SUSPECTED; others protected/rejected |
| `setup_cacertificate`, `sign_cacertificate`, `SendTestInform`, `check_openvpn_cert`, `doCertificate` | W3 `FP-020` | **`VULN-openvpn-cert-cmdinj` CONFIRMED** (`check_openvpn_cert`); others none/SUSPECTED |
| `status_init`, `get_inbound_pri`, `get_wan_ipalias`, `vpnconnectedstatus`, `vpndiallist` | W4 `FP-017` | **`VULN-wanipalias-null-deref` CONFIRMED** (`get_wan_ipalias`); others none |
| `doIPSec`, `doPPTP`, `doPPPoE`, `doubf`, `doL2TP`, `doOpenVPN`, `doSSLTunnel`, `doGRETunnel` | W4 `FP-019` | none (sanitized + single-quoted templates); `doSSLTunnel` times out (script hangs 20 s, timing oracle unusable) |
| `pwchange`, `reboot` | W4 `FP-023` | blocked (dynamic disabled); static: single-quote escaping / sanitizer, no injection |
| `langlist`, `get_RSA_Key`, `/tmp/rsa` | W1 `AS-018` | `langlist` none (unauthenticated, constant command); `get_RSA_Key` SUSPECTED CWE-326 (512-bit RSA modulus, unauthenticated); `/tmp/rsa` is not an action |
| `verifyImg` | W1 `FP-015` | none (admin session required, constant command, no parameter surface) |

## 3. Workers

- Requested/effective: 4 / 4 (`hunt.subagents=4`, `agent.max_subagents=5` → no degradation), all 4 `vul:vuln-hunter` workers launched in parallel, each isolated to its own report `hunt/agents/worker-N.md` and evidence `hunt/evidence/worker-N-*/`.
- `hunt/plan.json` assigns all 20 items mutually exclusively: W1 = `AS-015, AS-016, AS-017, AS-018, FP-015`; W2 = `AS-019, AS-022, FP-016, FP-021, FP-022`; W3 = `AS-020, AS-021, AS-023, FP-020`; W4 = `AS-024, AS-025, FP-017, FP-019, FP-023, FP-024`.

### Worker summaries

- **W1** (`hunt/agents/worker-1.md`): `activate.cgi` deep dive (static capstone of the 55732-byte CGI + 9 probes, 4 crashes) → new CONFIRMED unauthenticated NULL deref; static-resource and reverse-proxy surface (proxy blocked); unauthenticated actions (`langlist`, `get_RSA_Key` → SUSPECTED 512-bit RSA); `verifyImg` none.
- **W2** (`hunt/agents/worker-2.md`): `commandTable` (106 command templates extracted, injection rejected, Referer-only CSRF suspicion); JSON write actions; `get_config` family (reproduces round-1 crash only); log/export actions → **`get_cert_content` CONFIRMED command injection + path traversal**; `dumpSyslog` SUSPECTED; autodiscovery/update_url_lib none.
- **W3** (`hunt/agents/worker-3.md`): diagnostic scripts → **`ldap_search_dn` CONFIRMED command injection**, **`pingtrace` CONFIRMED NULL-deref crash**, `packet_monitor` none; upload-route other fields none; download/export actions → **`doCfgExport` CONFIRMED arbitrary file read**; certificates → **`check_openvpn_cert` CONFIRMED command injection**, `get_cert_content` (cross-reference, covered under W2's FP-021), others none.
- **W4** (`hunt/agents/worker-4.md`): HTTP header sinks (`HTTP_HOST` reaches a `popen` but lighttpd host validation turns it into 400 → REJECTED in this deployment); UI-only actions none; status/init actions → **`get_wan_ipalias` CONFIRMED NULL-deref crash**; VPN dial actions none; `pwchange`/`reboot` blocked; round-1 UNVERIFIED re-tests → **`check_file_exist` CONFIRMED NULL-deref crash**, `cfgimport keyword_object` blocked (hang), APM actions blocked (status -5).

## 4. Confirmed Findings (8)

| ID | Title | CVSS / severity | Item(s) | Report |
|---|---|---|---|---|
| `VULN-ldap-search-dn-cmdinj` | `ldap_search_dn` `server_ip` OS command injection (single `&` survives sanitizer, `eval` in `/etc/ldap_search_dn.sh`) | 7.2 HIGH (CWE-78, `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) | AS-020 (W3) | `hunt/findings/VULN-ldap-search-dn-cmdinj.md` |
| `VULN-cert-content-injection` | `get_cert_content` `name` OS command injection and path traversal | 7.2 HIGH (CWE-78 + CWE-22, `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) | FP-021 (W2) | `hunt/findings/VULN-cert-content-injection.md` |
| `VULN-cfgexport-path-traversal` | `doCfgExport` `option` path traversal — arbitrary file read | 4.9 MEDIUM (CWE-22, `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:N/A:N`) | AS-023 (W3) | `hunt/findings/VULN-cfgexport-path-traversal.md` |
| `VULN-openvpn-cert-cmdinj` | `check_openvpn_cert` `server_ca` / `server_cert` OS command injection | 7.2 HIGH (CWE-78, `AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) | FP-020 (W3) | `hunt/findings/VULN-openvpn-cert-cmdinj.md` |
| `VULN-activate-cgi-null-deref` | Unauthenticated NULL pointer dereference in `activate.cgi` (missing `mac`) | 5.3 MEDIUM (CWE-476, `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`) | AS-015 (W1) | `hunt/findings/VULN-activate-cgi-null-deref.md` |
| `VULN-pingtrace-null-param-crash` | Authenticated NULL pointer dereference in `pingtrace` (missing `type` or `config`) | 2.7 LOW (CWE-476, `AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L`) | AS-020 (W3) | `hunt/findings/VULN-pingtrace-null-param-crash.md` |
| `VULN-wanipalias-null-deref` | Authenticated NULL pointer dereference in `get_wan_ipalias` (unknown `table`) | 2.7 LOW (CWE-476, `AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L`) | FP-017 (W4) | `hunt/findings/VULN-wanipalias-null-deref.md` |
| `VULN-checkfileexist-null-deref` | Authenticated NULL pointer dereference in `check_file_exist` (unknown `upload_config`) | 2.7 LOW (CWE-476, `AV:N/AC:L/PR:H/UI:N/S:U/C:N/I:N/A:L`) | FP-024 (W4) | `hunt/findings/VULN-checkfileexist-null-deref.md` |

All 8 are main-agent re-verified with fresh `hunt_probe.py` control/trigger(/context) events under the current scope; crash findings were validated by a before/after `grep -c "uncaught target signal 11"` on the container lighttpd log plus timestamp alignment (noise from the 4 concurrent workers was gone by then).

## 5. Evidence Manifests

Each manifest verified with `hunt_evidence.py verify`:

| Report ID | Manifest | `HUNT_EVIDENCE` |
|---|---|---|
| `VULN-ldap-search-dn-cmdinj` | `hunt/evidence/VULN-ldap-search-dn-cmdinj/manifest.json` | `PASS files=3` |
| `VULN-cert-content-injection` | `hunt/evidence/VULN-cert-content-injection/manifest.json` | `PASS files=5` |
| `VULN-cfgexport-path-traversal` | `hunt/evidence/VULN-cfgexport-path-traversal/manifest.json` | `PASS files=4` |
| `VULN-openvpn-cert-cmdinj` | `hunt/evidence/VULN-openvpn-cert-cmdinj/manifest.json` | `PASS files=4` |
| `VULN-activate-cgi-null-deref` | `hunt/evidence/VULN-activate-cgi-null-deref/manifest.json` | `PASS files=3` |
| `VULN-pingtrace-null-param-crash` | `hunt/evidence/VULN-pingtrace-null-param-crash/manifest.json` | `PASS files=4` |
| `VULN-wanipalias-null-deref` | `hunt/evidence/VULN-wanipalias-null-deref/manifest.json` | `PASS files=3` |
| `VULN-checkfileexist-null-deref` | `hunt/evidence/VULN-checkfileexist-null-deref/manifest.json` | `PASS files=3` |

- The four crash bundles also carry a non-event file `container-log-excerpt.txt` (lighttpd log lines from the container), which is referenced from each report and is not part of the sealed event manifest.
- Superseded leftovers kept for traceability: `hunt/evidence/VULN-cert-content-path-traversal/` (4 events, replaced by `VULN-cert-content-injection`), `hunt/evidence/smoke-*` (main-agent smoke probes), and the worker bundles `hunt/evidence/worker-*`.
- Report gate: `HUNT_CHECK: PASS 8/8` (from `hunt-check.sh --root … hunt/findings/*.md`).

## 6. Unconfirmed Candidates (SUSPECTED / REJECTED — no CVE-ready report)

SUSPECTED (listed here only):

- `get_RSA_Key` (AS-018, W1): unauthenticated action returns a 512-bit RSA modulus; each call appears to regenerate a key pair and leave `/tmp/rsa/private_key_*` mode 0644 in the container. Candidate CWE-326 (inadequate encryption strength). Not written up because the protocol's private-key use and the real device's file permissions were not confirmed, and the modulus is a public value.
- `dumpSyslog` (FP-021, W2): `option` is formatted into `/tmp/%s` and `rm %s` is unquoted; a value containing spaces (e.g. `option=wu2sp two`) produced a split `rm` in the container log. Possible arbitrary file deletion with crafted path; not proven to be exploitable beyond removing temp paths.
- `commandTable` CSRF (AS-019, W2): `HTTP_REFERER` must merely be present (any cross-origin value passes) to reach the command dispatcher; `parameter` is whitelisted so no injection. Low-value CSRF.
- `getSyslogFile` (AS-023, W3): path traversal suspicion; `/data/log` does not exist in the emulation so the handler returns nothing.
- `doCertificate` (AS-023/FP-020, W3): static suspicion only.
- `HTTP_HOST` header sink (AS-024, W4): `HTTP_HOST` is interpolated unquoted into `popen("/sbin/auth_check.sh Interface %s %s")` (callers 0x18d74 / 0x2c0fc), but lighttpd 1.4.35 host validation (vaddr 0x219f4) rejects every shell metacharacter with HTTP 400 in this deployment → REJECTED here, SUSPECTED if the front-end changes.
- `apmconfigbackup` / `apmmapdownload` (AS-021, W3) and `apm_interval_log` (FP-024, W4): static path-join suspicions (`/data/apm/files/%s/%s.apcfg` with only `/`/`..` substring checks on some paths); the emulation lacks `/data/apm/files` and the APM daemon, responses are status -5.
- `doSSLTunnel` (FP-019, W4): the action hangs the CGI for ~20 s; timing-based injection oracle not usable, no evidence.

REJECTED (tested, negative):

- `commandTable` `parameter` injection (whitelist 0xbb94), `pingtrace` `config`/`table` injection (0xad38 + 0xe9bc), `pingtrace` `alias` injection (single-quoted, script has no `eval`), `packet_monitor` (6 params sanitized, no eval), `autodiscovery_*` (0xad38), `rename_table`/`modifyrow`/`related_rename_table` (0xad38 + 0xbde0), `get_config` family with `../`/`'`/`;` (only reproduces the round-1 unknown-config crash), APM/CVM upload routes (0xec50 / 0xb010 escaping; round-1 findings), `upload_config` injection in `check_file_exist` (status -2), VPN dial actions (single-quoted templates), `activate.cgi` `%00` path truncation (404), lighttpd path traversal probes (all 404), `/clear_conntrack.sh` (served as static text, not executed).

## 7. Blocked / Not-applicable

| Item | Status | Reason |
|---|---|---|
| `AS-017` lighttpd reverse proxy routes | blocked | `/webshell`, `/cgi-bin/ssl*`, `/cvmrpc`, `/apmrpc` are proxied without authentication by lighttpd rules, but the backend daemons (127.0.0.1:4200/56800/56801/56802) are not running in the emulation; all responses are 500 with `Connection refused` / `proxy disabled 22` in the log. Needs a real device or started daemons. |
| `FP-023` `pwchange` / `reboot` | blocked | Dynamic testing disabled by task rule (no credential changes, no reboots). Static: `pwchange` template `(echo '%s';sleep 1;echo '%s'; sleep 1)|passwd admin ...` with 0xb010 single-quote escaping; `reboot` passes 0xad38 and is single-quoted — no injection found statically. |
| `FP-024` `cfgimport keyword_object` (sub-item) | blocked / UNVERIFIED | Upload parses and writes `/tmp/keyword_object.bak`, then `/sbin/import_keyword_object` hangs in `ipset`/`iptables` (`ipset v4.2: Couldn't verify kernel module version!`) for every payload including the short control → 30 s timeout independent of length. Round-1's "111 B vs 112 B" anomaly was not reproducible and is not treated as evidence. |
| `FP-024` `apm_interval_log`, `apm_check_cfg_bak_file_exist` | blocked | status -5; APM data files and daemon absent in the emulation. |
| `AS-015` full `ticket` path (outbound registration) | blocked (scope) | Completing the `activate.cgi` registration flow makes the CGI open an outbound TCP connection to the configured registration host (`myvigor.draytek.com:80`) — outside the lab scope; not tested. |

## 8. Prior-Art / Duplicate Check

- `hunt_prior_art.py` keyword queries (results in `work/prior_art_round2.txt`): `Vigor2960` (47 matches), `Vigor 2960` (showing 17/35), `DrayTek 2960` (0/35) → `HUNT_PRIOR_ART: OK matches=47 queries=3`.
- By-action queries (`work/prior_art_round2_byaction.txt`): 5 queries (ldap_search_dn, doCfgExport, get_cert_content, check_openvpn_cert, pingtrace) → `HUNT_PRIOR_ART: OK matches=4 queries=5`:
  - `CVE-2024-51304` — Vigor3900 1.5.1.3 `ldap_search_dn` command injection (different product).
  - `CVE-2024-51296` — Vigor3900 1.5.1.3 `pingtrace` command injection (different product and defect class).
  - `CVE-2026-71917`, `CVE-2026-71934` — VigorSwitch `pingtrace` command injection / buffer overflow (different product).
- Other relevant results from the Vigor2960 keyword list:
  - `CVE-2020-10823`..`CVE-2020-10826` — `activate.cgi` stack overflows / DEBUG command injection "before 1.5.1" (not the missing-parameter NULL deref reported here).
  - `CVE-2026-129453` — Vigor2960 ≤ 1.5.1.6, `check_file_exist`, argument `upload_name`, NULL pointer (score 9.9 in the NVD snippet; snippet truncated). Same handler, different argument — our `upload_config` path is related; flagged in the report as closely related prior art.
  - `CVE-2026-132140` — Vigor2960 ≤ 1.5.1.6, mainfunction.cgi "Apmcfg Upload" NULL pointer (different component).
  - `CVE-2026-129451` / `CVE-2026-155178` (`app_guest_export`), `CVE-2026-129449` (`swmconfigupload`), `CVE-2026-155181` (`doAPMUpload`), `CVE-2026-155182` (`cvmupload`), `CVE-2026-113391` (`uploadlangs`), etc. — other actions, no overlap with the 8 confirmed findings.
- Duplicate vs round 1: none of the 8 findings duplicates the 4 round-1 findings (`VULN-upload-file-param-cmdinj`, `VULN-session-token-predictable`, `VULN-login-nullptr-crash`, `VULN-unknown-config-crash`). The unknown-config crash reproduced under `FP-016` was attributed to the round-1 report and not re-reported.

## 9. Round-1 vs Round-2 Coverage Comparison

- Round 1: 28 items, 4 CONFIRMED findings, 606 evidence events; 46 of the 138 action-table entries never appeared in any round-1 request.
- Round 2: 20 new items, all 46 previously-untouched entries covered (45 actions + the non-action path `/tmp/rsa`), plus `activate.cgi` deep dive, static/www surface, lighttpd proxy rules, HTTP-header sinks, UI-only actions, and the round-1 UNVERIFIED re-tests (`FP-024`, `FP-021`).
- Round 2 adds 8 CONFIRMED findings: 4 high-impact command injection / arbitrary file read (ldap_search_dn, check_openvpn_cert, get_cert_content, doCfgExport) and 4 CWE-476 crashes (activate.cgi unauthenticated, pingtrace, get_wan_ipalias, check_file_exist).

## 10. Gates (verbatim last lines)

- `HUNT_PLAN: PASS items=20 workers=4`
- `HUNT_CHECK: PASS 8/8`
- `HUNT_EVIDENCE: PASS files=3|5|4|4|3|4|3|3` (per-manifest results above)

## 11. Next Steps

1. Submit the 8 reports (JSON blocks between `CVE_SUBMISSION_JSON:BEGIN/END` in `hunt/findings/*.md`); before submission run `hunt-check.sh --root . --check-urls --records-out records.json hunt/findings/*.md` once the references URLs are public.
2. Decide whether the 4 CWE-476 crashes should be merged into a single CNA request (same root-cause family) or submitted separately; `VULN-activate-cgi-null-deref` is unauthenticated and the most distinct of the four.
3. `VULN-checkfileexist-null-deref` should be cross-referenced with prior art `CVE-2026-129453` (same handler, `upload_name` argument) in any submission.
4. To confirm the remaining SUSPECTED items (`get_RSA_Key` 512-bit RSA, `dumpSyslog`, `getSyslogFile`, APM path joins, `HTTP_HOST` popen sink) a device or a fuller emulation is needed (daemons: APM/CVM/sslvpn; directories `/data/log`, `/data/apm`; a front-end that does not reject Host metacharacters).
5. No PCAP/nonce-level reproduction delivery was produced for these findings; if that is needed, move each confirmed finding into the repro-delivery workflow (`playbooks/vuln-reproduce.md`, separate project directory and `MANIFEST.json`).

## 12. Boundaries and Limitations

- Local Docker qemu-user emulation of the vendor ARM user-space (lighttpd + mainfunction.cgi + activate.cgi + factory config); no physical device was tested.
- The container was shared by 4 workers during data collection, so worker-side crash attribution relied on log timestamps and per-request signal-11 deltas; the final evidence bundles were re-captured by the main agent with no concurrent workers.
- Missing in the emulation and therefore untested: `/data/log`, `/data/apm`, APM/CVM/sslvpn daemons (hence `AS-017` blocked, several -5 responses), `/proc/uptime`.
- The lab-side `hunt_probe.py` rejected requests lacking a `Content-Type` header with 400 only because the default method with `--data` is GET; all final POST probes pass `--method POST` and `Content-Type: application/x-www-form-urlencoded`.
- During W4's `cfgimport` testing the container accumulated leftover processes (`mainfunction.cg`, `import_keyword_`, `keyword_object`) and files (`/fw/tmp/keyword_object.bak`, `/fw/tmp/cgilibX9WHK1`); the container was discarded after the round, so no host state persisted.
- The cookie value derived from the session-token formula was used only on command lines and is redacted in every stored event; no credential literal was written into reports or evidence.
- The plugin guard's hunt-scope mode keys off the shell cwd; the main agent kept its cwd outside the workspace, so scope enforcement for the main agent relied on always passing `--scope` to `hunt_probe.py` and on the `hunt_evidence.py` scope hash check rather than on the hook.
