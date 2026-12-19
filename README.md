# vul

Two kinds of work, kept apart on purpose: original findings in `2026/`, reproductions of
other people's published vulnerabilities in `labs/`.

`2026/` holds bugs found by this repo's author, in code that had no public report of that
bug before. Each directory stands on its own as an advisory: reproduction, evidence, and an
explicit statement of what was and was not demonstrated.

`labs/` holds workbenches that let a third party check a *published* claim against real
traffic. Nothing there is an original finding, and nothing there should be cited as where a
vulnerability first appeared. See [`labs/README.md`](labs/README.md).

The separation is not etiquette. A CVE record's `references` field is supposed to point at
where a finding was first published; mixing reproductions into that list would make the
citation unreliable and leave a reviewer to take the author's word for which is which.

## Contents — original findings

| Entry | Target | Proposed CWE | Record |
|---|---|---|---|
| [`2026/trendnet-tew751dr-cgibin-bof`](2026/trendnet-tew751dr-cgibin-bof/README.md) | TRENDnet TEW-751DR v1, firmware 1.03B01 — `GENA_notify_init` in `htdocs/cgibin` | CWE-121 | CAN-2026-2045890 |
| [`2026/dlink-r15-hnap-login-dos`](2026/dlink-r15-hnap-login-dos/README.md) | D-Link R15 REVA, firmware 1.22 — HNAP `Login` dereferences unset request fields, unauthenticated `httpd` exit | CWE-476 | [submit 1123531](https://vuldb.com/submit/1123531) |
| [`2026/weison-yii2cms-rbac-anon-write`](2026/weison-yii2cms-rbac-anon-write/README.md) | weison-tech/yii2-cms 1.0.2 — `admin/rbac/*` exempt from the permission filter, anonymous permission grant | CWE-862 | CVE-2026-138097 / VDB-445015 — already published; this entry supports the record, it does not request one |
| [`2026/weison-yii2cms-indexcontroller-stale-acl`](2026/weison-yii2cms-indexcontroller-stale-acl/README.md) | weison-tech/yii2-cms 1.0.2 — `ArrayHelper::merge` discards `IndexController`'s `yii\filters\AccessControl` while its `rules` survive into the RBAC filter | CWE-863 | pending — vendor notified, CVE request to follow |
| [`2026/weison-yii2cms-rulename-instantiation`](2026/weison-yii2cms-rulename-instantiation/README.md) | weison-tech/yii2-cms 1.0.2 — `AuthItemModel::checkRule` instantiates a POSTed `ruleName` before the `Rule` type check | CWE-470 | pending — vendor notified, CVE request to follow |
| [`2026/yii2mod-editable-unserialize`](2026/yii2mod-editable-unserialize/README.md) | yii2mod/yii2-editable, master at `2020-01-04` — `EditableAction` unserialises the base64 `pk` POST parameter | CWE-502 | pending — vendor notified, CVE request to follow |
| [`2026/netis_mw5360`](2026/netis_mw5360/README.md) | Netis Systems MW5360, firmware V1.0.1.7563 — 65 unauthenticated findings (OS command injection, stack buffer overflow / RCE, out-of-bounds write, NULL pointer dereference, missing authentication) | CWE-78 / CWE-121 / CWE-787 / CWE-476 / CWE-306 (mixed) | CAN-2026-2057384 … CAN-2026-2057408 (25 of 65; 40 pending quota) |

## Contents — reproductions

| Lab | Covers | Provenance |
|---|---|---|
| [`labs/struts-s2088`](labs/struts-s2088/README.md) | Apache Struts S2-080 … S2-088, nine CVEs, fixed in 7.5.0 | Apache advisories, 2026-11-30 — not original findings |

## Inclusion criteria

A finding goes in only if all three hold:

1. **The author found it.** Not a reproduction of someone else's advisory, not a
   re-write of a vendor notice, not a packet capture of an exploit run against a
   box.
2. **The author can defend every claim in the text.** Where a capability was not
   demonstrated, the write-up says so and shows the measurement that stopped it.
   An entry that overstates its impact does not belong here, even if the
   underlying bug is real.
3. **The disclosure state is stated.** Whether the vendor was contacted, whether a
   CNA has the request, whether an ID has been assigned — written down, so a reader
   never has to guess how far along the process is.

Criterion 1 is the load-bearing one. The reason is not attribution etiquette: a
CVE record's `references` field may point at a page in this repo, and that field is
supposed to cite where a finding was first published. A directory that mixes
original findings with reproductions makes that citation unreliable, and a
reviewer then has to take the author's word for which is which.

## What does not belong in `2026/`

- Write-ups of other people's disclosed vulnerabilities, however detailed the
  reproduction and however much original root-cause analysis was added. Those go in
  `labs/`, whose README states the provenance in the first paragraph and keeps them out
  of the table above.
- Lab and environment work — container builds, emulation harnesses, capture
  splitting. These support a finding; they are not one. A lab that demonstrates a
  published vulnerability belongs in `labs/`; it never becomes an entry above.
- Tooling.

## About the record IDs

`CAN-2026-…` is a CNA-LR tracking number issued when a request is submitted. It is
not a CVE ID and does not appear in the CVE List; the ID changes if and when the
record is assigned and published. Entries here record whichever identifier is
current at the time of writing and are updated when it changes.

## Licence

MIT — see [`LICENSE`](LICENSE). The proof-of-concept code and the text are under
the same terms. Individual entries may carry their own copy of the licence; it is
the same grant.

## Using this material

The PoCs are written to be run against your own equipment or a lab copy of the
firmware. Nothing here is a scanner, and none of it is intended for hosts you do
not control or have written permission to test.
