# litellm-1.106.11 — CVE-2026-145675

Reproduction of **CVE-2026-145675** / [GHSA-4xm2-x5g5-wc8q](https://github.com/BerriAI/litellm/security/advisories/GHSA-4xm2-x5g5-wc8q),
an authorization flaw in LiteLLM's `/key/info`: the ownership test compares
`key_info.user_id` with the caller's `user_id`, and a key created without a user has `None`
on both sides. `None == None` is true, so any userless key can read any other userless
key's record, across teams. The finding is BerriAI's. Fixed in 1.106.12.

The fix is one term — `(key_info.user_id and key_info.user_id == …)` — and it is the
difference between `RESULT 0 REPRODUCED` on 1.106.11 and a 403 on 1.106.12.

## What is here

| Path | What it is |
|---|---|
| `report/CVE-2026-145675.md` | the analysis: source coordinates, the predicate, evidence grading |
| `poc/poc.py` | the PoC. Attacker's key, victim's hash, verdict read over HTTP |
| `captures/run.py` | capture driver |
| `captures/CVE-2026-145675.pcap` | 21 packets, `.sha256` beside it |

Build contexts live outside the repo, in
`chat/docker-images-export/litellm-1.106.11-build/` and `litellm-1.106.12-build/`,
including `Dockerfile.capture`.

## Run it

```bash
cd docker-images-export/litellm-1.106.11-build && docker build -t litellm:1.106.11 .

docker run -itdP --name l11 \
  -e LITELLM_MASTER_KEY='sk-master-LABMASTERKEY93' litellm:1.106.11

# the entrypoint creates both keys through /key/generate and leaves them in the
# container; copying them out is setup, not evidence
docker cp l11:/tmp/victim_key.json /tmp/v.json
docker cp l11:/tmp/attacker_key.json /tmp/a.json

python3 poc/poc.py -u "http://127.0.0.1:$(docker port l11 4000/tcp | sed 's/.*://')" \
  --attacker-key "$(python3 -c 'import json;print(json.load(open("/tmp/a.json"))["key"])')" \
  --victim-key   "$(python3 -c 'import json;print(json.load(open("/tmp/v.json"))["key"])')" \
  --expect vulnerable
```

Exit codes: **0** reproduced, **1** not vulnerable, **2** inconclusive. Against the patched
build, build from `litellm-1.106.12-build`, pass `--expect patched`, and the same PoC
exits 1.

## Three things a reader should know

**Both keys must be userless.** That is the condition the bug depends on. The lab's
`make-keys.py` creates two teams first — `/key/generate` with an unknown `team_id` fails
with `Team doesn't exist in db` and creates nothing — then two keys with no `user_id` and
refuses to continue if either gets one. A lab that gave either key a `user_id` would test
the wrong predicate and report the patched behaviour on the vulnerable build.

**The database is embedded, and here it is the subject.** This CVE is about rows: a key
table with two userless entries. Without a database there are no rows and no bug. The DB
is internal to the container, so `docker run -itdP` is still the whole invocation.

**The attacker gets the hash, not the key.** `key` on `/key/info` is the SHA-256 of the key
value. The PoC computes it from the victim key the lab created. That is the strongest
position for an attacker and it is stated as an assumption in the report's §7 — how an
attacker obtains the hash is not measured here and not claimed.
