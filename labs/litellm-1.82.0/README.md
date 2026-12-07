# litellm-1.82.0 — CVE-2026-145676

Reproduction of **CVE-2026-145676** / GHSA-69x8-hrgq-fjj8, an authentication bypass in
LiteLLM's `/v2/login` that lets an authenticated user log in as someone else by replaying a
stored password digest. The finding is BerriAI's. Fixed in 1.83.0.

The stored value reaches the column through the **invitation flow**, and that detail is what
this entry had to correct. `/user/new` takes no password; `/user/update` in 1.82.0 stores
what it is given verbatim; `/onboarding/claim_token` is the endpoint that runs
`hash_token(token=data.password)` and writes the SHA-256 digest into
`LiteLLM_UserTable.password`. `authenticate_user()` then accepts a login when the
**submitted string** equals that column, so the digest is the credential.

An earlier draft of this lab said the admin UI hashes in the browser. It does not: the
shipped UI posts `{username, password}` verbatim to `/v2/login`, `/user/new` and
`/user/update`, and the only SHA-256 in that bundle is the MCP OAuth PKCE challenge. The
claim was checked against `_next/static/chunks` in the published sdist and dropped.

Two things make this entry different from the others in the batch:

- **There is no published image for 1.82.0 or 1.83.0.** Measured: `ghcr.io/v2/berriai/litellm/manifests/v1.82.0`
  and `…/v1.83.0` both answer 404 with a valid anonymous pull token, and the tag list has no
  `v1.82.*`/`v1.83.*` entry. The lab builds from the published PyPI artifact, using the
  vendor's own `docker/build_from_pip/Dockerfile.build_from_pip` as the recipe.
  `chat/docker-images-export/litellm-1.82.0-build/Dockerfile` names every deviation.
- **The chain can break at its first step, and that is a real result.** 1.83.0 both changes
  the comparison and strips `password` from `/user/info`. The PoC reports which step failed
  rather than flattening everything into "not vulnerable".

## What is here

| Path | What it is |
|---|---|
| `report/CVE-2026-145676.md` | the analysis: source coordinates, the chain, evidence grading |
| `poc/poc.py` | the four-step chain, each step asserted separately |
| `captures/run.py` | capture driver |
| `captures/CVE-2026-145676.pcap` | both `/v2/login` calls and the `/user/info` read, `.sha256` beside it |

Build contexts live outside the repo, in
`chat/docker-images-export/litellm-1.82.0-build/` and `litellm-1.83.0-build/`, including
`Dockerfile.capture` for the sidecar.

## Run it

```bash
cd docker-images-export/litellm-1.82.0-build
docker build -t litellm:1.82.0 .          # from PyPI; no vendor image exists

docker run -itdP --name l82 -e LITELLM_MASTER_KEY='sk-master-LABMASTERKEY93' litellm:1.82.0

# the entrypoint creates two unrelated low-privilege users, sets the victim's
# password through /invitation/new + /onboarding/claim_token, and leaves the
# attacker's key in the container. Copying it out is setup, not evidence.
docker cp l82:/tmp/attacker_key.json /tmp/a.json

python3 poc/poc.py -u "http://127.0.0.1:$(docker port l82 4000/tcp | sed 's/.*://')" \
  --victim-password 'lab-victim-password-1' \
  --attacker-key "$(python3 -c 'import json;print(json.load(open("/tmp/a.json"))["key"])')" \
  --setup invitation --expect vulnerable
```

Exit codes: **0** reproduced, **1** not vulnerable, **2** inconclusive. Against 1.83.0, pass
`--expect patched`.

## Four things a reader should know

**The column's shape is asserted, not assumed.** `--setup` says which pre-state the lab was
seeded with, and the PoC reads the column back through `/user/info` and checks it is the
shape that setup implies — `sha256` 64-hex for `invitation`, plaintext for the other. A lab
that seeded the wrong state, or a build that hashed it differently, returns INCONCLUSIVE
rather than a pass. Without that row this PoC would happily "reproduce" a plaintext-storage
bug and file it under the wrong CVE.

**`--setup plaintext` is a different, lesser bug and is kept separate.** `/user/update` in
1.82.0 stores the submitted string verbatim, so an admin who set a password that way left it
readable. That is plaintext storage and it is not what the advisory describes; mixing the two
would let the weaker finding borrow the stronger one's write-up. The two runs are recorded
separately in the report.

**`/user/new` silently ignores `password`.** Measured on both builds: `NewUserRequest` has no
`password` field, so pydantic drops it and the user is created unable to log in, with no
error. This is why the lab uses the invitation flow rather than a one-shot create.

**The digest is read with the attacker's key, not the victim's.** The advisory's `PR:L` is an
authenticated but unprivileged caller. Reading the record with the victim's own session would
prove nothing about who can do it, so the lab creates a second, unrelated low-privilege user
and hands the PoC that key. Both users are internal, not admins: the impact is escalation, so
the victim has to be worth escalating to and the attacker must not already have the
privilege.
