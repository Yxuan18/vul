# litellm-1.106.8 — CVE-2026-145671

Reproduction of **CVE-2026-145671** / [GHSA-2rwg-2wh4-7c4f](https://github.com/BerriAI/litellm/security/advisories/GHSA-2rwg-2wh4-7c4f),
an incomplete request-body blocklist in the BerriAI LiteLLM proxy that lets an
authenticated caller make the proxy resolve an Azure Entra credential parameter as a
secret reference and return the resolved value inside an error message. The finding is
BerriAI's. Fixed in 1.106.9 (and again in 1.108.6, 1.109.1, 1.110.0-rc.2).

The lab reproduces it and then measures something the advisory does not: **the disclosure
is narrower than the advisory states.** `LITELLM_MASTER_KEY` — the advisory's headline
impact — is redacted before the response leaves the process, and only one of the six named
parameters is a read primitive. Both are demonstrated in the same PoC run as the leak.

## What is here

| Path | What it is |
|---|---|
| `report/CVE-2026-145671.md` | the analysis: source coordinates, attack path, condition matrix, evidence grading |
| `poc/poc.py` | the PoC. Drives the leak from outside the target and reads the answer back over HTTP |
| `captures/run.py` | capture driver — records the exchange as the target received it |
| `captures/CVE-2026-145671.pcap` | 51 packets, `.sha256` beside it |

Build context lives outside the repo, in `chat/docker-images-export/litellm-1.106.8-build/`
and `litellm-1.106.9-build/`, as with the other labs here — including
`Dockerfile.capture`, which the capture driver builds the sidecar from.

## Run it

```bash
cd docker-images-export/litellm-1.106.8-build && docker build -t litellm:1.106.8 .

docker run -itdP --name llabtest \
  -e LITELLM_MASTER_KEY='sk-master-LABMASTERKEY93' \
  -e LAB_TENANT_CANARY='0123456789abcdef0123456789abcdef' \
  -e LAB_URL_PASSWORD='postgresql://litellm:labpw99@db.internal:5432/x' \
  -e LAB_UNDERSCORE='canary_with_underscore' \
  litellm:1.106.8

python3 poc/poc.py -u "http://127.0.0.1:$(docker port llabtest 4000/tcp | sed 's/.*://')" \
  --master-key 'sk-master-LABMASTERKEY93' --expect vulnerable
```

Exit codes: **0** reproduced, **1** not vulnerable, **2** inconclusive.

Against the patched build, build from `litellm-1.106.9-build` and pass `--expect patched`;
the same PoC then exits 1.

## Two things a reader should know before trusting the verdict

**The launch contract holds.** `docker run -itdP litellm:1.106.8` and nothing else — no
compose, no sidecar, no capabilities, no `-v`. The one override is the image's `CMD`, and
it is required: the vendor `CMD` is `--port 4000` alone, so a config file in the image is
never read and `/v1/models` returns an empty list while everything looks healthy.

**The database is embedded, and that is not padding.** The advisory's prerequisites are an
Azure deployment and a caller with access to it. The second one needs the database: key
lookup is a DB read, so a DB-less proxy answers `{"error":{"message":"No connected db."}}`
to `/v1/chat/completions` for **any** bearer token — valid or not. Without it the lab would
show a vulnerability that appears to need no authentication at all, when the advisory says
it needs a key. Measured on the finished image: wrong key → 401, master key → the Azure
path. The DB is internal to the container; the launch contract is unchanged.

## The correction, in one paragraph

The advisory's description says an attacker can leak "secrets such as `LITELLM_MASTER_KEY`"
and that the impact includes "the database connection URL, provider API keys, and
`LITELLM_MASTER_KEY`". Measured on 1.106.8: the master key comes back as the literal string
`REDACTED`, and so does a `postgresql://user:pass@host` URL — LiteLLM runs a shape-based
redactor over every client-facing error string. What does come back is any environment
variable whose value is a URL-safe alphanumeric or `.-` string that matches none of the
redactor's patterns: hex tokens, UUIDs, Stripe- and Slack-shaped keys, long random
session tokens. That is a real disclosure. It is not the one the advisory leads with, and
the report's §8 puts every measured shape on one table so the boundary can be read off
rather than argued about.
