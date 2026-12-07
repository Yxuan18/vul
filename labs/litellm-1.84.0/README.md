# litellm-1.84.0 — CVE-2026-145674

Reproduction of **CVE-2026-145674** / [GHSA-hhww-mrg2-969h](https://github.com/BerriAI/litellm/security/advisories/GHSA-hhww-mrg2-969h),
a reflected XSS in LiteLLM's unauthenticated `/sso/debug/callback`. Identity-provider claims
are serialised with `json.dumps`, which does not escape `</`, and interpolated into an inline
`<script>` block. A claim containing `</script><script>…` closes the block and the browser
runs the injected script in the proxy's origin. The finding is BerriAI's. Fixed in 1.85.0.

Reproduced **in a real browser**, not from the response body: the injected script ran and a
benign claim in the same browser on the same page did not. Two things measured that the
advisory does not say are in the report's §1.

## What is here

| Path | What it is |
|---|---|
| `report/CVE-2026-145674.md` | the analysis: source coordinates, the payload, evidence grading |
| `poc/browser_verify.py` | drives the page in Chromium and reads the marker back through `page.evaluate` |
| `captures/run.py` | capture driver |
| `captures/CVE-2026-145674.pcap` | 23 packets, `.sha256` beside it |

Build contexts live outside the repo, in
`chat/docker-images-export/litellm-1.84.0-build/` and `litellm-1.85.0-build/`, including
`Dockerfile.capture`.

## Run it

```bash
pip install playwright && playwright install chromium

cd docker-images-export/litellm-1.84.0-build && docker build -t litellm:1.84.0 .

# publishes 4000 (the proxy) and 9000 (the lab's fake IdP)
docker run -itdP --name l84 litellm:1.84.0

python3 poc/browser_verify.py \
  -u "http://127.0.0.1:$(docker port l84 4000/tcp | sed 's/.*://')" \
  --claims-url "http://127.0.0.1:$(docker port l84 9000/tcp | sed 's/.*://')/claims" \
  --expect vulnerable
```

Exit codes: **0** executed, **1** not executed, **2** inconclusive.

## Two things a reader should know

**The payload carries no double quote, on purpose.** The claim is serialised as a JSON
string, so `"` comes back as `\"` — and `\"` inside a `<script>` body is a parse error, not
a string opener. A payload of `window.X="executed"` produces the script tag and never runs
it. The lab's payload is `window.__LITELLM_XSS_PROOF__=1` for that reason, and the report
records the round of measurement this cost.

**The callback has no licence gate.** Its sibling `/sso/debug/login` answers 403 on an
unlicensed build; `/sso/debug/callback` answers 400 (missing `code`) and then serves. The
container's healthcheck probes the callback, not the login route, because a healthcheck
pointed at the gated route would report the container dead while the vulnerable surface was
live.
