# PraisonAIUI 0.3.154 — `AUTH_ENFORCE=true` gates `/api/*` and nothing else

`AuthEnforcementMiddleware` requires a Bearer token only when the request path
starts with `/api/`, while the same handlers are also mounted at the root. An
unauthenticated client reads the deployment's agent inventory and full message
history and executes its configured agent, on a server whose `/api/*` routes
correctly return 401. Fixed in 0.3.155. Published as CVE-2026-140348 /
GHSA-2v5m-57pq-r9j3; not found here. The analysis is in
[`report/CVE-2026-140348.md`](report/CVE-2026-140348.md).

## What the lab shows

```bash
docker run -itdP praisonaiui:0.3.154
python3 poc/poc.py --start --expect vulnerable        # exit 0

docker run -itdP praisonaiui:0.3.155
python3 poc/poc.py -u http://127.0.0.1:<port> --expect patched   # exit 0
```

`poc/` uses only the standard library and needs no access to the container.

```
vulnerable (0.3.154)                            patched (0.3.155)
  control GET /api/sessions     401               401
  control GET /api/sessions*    401               401
  bypass  GET /sessions         200               401
  bypass  GET /sessions*        200               401
  disclose GET /agents          200, 1 agent      401
  disclose GET /teams           200               401
  execute POST /sessions        200 + session id  401
  execute POST /run             200, model reply  401
  readback GET /sessions/{id}/runs 200, marker    401
HEADLINE: CONFIRMED
```

`*` = with a bogus Bearer token. The first two rows are identical on both builds —
the guard is active in both, so the difference cannot be blamed on auth being off
in the control.

The differential is real: same Dockerfile, same application, same network path,
only `AIUI_VERSION` differs. Both captures in `captures/` show the same URI
sequence and disagree only on status.

## Two things this entry is careful about

**It does not claim more affected routes than it measured, and it does not claim
fewer.** The advisory names four. Fourteen unprefixed handlers answer without a
credential, including two more execution routes (`/agents/{id}/runs`,
`/teams/{id}/runs`) and a state-changing `POST /profiles/select`.
[`captures/route-matrix.txt`](captures/route-matrix.txt) lists every one with its
content type, so a 200 from the SPA catch-all is not counted as a handler.

**The execution row requires the model's own prefix, not just the attacker's
marker.** The provider has a fallback that echoes the input without calling a
model; a PoC that accepted the bare marker would pass on that fallback and prove
nothing. The lab registers a real `praisonaiagents.Agent` against a loopback stub,
and the row demands `LAB-LLM-REPLY: ` in the reply.

## Where it stops

- **`VI:H` is not fully supported here.** The CNA's 9.3 vector asserts high
  integrity impact. What the lab demonstrates is session writes and agent
  invocation; the lab's agent holds no tools, so the demonstration is the floor.
  An agent with write-capable tools acts with them under the same request, and
  that is the deployment's property, not the lab's. `VC:H` **is** supported.
- **`/v1/*` is reachable but not exploitable in this image.** `/v1/chat/completions`
  answers 503 because the `praisonai.capabilities` layer it wraps is not installed.
  On a fuller deployment it is an unauthenticated model endpoint; not measured
  here, so listed as an open question rather than a finding.
- **The bot/gateway path is untested.** The advisory names
  `src/praisonai-bot/.../host_app.py` as the caller of `create_app()`; only the
  standalone `aiui` release was exercised.

## Images and captures

The images live with the lab environment (`chat/docker-images-export/`), not in
this directory: the tar is the environment, the PoC is the evidence. Rebuild from
the lab environment's `Dockerfile` with `--build-arg AIUI_VERSION=0.3.154` /
`0.3.155` if the tars are not at hand.

| File | |
|---|---|
| `captures/CVE-2026-140348.pcap` | vulnerable run; payload and model reply both present |
| `captures/CVE-2026-140348-fixed.pcap` | same requests, every unprefixed route 401 |
| `captures/route-matrix.txt` | all 23 probed routes, both builds, with content type |
| `captures/run.sh`, `run-fixed.sh` | reproduce each capture host-side |

Exit codes: 0 verified, 1 the observation disagrees with `--expect`, 2 nothing was
measured.
