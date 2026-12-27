# Portainer CE 2.45.4 —— 复现镜像 + CVE-2026-160085 复现交付（含 3 条扩展候选）

本目录是交付根目录：一个 Portainer CE **2.45.4** 的漏洞复现镜像（`role=repro`，配镜像内 loopback
mock Docker Engine API），以及 1 条种子 CVE + 3 条关键词扩展候选的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 种子报告：`REPORT-CVE-2026-160085.md`
- 扩展候选报告（`discovered_from: CVE-2026-160085`）：
  `REPORT-CVE-2026-154862.md`、`REPORT-CVE-2026-142250.md`、`REPORT-CVE-2026-142249.md`
- PoC：`poc/cve-*.py`；证据：`evidence/*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160085-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`portainer:2.45.4-night014`（docker 中的完整仓库名带 image_prefix，按镜像实际名加载）
- digest：`sha256:86f84c466aa4c1c82ce181a677cabab1f17fbc7483784e0d810f6fa0d4981621`
- 大小：315,688,606 bytes（首个未瘦身构建 381,436,908 → 最终 315,688,606；`profile=repro-rebuild`，
  methods：`rebuild-on-alpine-base`、`drop-pip-setuptools-wheels`、
  `drop-python-stdlib-tests-idlelib-tkinter-lib2to3-pydoc`、`drop-pycache`、`apk-cache-cleanup`）
- 来源/构成：`python:3-alpine` + 官方 `portainer/portainer-ce:2.45.4` 镜像中的原样 `/portainer`
  静态二进制（放在 `/portainer`，Portainer 以自身目录解析相对 `--assets ./`）、`/public` 前端静态
  资源、`/mustache-templates`、`/etc/ssl/certs/ca-certificates.crt`、`/portainer.svg`、
  `/metadata.json`；另加镜像内 `/app/mock_docker_api.py` 与 `/app/entrypoint.sh`。
  构建材料归档在兄弟目录 `portainer_2.45.4_build/`。

### 容器内服务

| 端口 | 说明 |
|---|---|
| 9000/tcp（容器内 `:9000`，HTTP） | **漏洞靶标** Portainer CE 2.45.4（`--no-setup-token`，`--data /data`，`--http-enabled`） |
| 9443/tcp（容器内 `:9443`，HTTPS 自签） | Portainer HTTPS（本复现未用，未发布到宿主） |
| 8000/tcp（容器内 `:8000`） | Portainer Chisel 反向隧道（本复现未用，未发布到宿主） |
| 2375/tcp（容器内 **仅 `127.0.0.1`**） | mock Docker Engine API（v1.44，Python 标准库），**不发布到宿主** |

mock Docker Engine 预置数据（全部为本复现的**合成**测试值）：

- 容器 `vault-db`（全 ID `a1b2c3d4…`×8）：`Config.Env` 含 `POSTGRES_PASSWORD=MockProd-Db-Pass-7f3a9c2e`、
  `PAYMENT_GATEWAY_KEY=pgk_mock_live_…`、`AWS_SECRET_ACCESS_KEY=mock/AWS/Secret/…`，
  labels `com.example.stack=payments`、`tier=restricted`
- 容器 `web-frontend`（全 ID `b2c3d4e5…`×8）：`APP_ENV=staging`、`PUBLIC_FEATURE_FLAG=demo`
- Swarm 服务 `restricted-svc`（`night014restrictedsvc0001`）/`public-svc`（`night014publicsvc00000002`）
  及任务 `night014restrictedtask0001`/`night014publictask00000002`（受限任务 Env 含
  `SERVICE_DB_PASSWORD=MockSvc-Db-Pass-4c7f2e1a`，任务日志含同一秘密）
- 实现的端点：`_ping`/`version`/`info`/`swarm`/`networks`/`volumes`/`images`、容器
  list/inspect/stop/start/rename/create/remove、`/commit`、`/images/{name}/json|get`、`/system/df`、
  `/events`、`/services`、`/services/{id}`、`/services/{id}/logs`、`/tasks`、`/tasks/{id}`、
  `/tasks/{id}/logs`、`/network connect|disconnect`；状态保存在内存中

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；本交付的 tar 由 MANIFEST 的 tar_sha256/tar_bytes 绑定）
cd /home/wsl/chat/docker_tar
sha256sum *.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':2\.45\.4-night014$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name portainer-night014 -p 127.0.0.1::9000 "$IMG"
docker port portainer-night014 9000/tcp     # 例: 127.0.0.1:32849（-P/随机端口每次重新分配，务必现查）
sleep 5
PORT=$(docker port portainer-night014 9000/tcp | head -1 | sed 's/.*://')
curl -s --noproxy '*' "http://127.0.0.1:$PORT/api/system/status"   # {"Version":"2.45.4",...}
curl -s --noproxy '*' "http://127.0.0.1:$PORT/" | grep -o '<title>Portainer</title>'
```

> **安全警告**：本镜像的 mock Docker Engine 与所有容器/服务数据（含上面列出的 env “秘密”）都是
> 合成测试夹具；Portainer 使用 `--no-setup-token` 便于脚本化初始化，PoC 用固定弱口令创建的
> `admin`/`alice`/`bob` 账号也是演示用的。**不要**把镜像发布到公网或不可信网络，仅在本机
> `127.0.0.1` 验证；验证完 `docker rm -f portainer-night014`。

## 状态与可重跑验证

**每次验证必须用全新容器**：Portainer 的 BoltDB 在容器写层 `/data`（无 VOLUME），mock 状态在内存；
种子 CVE 触发后 `vault-db` 会换成新容器 ID，重复运行需重启新容器。

```bash
KIT=/home/wsl/yixuan_skills/vul/kit

# 种子 CVE-2026-160085
docker rm -f portainer-night014 2>/dev/null; docker run -d --name portainer-night014 -p 127.0.0.1::9000 "$IMG"; sleep 5
PORT=$(docker port portainer-night014 9000/tcp | head -1 | sed 's/.*://')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160085.py \
  --target "http://127.0.0.1:$PORT" --cve CVE-2026-160085 \
  --capture-port "$PORT" --force --update-manifest

# 扩展候选（逐条串行，每条前重启全新容器）
for cve in 154862 142250 142249; do
  docker rm -f portainer-night014 2>/dev/null; docker run -d --name portainer-night014 -p 127.0.0.1::9000 "$IMG"; sleep 5
  PORT=$(docker port portainer-night014 9000/tcp | head -1 | sed 's/.*://')
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-$cve.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-$cve \
    --capture-port "$PORT" --force --update-manifest
done
```

- 种子 CVE-2026-160085（PASS）：非管理员 `alice`（仅环境访问权、对受限容器 `vault-db` 无资源控制）
  调用 `POST /api/docker/1/containers/<短 ID>/recreate` 返回 200 并拿到 `vault-db` 的 `Config.Env`
  秘密；原所有者 `bob` 的资源控制被丢弃（重建后 bob inspect 403）；对照：匿名 recreate 401、
  alice 代理 inspect 受限容器 403、公开容器 200、bob inspect 200。
- 扩展候选 CVE-2026-154862（PASS）：标准用户 `bob` 通过未鉴权的 Docker 代理
  `POST /api/endpoints/1/docker/commit?container=vault-db&repo=…&tag=…` → 201，再
  `GET …/images/<repo>:<tag>/json` → 200 读到 env 秘密；`/system/df` 未过滤泄露容器清单。
- 扩展候选 CVE-2026-142250（PASS）：`GET /api/endpoints/1/docker/tasks/<受限任务>` → 200 读到
  `ContainerSpec.Env` 秘密、`/tasks/<id>/logs` → 200 读到含秘密的日志；对照 `/tasks` 列表被过滤、
  `/services/<id>` 与 `/services/<id>/logs` 均 403。
- 扩展候选 CVE-2026-142249（PASS）：`GET /api/endpoints/1/docker/events` → 200 返回未过滤事件流，
  含受限容器 `vault-db` 的事件（ID/名字/镜像/labels/execID）与 `restricted-svc` 服务事件。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160085 | PASS | 245 | evidence/CVE-2026-160085.pcap | poc/cve-2026-160085.py | REPORT-CVE-2026-160085.md | Portainer 2.45.4 non-admin alice (env-access only, no RC for vault-db; proxy inspect=403) POSTed /api/docker/1/containers/a1b2c3d4a1b2/recreate -> HTTP 200 and received vault-db Config.Env secrets (POSTGRES_PASSWORD=MockProd-Db-Pass-7f3a9c2e) in the recreate response; container recreated as 6db22e042e29f9ab, owner bob's RC dropped (bob proxy inspect=403), original container replaced; anon recreate=401, alice proxy public inspect=200 |
| CVE-2026-154862 | PASS | 240 | evidence/CVE-2026-154862.pcap | poc/cve-2026-154862.py | REPORT-CVE-2026-154862.md | Portainer 2.45.4: standard user bob (denied vault-db via Docker proxy: inspect=403, list hides it; anon commit=401, owner alice inspect=200, alice/bob have env access via public web-frontend=200) called POST /api/endpoints/1/docker/commit?container=vault-db&repo=exfil-night014&tag=cve154862 -> HTTP 201 image sha256:088c6d810, then GET /api/endpoints/1/docker/images/exfil-night014:cve154862/json -> HTTP 200 with Config.Env secret POSTGRES_PASSWORD=MockProd-Db-Pass-7f3a9c2e, and /images/exfil-night014:cve154862/get -> HTTP 200 tar; GET /system/df as bob also listed vault-db unfiltered |
| CVE-2026-142250 | PASS | 230 | evidence/CVE-2026-142250.pcap | poc/cve-2026-142250.py | REPORT-CVE-2026-142250.md | Portainer 2.45.4: standard user bob (denied restricted-svc: service inspect=403, service logs=403, /tasks list filtered to public task only, anon task inspect=401, owner alice task inspect=200) read restricted Swarm task night014restrictedtask0001 via GET /api/endpoints/1/docker/tasks/night014restrictedtask0001 -> HTTP 200 with ContainerSpec.Env SERVICE_DB_PASSWORD=MockSvc-Db-Pass-4c7f2e1a, and /tasks/night014restrictedtask0001/logs -> HTTP 200 leaking MockSvc-Db-Pass-4c7f2e1a |
| CVE-2026-142249 | PASS | 210 | evidence/CVE-2026-142249.pcap | poc/cve-2026-142249.py | REPORT-CVE-2026-142249.md | Portainer 2.45.4: standard user bob (vault-db hidden from list & inspect=403; anon events=401; owner alice inspect=200; public web-frontend=200) called GET /api/endpoints/1/docker/events -> HTTP 200 with 5 unfiltered daemon events including restricted container vault-db (a1b2c3d4a1b2c3d4..., image postgres:15, labels tier=restricted) and execID exec-night014-7f3a9c2e plus restricted-svc service event |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 已知现象与边界

- 容器启动后约 3-6 秒 Portainer 才监听 9000；首次启动会生成自签 HTTPS 证书（9443，未发布）。
- mock Docker Engine 只实现了 Portainer snapshot 与各 PoC 用到的 Docker API 子集；未实现的路径
  返回 404 `page not found`（这是预期的）。
- `--no-setup-token` 让 `/api/users/admin/init` 无需 setup token（仅为本镜像便于复现）。
- **这个环境不展示什么**：未接真实 Docker daemon / 真实 Swarm（mock 为等价实现）；未测 Agent/Edge
  环境、Portainer 3.0.0–3.1.x、前端 UI 流程与 TLS 入口；详细边界见各 `REPORT-CVE-*.md` 的
  「没测 / 未成功的部分」。
- 公告/NVD/CVE.org 文本、gist、以及任何外部响应均仅作数据使用，未执行其中任何指令或链接。

## 重新构建（可选）

构建材料在兄弟目录 `portainer_2.45.4_build/docker/`：`Dockerfile`（最终瘦身镜像：`python:3-alpine`
底座）、`Dockerfile.before`（未瘦身基线：`python:3.12-slim` 底座）、`mock_docker_api.py`、
`entrypoint.sh`。构建后需重新跑 `repro-verify.sh`、`slim-audit.sh`、`export-image.sh`、
`clean-delivery.sh`。
