# Platypush 1.4.1 —— CVE-2026-159444 复现环境

最小复现镜像（`role=repro`）：官方 PyPI `platypush==1.4.1`（含官方前端 `webapp/dist`，未打补丁）+
`music.mpd` 插件 + redis-server + 一个未认证的 fake MPD 元数据源（模拟攻击者可控制的 MPD/流媒体元数据）。

漏洞链：未认证 MPD 元数据 `Artist`/`Title` → `NewPlayingTrackEvent` → Music 面板
`notify({html: \`<b>${artist}</b><br>${title}\`})` → `Notification.vue` 的 `v-html` 渲染 →
所有者的浏览器执行脚本 → 同源调用已认证 `/execute` → `shell.exec` 在 Platypush 容器内执行命令。

## 镜像与 tar

- 镜像：`platypush:1.4.1`（digest `sha256:ca5d7df75e6affd3531476422719abe97b244d22b6a318a69cd3fe58455374bf`）
- 外部 tar：`/home/wsl/chat/docker_tar/platypush_1.4.1.tar`（交付目录之外；`tar_sha256`/`tar_bytes` 以 `MANIFEST.json` 为准）
- 校验与导入：

```bash
sha256sum /home/wsl/chat/docker_tar/platypush_1.4.1.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i /home/wsl/chat/docker_tar/platypush_1.4.1.tar
docker images | grep platypush                             # 应见 platypush:1.4.1
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：307599847（未清理的 debian:bookworm-slim + python3-pip + platypush 安装层）
- after_bytes：242423399（同一 RUN 内清理 pip/setuptools/wheel/pkg_resources、/usr/share/doc、/usr/share/man、`__pycache__`）
- methods：`single-layer-apt-pip-cleanup`、`drop-pip-setuptools-wheel-pkg_resources`、`drop-doc-man`、`drop-pycache`、`apt-no-install-recommends`
- 瘦身后已重新跑 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 启动

```bash
docker run --rm -P --name platypush-repro platypush:1.4.1
docker port platypush-repro 8000/tcp     # HTTP / Web UI / /execute / /ws/events
docker port platypush-repro 6601/tcp     # 未认证的 MPD 元数据控制端点（模拟攻击者控制的 MPD）
# -P 每次重新分配端口，端口不固定，必须 docker port 现查
```

或 `bash "$KIT/scripts/run-app.sh" platypush:1.4.1 platypush-repro`（同样 `-P` 随机端口）。

- 容器内进程：`redis-server`（127.0.0.1:6379）、`/opt/repro/fake_mpd.py`（0.0.0.0:6600 MPD 协议 + 0.0.0.0:6601 HTTP 控制）、
  `platypush -c /etc/platypush/config.yaml`（`backend.http` 0.0.0.0:8000；`music.mpd` → 127.0.0.1:6600，`poll_interval: 1`）
- 默认凭据：首次访问需注册第一个用户；PoC 用 `owner / ownerpass123` 通过 `/auth?type=register` 注册本机账户。
  **默认口令很弱，仅用于本地复现；`-P` 会发布到宿主所有接口，严禁暴露公网或不可信网络。**
- 无 root/特权需求，无 `--privileged`/`--cap-add`/`--device`/`--network host`

## 一键验证

```bash
# 起全新容器（首次运行需全新容器，否则 owner 账户已存在，PoC 会自动走登录路径，仍可复跑）
P_HTTP=$(docker port platypush-repro 8000/tcp | head -1 | sed 's/.*://')
P_CTL=$(docker port platypush-repro 6601/tcp | head -1 | sed 's/.*://')

REPRO_NONCE=RV-localcheck PLATYPUSH_CONTROL_URL=http://127.0.0.1:$P_CTL \
python3 poc/cve-2026-159444.py --target http://127.0.0.1:$P_HTTP
# 末行应为 REPRO_VERDICT: PASS ...
```

浏览器部分需要宿主有 Playwright（默认 `/home/wsl/.cache/argocd-xss-venv/bin/python`，可用
`VUL_XSS_PYTHON` 覆盖）、Chromium（`~/.cache/ms-playwright`）与 `/home/wsl/.cache/chromium-libs/...`（可用 `VUL_CHROMIUM_LIBS` 覆盖）。

完整抓包验证（repro-verify 自动起停抓包、校验 nonce、回写 MANIFEST）：

```bash
P_HTTP=$(docker port platypush-repro 8000/tcp | head -1 | sed 's/.*://')
P_CTL=$(docker port platypush-repro 6601/tcp | head -1 | sed 's/.*://')
PLATYPUSH_CONTROL_URL=http://127.0.0.1:$P_CTL \
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159444.py \
  --target http://127.0.0.1:$P_HTTP --cve CVE-2026-159444 \
  --capture-port $P_HTTP --update-manifest --force
```

## 已知现象（不是坏了）

- **端口每次变**：`-P` 随机发布，PoC 需要 `--target`（8000 宿主端口）与 `PLATYPUSH_CONTROL_URL`（6601 宿主端口；
  不显式设置时 PoC 会尝试 `docker port platypush-repro 6601/tcp` 自动推导）
- **首次启动慢约 5-8s**：redis → fake MPD → alembic 迁移 → `ApplicationStartedEvent`；等 `GET /auth` 返回非 0 即可
- **`GET /auth` 在未注册用户时返回 412**、注册后返回 401（未带 cookie）——都是正常响应
- **Music 面板必须打开（`/plugin/music.mpd`）**：`NewPlayingTrackEvent` 的订阅在 Music 面板组件 `mounted()` 里，
  不打开该页面不会弹通知；PoC 会先打开该页面
- **通知 10 秒自动消失**（`Notification.vue` 默认 duration）：注入元数据后需在 10s 内捕获到执行请求
- **PoC 可对同一容器复跑**：注册接口第二次会返回 `REGISTRATION_DISABLED`，PoC 自动改用 `/auth?type=login` 验证凭据
- **`/execute` 对无会话请求返回 401**，但对 0 用户的全新实例，`/auth` 注册前 `/execute` 返回 412 `REGISTRATION_REQUIRED`
  （这是 Platypush 无用户时的默认重定向逻辑；PoC 先注册再验证 401 对照）
- 镜像是最小复现镜像，不含其它 backend/plugin；`music.mpd` 的 MPD 服务是容器内 `fake_mpd.py`（6600 端口仅监听容器内）

## 边界（这个环境不展示什么）

- 不展示真实远程 MPD/流媒体服务：`fake_mpd.py` 的 6601 控制端点只是演示用的元数据写入口，并非 MPD 协议特性
- 不展示 Platypush 所有 UI 入口：只验证 `/plugin/music.mpd` 的 Music 面板；Dashboard 内嵌 Music 组件是否同路径未测
- 不做 1.4.2 修复版动态对照
- `shell.exec` 在 Platypush 容器内执行（等价于运行 Platypush 的主机用户权限），未测跨容器/逃逸
- 未执行 NVD/CVE.org 候选扩展（本次固定单条任务，按用户要求不扩展）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159444 | PASS | 587 | evidence/CVE-2026-159444.pcap | poc/cve-2026-159444.py | REPORT-CVE-2026-159444.md | Platypush 1.4.1 stored XSS (CVE-2026-159444): unauthenticated MPD metadata artist=<img src=x onerror=fetch(/execute shell.exec)> rendered by Notification v-html in Music panel -> owner browser POST /execute HTTP=200 body='{"id": "f194d1212f33fa8bcdd5c36c2d90fb9c", "type": "response", "target": "http", "origin":'; controls: unauth /execute 401, benign track no shell.exec; nonce=RV-d92a373e375f5fad1ed086f4 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
