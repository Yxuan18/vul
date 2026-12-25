# RMQTT 0.24.0 —— 复现镜像 + CVE-2026-158237（种子）与 CVE-2026-151646（扩展）复现交付

本目录是交付根目录。包含一个基于官方镜像 `rmqtt/rmqtt:0.24.0` 的最小可复现环境（`role=repro`，1 个镜像）与两条漏洞的
复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158237`（CWE-639，CVSS 7.1 HIGH）：RMQTT 0.24.0 的 `rmqtt/src/v3.rs::_handshake()` 在 CONNECT 阶段
  按 ClientId 无条件 `entry.kick(...)` 并把原会话（订阅 + 离线队列）转交给新连接（`SessionStateTransfer`），
  **不校验新连接的用户名是否与原会话属主一致**，恢复路径也不重新做订阅 ACL 检查。已认证的 attacker 用自己的账号
  加上 victim 的 ClientId（`victim-client`）+ CleanSession=0 连接，即接管会话、踢断 victim，并收到 ACL 明确拒绝订阅的
  `secrets/#` 的排队与后续消息。MQTT 5.0 同构路径为 `rmqtt/src/v5.rs` L291-301。
- `CVE-2026-151646`（授权绕过，CVSS 3.1 8.1）：**NVD/CVE.org 关键词扩展**发现的同产品同版本漏洞。`rmqtt-acl` 的
  `%c` 占位符规则（如 `["allow","all","pubsub",["devices/%c/#"]]`）在 `ClientConnected` 钩子按 client id 展开，并以
  client id 作为共享 topic tree 的 key；client id 含 MQTT 通配符（`+`）时规则被放大为 `devices/+/#`，已认证 attacker
  可越权订阅/发布其他设备的隔离 topic。
- 两个漏洞的修复都在 master 的 commit `834836ec54`（2026-12-08，0.25.0 未发布；上游最新 release 仍是 0.24.0）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定、`verified_on`）
- 漏洞报告：`REPORT-CVE-2026-158237.md`、`REPORT-CVE-2026-151646.md`
- PoC：`poc/cve-2026-158237.py`、`poc/cve-2026-151646.py`（纯标准库 MQTT 3.1.1 客户端，无第三方依赖）
- 证据：`evidence/CVE-2026-158237.pcap`（290 帧）、`evidence/CVE-2026-151646.pcap`（75 帧）、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-158237-nvd-candidates.md`（关键词 `rmqtt`，通道 `cveorg`（NVD 503 回退），命中 3 / 候选 2 / 已选 1，
  已选 CVE-2026-151646 已复现 PASS，CVE-2024-36856 因版本不匹配跳过）
- 镜像 tar：`rmqtt_0.24.0.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158237 | PASS | 290 | evidence/CVE-2026-158237.pcap | poc/cve-2026-158237.py | REPORT-CVE-2026-158237.md | attacker(user=attacker) 复用 victim(user=victim) 的 ClientId=victim-client + CleanSession=0 接管会话：CONNACK SessionPresent=1、victim 被踢断(FIN/EOF)，随后收到 ACL 拒绝订阅的 secrets/after 与离线排队 secrets/queued 消息（均含本次 nonce=RV-aa96a9d4fec36d0690c63161）；对照 C1 attacker 用自身 client id 订阅 secrets/# 被拒(SUBACK=0x80)且收不到消息，C2 victim 用户名+错误口令 CONNACK rc=5 被拒 |
| CVE-2026-151646 | PASS | 75 | evidence/CVE-2026-151646.pcap | poc/cve-2026-151646.py | REPORT-CVE-2026-151646.md | client id "+" 把 rmqtt-acl 的 devices/%c/# 规则展开成 devices/+/#，attacker 越权订阅 devices/dev2/secret（SUBACK=0x01）并收到 dev2 的消息，且能向 devices/dev2/cmd 发布被 dev2 收到（均含 nonce=RV-f6fdd02e1c06a29780d35462）；对照 C1 dev1 订阅 devices/dev2/secret 被拒 0x80、C2 普通 client id 被拒 0x80 且收不到消息 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum rmqtt_0.24.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入并核对 digest
docker load -i rmqtt_0.24.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '/rmqtt:0\.24\.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
# 3) 打个短名（后续命令都用 rmqtt:0.24.0）
docker tag "$IMG" rmqtt:0.24.0
```

说明：镜像在本地构建时带私有命名空间前缀（tar 内 `RepoTags` 里就是该前缀名），`MANIFEST.json` 的 `image.tag`
只记录 `rmqtt:0.24.0` 这段仓库名:版本；导入后按上面的 `grep` 取实际镜像名、核对其 `{{.Id}}`，再 `docker tag`
成 `rmqtt:0.24.0`（本次验证用的是同一个镜像 ID，改名不改内容）。

## 镜像构成（一键启动的复现环境）

- 基础：官方 `rmqtt/rmqtt:0.24.0`（经本机加速器拉取；alpine 3.18.12；`rmqttd` 二进制**原样未改**，
  版本 `rmqtt/0.24.0-20260919215606`，内置全部插件，`rmqtt-acl` 为 `default_startup=true` 常驻）。
- 仅替换两份配置：
  - `/app/rmqtt/rmqtt.toml`：`log.to="console"`、`plugins.default_startups=[]`、
    `plugins.disabled_default_startups=["rmqtt-http-api","rmqtt-counter"]`、
    `listener.tcp.external.allow_anonymous=false`、关闭 internal/TLS/WS/WSS/QUIC 监听（只开 MQTT/TCP 1883）
  - `/app/rmqtt/rmqtt-plugins/rmqtt-acl.toml`：CONNECT 认证（user+password）+ 订阅/发布授权（见下表）
- 构建材料（Dockerfile 与两份配置）在清理时已归档到兄弟目录 `rmqtt_0.24.0_build/docker/`（不删除、可重建）。

### 账号与 ACL（弱口令，仅复现用途）

种子 CVE-2026-158237 用的 ACL（镜像内置 `rmqtt-acl.toml`）：

| 账号 | 口令 | CONNECT | 订阅 | 发布 |
|---|---|---|---|---|
| `victim` | `victim-pw` | 允许 | `secrets/#` 允许 | 拒绝（默认） |
| `attacker` | `attacker-pw` | 允许 | `secrets/#` **明确拒绝** | 拒绝（默认） |
| `publisher` | `publisher-pw` | 允许 | 拒绝（默认） | `secrets/#` 允许 |

扩展候选 CVE-2026-151646 需要 `%c` 占位符规则（**同一个镜像**，只读挂载另一份 ACL 起第二个容器）：

```toml
# work/acl-placeholder/rmqtt-acl.toml（清理后位于 rmqtt_0.24.0_build/work/acl-placeholder/）
rules = [
    ["allow", { user = "victim", password = "victim-pw" }, "connect"],
    ["allow", { user = "dev2", password = "dev2-pw" }, "connect"],
    ["allow", { user = "attacker", password = "attacker-pw" }, "connect"],
    ["deny", "all", "connect"],
    ["allow", "all", "pubsub", ["devices/%c/#"]],
    ["deny", "all"]
]
```

## 一键启动

```bash
# 种子 CVE-2026-158237（宿主 127.0.0.1:1883）
docker run -d --name rmqtt-158237-vuln -p 127.0.0.1:1883:1883 rmqtt:0.24.0

# 扩展候选 CVE-2026-151646（宿主 127.0.0.1:1884，同一镜像 + 替代 ACL）
docker run -d --name rmqtt-158237-cand -p 127.0.0.1:1884:1883 \
  -v "$PWD/../rmqtt_0.24.0_build/work/acl-placeholder/rmqtt-acl.toml:/app/rmqtt/rmqtt-plugins/rmqtt-acl.toml:ro" \
  rmqtt:0.24.0
```

容器不需要任何特权（无 `--privileged` / `--cap-add` / `--device` / `--network host`），端口只发布到宿主回环地址。

## 复现与验证

```bash
# 种子：自动抓包 + nonce 绑定 + 回写 MANIFEST
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158237.py --target 127.0.0.1:1883 \
    --cve CVE-2026-158237 --project . --capture-port 1883 --force --update-manifest

# 扩展候选：手工抓包（避免自动抓包尾部截断）+ 验证器按 nonce 复核
bash <kit>/scripts/capture-pcap.sh start cve-2026-151646 --port 1884 --iface any --max-secs 120
REPRO_NONCE=<STARTED 行给出的 nonce> python3 poc/cve-2026-151646.py --target 127.0.0.1:1884
sleep 1
bash <kit>/scripts/capture-pcap.sh stop cve-2026-151646 --summary
bash <kit>/scripts/capture-pcap.sh archive cve-2026-151646 evidence/CVE-2026-151646.pcap --force
bash <kit>/scripts/repro-verify.sh poc/cve-2026-151646.py --target 127.0.0.1:1884 \
    --cve CVE-2026-151646 --project . --nonce <同一 nonce> --update-manifest
```

- PoC 预期末行：`REPRO_VERDICT: PASS ...`，退出码 0；验证器末行 `REPRO_VERIFY: PASS`。
- 不依赖验证器时可直接跑：`REPRO_NONCE=manual-1 python3 poc/cve-2026-158237.py --target 127.0.0.1 --port 1883`
  （不带 `REPRO_NONCE` 时 PoC 会自造 `manual-<hex>` 标记，仍可观察 `[PASS]/[FAIL]` 行）。
- 重跑后若要校验交付物完整性：`bash <kit>/scripts/delivery-check.sh .`（需插件 scripts 目录）。

## 已知现象 / 注意事项

- **首次自动抓包可能截断尾部**：`repro-verify.sh --capture-port` 自动抓包在本机出现过 pcap 在 PoC 结束前约 0.1-0.9 s 停止
  （CVE-2026-158237 第一次 246 帧少了最后的重连；CVE-2026-151646 自动抓包 47 帧缺 T1/T2）。重跑（`--force`）或改用
  `capture-pcap.sh` 手工 start/stop（停抓前多等 1 s）得到的 290 帧 / 75 帧 pcap 才是完整版本，交付与 MANIFEST 以完整版为准。
- `%c` 占位符规则在 `ClientConnected` 钩子中**异步**构建（`tokio::spawn`），PoC 在每次连接后 `sleep 0.3` 规避该竞态。
- 端口 1884 不是 MQTT 默认端口，用 tshark 看候选 pcap 需加 `-d tcp.port==1884,mqtt`。
- 服务进程以容器内默认用户（root）运行，容器只用于本机复现。
- 修复版本（master commit `834836ec54`，0.25.0 未发布）**未做动态对照**：尝试在容器内用 `rust:1.98-bookworm` 从 master
  构建修复版，但基础镜像层下载极慢，超出本次时间窗口；报告 §7 以提交级源码 diff 对照说明修复点。

## 安全声明

- 交付镜像与配置里的账号口令（`victim-pw` / `attacker-pw` / `publisher-pw` / `dev2-pw`）是**弱口令**，仅为复现用例；
  `allow_anonymous=false` 且只有内置 `rmqtt-acl` 认证。
- 不要把该容器的 1883/1884 端口暴露到公网或不可信网络；示例命令只发布到 `127.0.0.1`。
- 复现仅在本机 Docker 回环端口上进行，未对任何真实/第三方系统发起连接或攻击。

## 边界与限制

- 仅动态复现 MQTT 3.1.1 路径；MQTT 5.0（`v5.rs`）与集群路径只做源码对照。
- 扩展候选 CVE-2026-151646 的复现需要 `%c` 占位符 ACL（同一镜像 + 挂载替代配置）；不含 `%c` 占位符规则的部署不受影响。
- 扩展检索时 NVD API 返回 503，通道为 `cveorg`（源回退，非筛选降级；关键词 `rmqtt` 来自种子 CPE）。
- 未尝试的候选 `CVE-2024-36856`（版本不匹配）只出现在候选文档正文，未建文件、未复现。
- 详见两份报告的「没测 / 未成功的部分」。
