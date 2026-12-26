# libp2p_kad-dht_16.4.15 —— CVE-2026-159630 复现交付

`@libp2p/kad-dht` 16.4.15（入站 DHT RPC 无界重复 protobuf 字段 → 内存耗尽 + 事件循环阻塞）。

## 交付物

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / tar sha256+bytes / 瘦身审计 / 每个 CVE 的结论与证据哈希） |
| `poc/cve-2026-159630.py` | 可独立运行的 PoC（末行输出 `REPRO_VERDICT:`） |
| `REPORT-CVE-2026-159630.md` | 复现报告（结论、环境、步骤、PCAP 摘要、对照、边界） |
| `evidence/CVE-2026-159630.pcap` | 本次验证的真实抓包（`SHA256SUMS` / `MAP.tsv` 同目录） |
| `docs/CVE-2026-159630-nvd-candidates.md` | 候选扩展检索结果（单跳，不递归） |

## 镜像与 tar

- 镜像：`libp2p-kad-dht:16.4.15`（可能另有带内部前缀的同 digest tag，二者等价）
- digest：见 `MANIFEST.json` 的 `image.digest`；也支持 `docker load -i *.tar` 后 `docker images` 查名
- **镜像 tar 不在交付目录内**：交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`），文件名
  `libp2p-kad-dht_16.4.15.tar`。校验以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

```bash
sha256sum libp2p-kad-dht_16.4.15.tar          # 对照 MANIFEST image.tar_sha256
stat -c %s libp2p-kad-dht_16.4.15.tar         # 对照 MANIFEST image.tar_bytes
docker load -i libp2p-kad-dht_16.4.15.tar
docker images | grep libp2p-kad-dht
```

- 瘦身审计（`MANIFEST.json` → `image.slimming`）：profile `repro-rebuild`，
  before 276,883,837 B → after 246,735,216 B；methods：
  `multi-stage-build`、`slim-base-image(node:22-slim)`、`npm-ci-omit-dev`、
  `strip-sourcemaps-and-types`、`drop-npm-from-runtime`、`clear-npm-cache`。

## 启动

镜像有两种 profile（同一镜像，用环境变量切换）：

| profile | `@libp2p/kad-dht` | DHT `/ipfs/kad/1.0.0` | `/health` HTTP | 用途 |
|---|---|---|---|---|
| 默认 | 16.4.15（漏洞版） | 容器 4001 | 容器 8080 | 目标 |
| `KAD_PROFILE=patched` | 16.4.16（修复版） | 容器 4002 | 容器 8081 | 版本对照 |

复现验证用的两条容器（端口固定：宿主机 39301/39303 给漏洞版，39302/39304 给修复版）：

```bash
docker run -d --name kad-dht-159630-vuln --memory 2g \
  -p 0.0.0.0:39301:4001 -p 127.0.0.1:39303:8080 libp2p-kad-dht:16.4.15

docker run -d --name kad-dht-159630-patched --memory 1g -e KAD_PROFILE=patched \
  -p 0.0.0.0:39302:4002 -p 127.0.0.1:39304:8081 libp2p-kad-dht:16.4.15
```

用 `-P` 随机端口启动也可以，但 PoC 默认端口是 39301-39304；此时要按 `docker port <容器>` 现查端口并用
`--vuln-dht-port/--patched-dht-port/--target/--patched-url` 覆盖：

```bash
docker run -d --name kad-dht-159630-vuln -P libp2p-kad-dht:16.4.15
docker port kad-dht-159630-vuln
```

说明：`-p 0.0.0.0:39301:4001` 让攻击客户端容器能经 host-gateway 连到目标 DHT；`/health` 只绑
`127.0.0.1`。端口每次用 `-P` 都会重分配。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `KAD_PROFILE` | 空（漏洞版 16.4.15） | `patched` → 修复版 16.4.16 |
| `DHT_PORT` | 4001（patched 时 4002） | DHT 监听端口 |
| `HEALTH_PORT` | 8080（patched 时 8081） | `/health` HTTP 端口 |
| `APP_LABEL` | `vulnerable` / `patched` | 日志与 `/health` 标签 |

无默认账号口令（本镜像没有登录面）。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:39303/health | python3 -m json.tool
# 期望：{"ok":true,"label":"vulnerable","kadDhtVersion":"16.4.15","dhtServer":true,...}
curl -s --noproxy '*' http://127.0.0.1:39304/health | python3 -m json.tool
# 期望：{"ok":true,"label":"patched","kadDhtVersion":"16.4.16","dhtServer":true,...}
```

完整复现（PoC/抓包/回写 MANIFEST，见 `REPORT-CVE-2026-159630.md` §4）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159630.py \
  --target http://127.0.0.1:39303 --cve CVE-2026-159630 \
  --report REPORT-CVE-2026-159630.md \
  --capture-filter "tcp port 39301 or tcp port 39302 or tcp port 39303 or tcp port 39304" \
  --update-manifest --project . --timeout 240
# 末行应为 REPRO_VERIFY: PASS
```

## 已知现象与注意

- **攻击会让目标节点内存暴涨并卡住数秒**：单条 4 MiB 空 `closer` 消息使 16.4.15 节点 RSS 86 MB →
  1204 MB，事件循环阻塞 ~12.6 s（期间 `/health` 请求 12.6 s 才返回）。这是预期漏洞效果，不是镜像坏了。
  跑完 PoC 后目标节点 RSS 会停留在 ~1.2 GB（未触发 OOM），需要重启容器才回到基线：
  `docker rm -f kad-dht-159630-vuln` 后重新 `docker run`。
- 修复版（`KAD_PROFILE=patched`）对同样 payload 无内存增长、无阻塞，回包很小（26 kB）。
- `/health` 是测量辅助端点（报告 RSS 与事件循环延迟），挂在同一个 Node 事件循环上，会随目标一起卡住。
- 攻击客户端由 PoC 用 `docker run --rm` 拉起（`/app/attacker.mjs`，同镜像），因此 PoC 需要本机有
  `docker`；不需要在宿主机安装 npm 依赖。
- 抓包里 libp2p DHT 流量是 noise 加密的，nonce 绑定来自 PoC 对同一目标的 `/health` HTTP 请求
  （同一次抓包 62 条均含本次 nonce）。
- `-P` 会发布到宿主所有接口；本镜像无认证面，但 DHT server 本身是攻击面，**严禁暴露公网/不可信网络**，
  仅在本机隔离实验使用。

## 这个环境不展示什么（边界）

- 不展示容器 OOM 崩溃（`--memory 2g` 下 1.2 GB 峰值未触顶；降低内存上限或并发多流才会 OOM）。
- 不展示 `providers` 字段变体、多条并发流放大、非 tcp/noise/yamux 组合、其它 kad-dht 版本。
- 服务端 logger 是默认 info 级别，16.4.16 拒绝消息（`MaxLengthError`）的 stderr 原文未采集，只看到行为差异。
- 这是最小 DHT server 节点（`kadDHT({ clientMode: false })`），不是完整应用；不含路由表业务数据。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159630 | PASS | 2409 | evidence/CVE-2026-159630.pcap | poc/cve-2026-159630.py | REPORT-CVE-2026-159630.md | 16.4.15 DHT server 正常回显含 nonce 的小 PING（ttfb=10ms）；发送 4MiB / 2,097,144 个空 closer 重复字段的 /ipfs/kad/1.0.0 消息后：RSS 86MB→1204MB（+1117.9MB）、事件循环阻塞 lagMax=12658.4ms（/health 单次耗时最高 12657ms）；同 payload 打 16.4.16 对照节点：RSS 增长 10.5MB、lagMax=208.5ms 无阻塞 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
