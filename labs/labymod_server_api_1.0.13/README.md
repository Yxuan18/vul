# LabyMod Server API 1.0.13 —— CVE-2026-163695 复现交付

LabyMod 4 Server API（`labymod4-server-api`）1.0.13 的 `PayloadReader.readList/readSet/readArray`
不校验集合长度（CWE-789）。已连接客户端在 `labymod:neo` 通道发送 serverbound Neo 包（packet id 26
`AddonRecommendationResponsePacket`）并把 `readList` 的长度 varint 写成接近 `Integer.MAX_VALUE`
（2147483632）时，服务端直接 `new ArrayList<>(length)` 触发巨量分配 →
`java.lang.OutOfMemoryError`（`Error`，Bukkit 监听器的 `catch (Exception)` 捕获不到）→ 服务不可用。
1.0.14 修复（`readCollectionLength` 校验长度），本镜像内同时带 1.0.14 做 A/B 对照。

## 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest、外部 tar 的 sha256/bytes、瘦身审计、CVE 条目）。
- `REPORT-CVE-2026-163695.md` —— 复现报告（**复现结果：PASS**）。
- `poc/cve-2026-163695.py` —— 单文件 PoC，`python3` 直接运行（末行 `REPRO_VERDICT: ...`）。
- `evidence/CVE-2026-163695.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据（163 帧）。
- `docs/CVE-2026-163695-nvd-candidates.md` —— 扩展检索候选表与结论。
- 镜像 tar **不在本目录**，放在外部 tar 目录（`*.tar`；校验和以 `MANIFEST.json` 的
  `tar_sha256` / `tar_bytes` 为准，不要依赖 `.tar.sha256` 伴生文件）。

## 导入与启动

```bash
docker load -i <外部目录的 *.tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'labymod-server-api:1.0.13' | head -1)

# 起容器（.0.0.0.0 绑定；-P 每次重新分配端口，必须 docker port 现查）
docker run -d -P --name lm-cve-163695 "$IMG"
docker port lm-cve-163695          # 8080/tcp -> 1.0.13（受影响）；8081/tcp -> 1.0.14（修复版）

# 固定端口启动（便于 A/B 对照与 PoC 默认参数）
docker run -d --name lm-cve-163695 -p 127.0.0.1:28080:8080 -p 127.0.0.1:28081:8081 "$IMG"

# 用完清理
docker rm -f lm-cve-163695
```

> `-P` 会把端口发布到宿主机**所有接口**，仅在隔离环境使用。

## 镜像里有什么

- 端口 **8080** —— `labymod4-server-api` **1.0.13**（受影响）官方源码编译的 `api`+`core` + 最小 TCP
  harness（`repro.ReproServer`），JVM `-Xmx256m`；日志前缀 `vuln-1.0.13`。
- 端口 **8081** —— `labymod4-server-api` **1.0.14**（修复版）编译的同样类 + harness；日志前缀
  `fixed-1.0.14`。
- `/opt/jre` —— `jlink` 生成的最小 Java 运行时（`java.base` + `jdk.unsupported`）。
- `/opt/lm/entrypoint.sh` —— supervisor：两个实例任一崩溃（退出码非 0）后 **2 秒自动重启**。
- **不是完整 Minecraft 服务端**：harness 只把收到的 `labymod:neo` 通道载荷交给与 Bukkit
  `DefaultPluginMessageListener` 相同的调用（`new PayloadReader(bytes)` →
  `protocol.handleIncomingPayload(uuid, reader)`，只 `catch (Exception)`），不提供 Minecraft 登录/世界服
  务。帧格式与复现步骤见报告 §3/§4。

## 一键验证

```bash
# 起环境（见上，固定端口 28080/28081）
REPRO_PATCH_PORT=28081 python3 poc/cve-2026-163695.py --target 127.0.0.1:28080
# 期望末行：REPRO_VERDICT: PASS ...（含 8 项 [PASS] 断言）
```

严格验证（带抓包、nonce 绑定、回写 MANIFEST）：

```bash
REPRO_PATCH_PORT=28081 bash <kit>/scripts/repro-verify.sh poc/cve-2026-163695.py \
    --target 127.0.0.1:28080 --cve CVE-2026-163695 --capture-port 28080 --update-manifest
```

> 跑 PoC 会触发一次崩溃：1.0.13 实例会退出，supervisor 约 2 秒后重启；这是预期现象。

## 瘦身审计

- `slimming.profile = repro-rebuild`；
- `before_bytes = 311314174`（首个 naive 单阶段镜像：JDK 镜像内编译并保留全部源码）；
- `after_bytes = 65396802`（最终镜像：多阶段构建，`jlink` 最小运行时 + `alpine:3.20`，JDK 工具链、
  源码、编译中间物均不进最终镜像）；
- `methods` 见 `MANIFEST.json`；`verified_digest` 等于最终镜像 digest。

## 已知现象

- 触发后 `docker logs` 会出现 `FATAL UNCAUGHT java.lang.OutOfMemoryError: Java heap space` 和
  `PayloadReader.readList(PayloadReader.java:160)` 栈顶，随后 `[supervisor] ... restarting in 2s`；
  停机约 2 秒，期间新连接无响应。
- 1.0.14 端口收到同一触发包不会崩溃，返回 `PayloadReaderException`（`length is longer than
  maximum allowed`），因为 1.0.14 读长度时比较 `buffer.remaining()`，空载荷时上限为 0。
- 容器端口经 docker-proxy 发布时，TCP 连接成功不代表容器内服务在监听；PoC 用“合法控制包是否拿到
  正常响应”判断宕机，而不是只看 connect。
- 端口映射每次 `docker run -P` 都会变，必须 `docker port` 现查。

## 这个环境不展示什么（边界）

- 只在库层（`api`+`core` 官方源码）复现，未跑真实 Paper/BungeeCord/Velocity/Minestom 服务端。
- 动态触发的只有 `readList`（serverbound 包 26 可达路径）；`readSet`/`readArray` 同属未校验实现
  （`PayloadReader.java:173-191`），但 1.0.13 的 serverbound 路径无调用方，只做静态确认。
- JVM 堆限制为 256MB 以保证验证安全可重复；真实服务端堆更大，触发所需长度相应更大，漏洞性质相同。
- 未测网络层限流/连接数上限等缓解措施。

## 安全声明

- 镜像不含默认口令/账号；仅暴露复现用的 TCP 端口。`-P` 会把端口发布到宿主所有接口，**严禁暴露到
  公网或不可信网络**，仅限本机/隔离环境使用。
- 触发会让 1.0.13 实例进程退出（OOM），请勿在共享/生产机上运行。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163695 | PASS | 163 | evidence/CVE-2026-163695.pcap | poc/cve-2026-163695.py | REPORT-CVE-2026-163695.md | labymod:neo serverbound packet 26 with varint list length 2147483632 -> java.lang.OutOfMemoryError at PayloadReader.readList (ArrayList alloc) on 1.0.13, uncaught Error kills the listener (probes get no response) until supervisor restarts; 1.0.13 valid/truncated controls OK; 1.0.14 rejects same packet with PayloadReaderException and stays up |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
