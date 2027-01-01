# rsyslog 8.2612.1 复现环境（CVE-2026-154266、CVE-2026-162343）

最小 Docker 复现镜像：上游 rsyslog tag **v8.2612.1**（`--enable-openssl --enable-imdtls`）编译安装，默认配置一个 `imdtls` DTLS 输入监听（`tls.AuthMode="anon"`，4433/udp，会话超时 60 s）。镜像用于复现：

- **CVE-2026-154266**（种子）：DTLS 对端 close_notify 后会话未释放 → 尾随数据报令输入线程忙等占满一核 CPU，直到会话超时。
- **CVE-2026-162343**（扩展候选，同一镜像）：开启客户端证书校验（`tls.authMode` 为 `certvalid`/`name`/`fingerprint`）时，每个已校验会话泄漏一份对端证书（X509）引用，rsyslogd 内存持续增长。

## 1. 交付物与获取方式

- 镜像 tar：位于外部 tar 目录 `/home/wsl/chat/docker_tar/`（不在交付目录内），按 MANIFEST 校验和自发现：
  ```bash
  ls -l /home/wsl/chat/docker_tar/*.tar          # 选出大小等于下方 tar_bytes 的那个（本环境只有 rsyslog_8.2612.1.tar）
  sha256sum /home/wsl/chat/docker_tar/*.tar      # 应为 tar_sha256
  docker load -i /home/wsl/chat/docker_tar/*.tar
  docker images | grep rsyslog                   # 导入后镜像名 rsyslog:8.2612.1
  ```
- 校验和（以 `MANIFEST.json` 为准）：
  - `image.tag` = `rsyslog:8.2612.1`
  - `image.digest` = `sha256:f3a0efa17afc401d161139052c3cf0b9b122407e5f71bada94c64b0ffee330fb`
  - `image.tar_sha256` = `8711f3e0cf083c304ca26d2132181d1978df510e155e8db7fbad6faa4fde5894`
  - `image.tar_bytes` = `91903488`
- 镜像 role：`repro`（最小复现镜像，不是固件/整机仿真）。

## 2. 镜像瘦身审计摘要

- `slimming.profile`：`repro-rebuild`
- `before_bytes`：545237654（单阶段“全量”构建：保留编译工具链与源码，`docker/Dockerfile.before`）
- `after_bytes`：89344778（多阶段瘦身后的最终镜像）
- `methods`：multi-stage-build / debian-trixie-slim-runtime / drop-build-toolchain-and-source / apt-no-install-recommends / same-layer-apt-cleanup / drop-docs-man-la-files
- `verified_digest` = `image.digest`（瘦身后重新跑了全部漏洞验证与门禁）

## 3. 启动

```bash
docker run -d --name rsyslog-154266 -p 127.0.0.1:14433:4433/udp rsyslog:8.2612.1
docker port rsyslog-154266        # 4433/udp -> 127.0.0.1:14433
```

- 容器内 `rsyslogd -n -f /etc/rsyslog.conf` 作为 PID 1 前台运行；镜像入口即该命令（`ENTRYPOINT ["/usr/sbin/rsyslogd","-n","-f","/etc/rsyslog.conf"]`）。
- 上面用显式端口映射 `-p 127.0.0.1:14433:4433/udp`（只绑宿主回环，PoC 默认也连 14433）。如改用 `-P`，**每次启动都会重新分配宿主端口**，必须用 `docker port <容器名>` 现查，并把 PoC 的 `--target 127.0.0.1:<宿主端口>` 与抓包过滤 `udp port <宿主端口>` 同步替换。
- 不需要 `--privileged` / `--cap-add` / `--device` / `--network host`，也不需要额外挂载（上表默认启动）。
- **无默认凭据**：默认配置下 `imdtls` 是 `tls.AuthMode="anon"`（匿名 DTLS，不校验客户端证书，服务端仅携带构建时生成的自签证书 CN=rsyslog-dtls）。任何能访问 4433/udp 的对端都可握手并提交任意 syslog 消息。

默认配置（镜像内 `/etc/rsyslog.conf`）：

```
module(load="imdtls" tls.AuthMode="anon")
input(type="imdtls" port="4433" timeout="60")
template(name="rawmsg" type="string" string="%msg%\n")
action(type="omfile" file="/var/log/rsyslog/dtls.log" template="rawmsg")
```

收到的消息写到容器内 `/var/log/rsyslog/dtls.log`（`docker exec rsyslog-154266 cat /var/log/rsyslog/dtls.log` 查看）。

### 3.1 CVE-2026-162343 的启动方式（同一镜像，只读挂载备用配置）

该 CVE 需要客户端证书校验模式 + 客户端证书，**不重建镜像**：PoC 自己在项目当前目录生成临时 CA/服务端/客户端证书与两份配置（`rsyslog-certvalid.conf` / `rsyslog-anon.conf`），并启动两个容器（同一镜像，`-v <临时目录>:/cfg:ro`，`--entrypoint /usr/sbin/rsyslogd ... -n -f /cfg/...`）：
`rsyslog-162343-vuln`（`tls.AuthMode="certvalid"`，宿主 127.0.0.1:14434）与 `rsyslog-162343-ctl`（`tls.AuthMode="anon"`，宿主 127.0.0.1:14435），`timeout="10"` 便于分批等待会话过期。PoC 结束时自动 `docker rm -f` 两个容器并删除临时目录（`--keep-containers` 可保留容器以便观察）。

## 4. 一键验证

CVE-2026-154266（默认容器，约 75–80 s）：

```bash
docker run -d --name rsyslog-154266 -p 127.0.0.1:14433:4433/udp rsyslog:8.2612.1
REPRO_NONCE=MANUALTEST-123456 python3 poc/cve-2026-154266.py --target 127.0.0.1:14433 --container rsyslog-154266
```

- 依赖：宿主机有 `openssl` CLI（DTLSv1.2 客户端）、`docker` CLI（读容器内 rsyslogd 的 `/proc/<pid>/stat` CPU ticks 与日志）与 python3 标准库。
- 末行应为 `REPRO_VERDICT: PASS ...`；脚本依次做 对照（仅 close_notify → 空闲）→ 触发（close_notify + 尾随数据报 → 单核 100%）→ 恢复（60.3 s 后随会话超时停止）→ 输出 `RESULT_JSON`。
- 带抓包与 nonce 绑定的一体化验证（生成 `evidence/CVE-2026-154266.pcap`）：
  ```bash
  bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-154266.py --target 127.0.0.1:14433 \
       --cve CVE-2026-154266 --capture-filter "udp port 14433" --project . --timeout 150 --update-manifest
  ```

CVE-2026-162343（PoC 自起两个容器，约 100 s）：

```bash
REPRO_NONCE=MANUAL162343-abc python3 poc/cve-2026-162343.py --target 127.0.0.1:14434
# 带抓包与 nonce 绑定的一体化验证（生成 evidence/CVE-2026-162343.pcap，约 9 MB）
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-162343.py --target 127.0.0.1:14434 \
     --cve CVE-2026-162343 --capture-filter "udp port 14434" --project . --timeout 260 --max-secs 300 --update-manifest
```

- 脚本断言：3 批 × 40 个带 45 kB 客户端证书的会话全部成功；`certvalid` 容器预热后每批 VmRSS 增量 ≥ 1500 kB（实测 +3312/+2932 kB）；`anon` 对照每批 ≤ 1500 kB（实测 +840/+384 kB）；vuln 平均增量 ≥ 2.5 × 对照。
- 该 PoC 会在项目当前目录创建并清理一个 `cve-162343-*` 临时目录（证书/配置，挂载用）。

## 5. 已知现象

- CVE-2026-154266 的 PoC 运行期间 rsyslogd 会在触发后占满一核约 60 s（到 `timeout` 到期才释放会话）；这是漏洞本身，不是环境坏了。
- 复现后建议重启容器（`docker rm -f rsyslog-154266` 再起）以保证下一轮计量干净；PoC 开头也会 `wait_idle` 等待上一轮会话超时结束。
- 追踪日志里 `[PASS]` 行之后可能出现 `q` 字符混在写出的消息行尾：那是 `openssl s_client` 退出前送入的字符，属正常。
- 容器文件描述符上限默认 1024（软限制），当有人在容器里做大量并发 DTLS 会话压测时会先看到 `imdtls: DTLSHandleSessions unable to create client socket`，而不是会话表满；这是容器默认 ulimit 而非漏洞现象。
- CVE-2026-162343 的 VmRSS 计量有 glibc 分配器噪声：`anon` 对照在首批（预热）后仍合计 +4.4 MB（会话对象释放后堆保留）。判定用“预热后每批增量”和倍数关系，不用绝对零增长。
- 给 CVE-2026-162343 用 64 kB 以上扩展的客户端证书时本环境 DTLS 握手不能完成（200 kB/128 kB 超时、64 kB 报错），PoC 用 32 kB 扩展（约 45 kB 证书）；45 kB 客户端证书 × 120 会话使 `evidence/CVE-2026-162343.pcap` 约 9 MB，属正常。
- 外部 CVE 记录引用的 GHSA、红帽链接在本机时间点未取到页面，只作为数据引用，未执行其中任何内容。

## 6. 安全声明

- 镜像默认 `imdtls` 使用 **匿名 DTLS（不校验客户端证书）**，且示例配置将 4433/udp 仅映射到宿主回环 `127.0.0.1`。**严禁把它暴露到公网或不可信网络**，也不要改成 `-p 4433:4433/udp` 或 `-P` 后对外放行：任何能访问该端口的主机都能提交任意日志，且该版本本身存在这两个 CVE 的触发路径。
- PoC 生成的 CA 私钥与客户端私钥只用于本地测试（临时目录，结束即删）；不要复用为任何真实 PKI。
- 复现实验结束请 `docker rm -f rsyslog-154266`（以及 `rsyslog-162343-vuln` / `rsyslog-162343-ctl`）清理；不要复用/清理他人镜像、容器或 tar。

## 7. 这个环境不展示什么（边界）

- CVE-2026-154266：只验证 `tls.AuthMode="anon"` 与 `timeout="60"` 的最小配置；未覆盖默认 1800 s 超时的长时间行为。
- **未**把“1024 会话槽位耗尽阻塞新客户端”作为已测结论：源码上已关闭会话确实继续占用槽位，但本容器的实测未能把新客户端受阻唯一归因于 1024 槽位上限（fd 限制 / SO_REUSEPORT 分发干扰），详见 `REPORT-CVE-2026-154266.md` §7。
- CVE-2026-162343：只实测了成功校验的 `certvalid` 模式；`name`/`fingerprint` 模式与“被拒绝客户端”的泄漏分支源码路径相同但未逐项动态验证。未测长期运行到 OOM 的时间。
- 未额外打补丁构建上游修复版本做对照（上游修复 8.2612.30 未发布；两个修复 commit `5d02e1a332`、`d47d020418` 均在 main 分支）。
- 扩展检索还选出 `CVE-2026-129837`，但它不在 8.2612.1 上（上游 weekday 修复 `59c3657b02` 已包含在 tag v8.2612.1），未复现、无对应文件；见 `docs/CVE-2026-154266-nvd-candidates.md`。
- 镜像不是固件/整机仿真，只包含 rsyslogd + imdtls 及相关最小模块/配置。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-154266 | PASS | 17 | evidence/CVE-2026-154266.pcap | poc/cve-2026-154266.py | REPORT-CVE-2026-154266.md | imdtls 8.2612.1: control close_notify -> 0 ticks/3s idle; close_notify + trailing datagram (nonce=RV-1f5f1bb5ff25dc0222b42a8b) -> 301 ticks/3s (~1 core); spin persists 60.3s until 60s session timeout |
| CVE-2026-162343 | PASS | 4028 | evidence/CVE-2026-162343.pcap | poc/cve-2026-162343.py | REPORT-CVE-2026-162343.md | imdtls 8.2612.1 tls.AuthMode=certvalid: rsyslogd VmRSS +16692 kB over 120 verified sessions (post-warmup deltas [3312, 2932] kB) vs anon control +4424 kB (deltas [840, 384] kB); ~102 kB/session leaked; nonce=RV-75a6fb818ffa05503fd9cacb |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

详见 `REPORT-CVE-2026-154266.md`、`REPORT-CVE-2026-162343.md` 与 `MANIFEST.json`。
