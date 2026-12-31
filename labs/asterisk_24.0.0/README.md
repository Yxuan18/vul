# Asterisk 24.0.0 漏洞复现交付（CVE-2026-162887）

本目录是 Asterisk 24.0.0 的漏洞复现交付：种子 CVE-2026-162887（chan_iax2 驱动
`iax_parse_ies()` 对超大 `IAX_IE_APPARENT_ADDR` 元素越界写，未认证远程 UDP 4569 触发）。
每条漏洞的三件套为 `poc/cve-<id>.py`、`REPORT-CVE-<id>.md`、`evidence/CVE-<id>.pcap`，
登记在 `MANIFEST.json`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162887 | PASS | 16 | evidence/CVE-2026-162887.pcap | poc/cve-2026-162887.py | REPORT-CVE-2026-162887.md | Asterisk 24.0.0 chan_iax2: POKE/PONG alive; call-token NEW->CALLTOKEN; control NEW (token+16B APPARENT_ADDR)->ACK and alive; control NEW (token+255B zero APPARENT_ADDR) alive; trigger NEW (token+255B APPARENT_ADDR overwriting ies.serviceident=0x4141414141414141 and provverpres=1, nonce=RV-0ee9406eee9aae9af5411f73 in CALLING_NAME) -> server dead (3/3 POKE probes got no PONG; SIGSEGV in check_provisioning snprintf) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与镜像导入

- 镜像 tag：`asterisk:24.0.0`（`image.role = repro`）
- 镜像 digest：`sha256:8338f8bd2ea3fbd7cac06d15f8fd90a470ac207a8274cf067546283bb201eb0b`
- 镜像大小：117,283,726 字节
- 外部 tar（**不在交付目录内**）：`/home/wsl/chat/docker_tar/asterisk_24.0.0.tar`
  （外部 tar 目录 `/home/wsl/chat/docker_tar/`）
  - tar sha256：见 `MANIFEST.json` 的 `image.tar_sha256`
  - tar 字节数：见 `MANIFEST.json` 的 `image.tar_bytes`
  - 校验和以本目录 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本交付
    不生成 `.tar.sha256` 伴生文件，也不依赖它）。

导入与校验：

```bash
# 1) 校验 tar（应与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 一致）
ls -l /home/wsl/chat/docker_tar/asterisk_24.0.0.tar
sha256sum /home/wsl/chat/docker_tar/asterisk_24.0.0.tar

# 2) 导入镜像（也可以用 *.tar 自发现：docker load -i /home/wsl/chat/docker_tar/*.tar）
docker load -i /home/wsl/chat/docker_tar/asterisk_24.0.0.tar
docker image inspect -f '{{.Id}} {{.Size}}' asterisk:24.0.0
```

导入后 `docker image inspect` 应显示 digest
`sha256:8338f8bd2ea3fbd7cac06d15f8fd90a470ac207a8274cf067546283bb201eb0b`、大小 117,283,726 字节。

镜像构成：多阶段构建。builder 用 `debian:trixie-slim` 从上游 Asterisk 24.0.0 源码
（tag `24.0.0`，commit `86036c129fcef897d2fa8ce6034307a8772a4921`）编译安装；runtime 用
`debian:trixie-slim`，只保留 `/usr/sbin/asterisk`、`/usr/lib/libasteriskssl.so.1`、仅
`chan_iax2.so` 的模块目录与 `/etc/asterisk/{asterisk.conf,modules.conf,iax.conf,logger.conf}`。
构建材料在 `docker/` 与 `src/`（构建期目录，交付前由 `clean-delivery.sh` 归档移出）。

## 2. 镜像瘦身审计摘要

- `slimming.profile = repro-rebuild`（允许重建瘦身）
- `before_bytes = 1,304,918,540`（naive 单阶段构建/开发容器：含编译工具链、源码与构建产物）
- `after_bytes = 117,283,726`（最终 runtime 镜像）
- `verified_digest = sha256:8338f8bd2ea3fbd7cac06d15f8fd90a470ac207a8274cf067546283bb201eb0b`
- `methods`：`multi-stage-build`、`debian-trixie-slim-runtime`、
  `drop-build-toolchain-and-source`、`apt-no-install-recommends`、`same-layer-cleanup`、
  `keep-only-chan-iax2-module`

（before/after 字节数与 digest 均由 `slim-audit.sh` 在最终验证之后实测写入 `MANIFEST.json`；
naive 镜像 `w009/asterisk-naive:before` 只用于前后对比，不在交付 tar 内。）

## 3. 启动容器

推荐用固定端口映射（**只绑 `127.0.0.1`**，与下方 PoC 命令一致）：

```bash
docker rm -f asterisk-repro 2>/dev/null || true
docker run -d --name asterisk-repro -p 127.0.0.1:14569:4569/udp asterisk:24.0.0
sleep 2
docker logs asterisk-repro     # 应看到 "Binding IAX2 to address 0.0.0.0:4569" 与 "Asterisk Ready."
```

- 容器内服务：IAX2 信令监听 UDP 4569（`chan_iax2.so`）；entrypoint 以前台方式运行
  `/usr/sbin/asterisk -f -C /etc/asterisk/asterisk.conf`（PID 1 即 asterisk，崩溃后容器退出）。
- 用 `docker run -itdP asterisk:24.0.0` 也可以，但 `-P` 每次重新分配宿主端口，必须用
  `docker port asterisk-repro 4569/udp` 现查端口；`-P` 会发布到宿主所有接口，仅限隔离实验网。
- 默认凭据：**无**。`iax.conf` 未配置任何 user/peer/secret（漏洞无需认证）；不提供 Web/AMI 服务。
- 配置：`/etc/asterisk/iax.conf` = `bindport=4569 / bindaddr=0.0.0.0 / delayreject=yes`；
  `/etc/asterisk/modules.conf` = `autoload=no` + `load=chan_iax2.so`。

## 4. 漏洞复现验证

```bash
# 手工运行 PoC（REPRO_NONCE 会写入 CALLING_NAME IE 并出现在 pcap 中）
REPRO_NONCE=RV-example0123 python3 poc/cve-2026-162887.py --target 127.0.0.1:14569

# 正式验证（抓包 + nonce 校验 + 回写 MANIFEST；需先起一个全新容器，触发会让 Asterisk 崩溃）
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-162887.py \
  --target 127.0.0.1:14569 --cve CVE-2026-162887 \
  --capture-filter 'udp and port 14569' --iface any \
  --max-secs 60 --timeout 120 --force --update-manifest
```

PoC 断言链（全部通过才 PASS）：POKE→PONG 基线存活 → 空 CALLTOKEN 的 NEW 换取 token →
正常 16 字节 APPARENT_ADDR 的 NEW 得到 ACK 且存活 → 255 字节全零 APPARENT_ADDR 的 NEW 后仍存活 →
255 字节 APPARENT_ADDR 覆盖 `serviceident=0x4141414141414141`、`provverpres=1` 的 NEW 后
连续 3 次 POKE 无应答（Asterisk 崩溃，容器 `exit=139`）。

## 5. 已知现象

- 启动时 Asterisk 会对缺失的其它配置文件（`cdr.conf`、`cel.conf`、`features.conf`、
  `acl.conf`、`udptl.conf`、`manager.conf`、`indications.conf` 等）打印 ERROR/WARNING，
  属于本最小化镜像的正常现象，不影响 IAX2 监听与漏洞复现。
- `docker logs` 中崩溃前没有崩溃日志：SIGSEGV 直接终止进程，容器退出码为 139
  （`docker inspect asterisk-repro --format '{{.State.ExitCode}}'`）。
- 触发验证会杀死 Asterisk（容器退出）；再次复现前必须重新 `docker run` 一个新容器。
- 本镜像只保留 `chan_iax2.so`，其它 Asterisk 模块（如 SIP/PJSIP、AMI、HTTP）不可用，属预期。

## 6. 边界（这个环境不展示什么）

- 只复现 NEW → `check_provisioning()` 路径（未认证远程 DoS）；公告提到的 TXREQ /
  `try_transfer()` 路径未在本交付中复现。
- 未展示 RCE / 信息泄露利用；公告只声称 DoS（CVSS 3.1 8.2，C/I 不受影响）。
- 未包含修复版本镜像（>24.0.0）对照；修复判断依据 Debian bug #1158208 的补丁描述。
- 环境为单容器 loopback 实验环境，不含真实网络延迟/防火墙/DNS/多节点部署。

## 7. 安全声明

- 仅用于隔离实验环境/本地回环复现；容器内 IAX2 服务无认证凭据配置，请勿将端口暴露到公网或
  不可信网络。
- 启动命令请保持 `-p 127.0.0.1:<port>:4569/udp`（只绑回环），不要用 `--network host`、
  `--privileged`、`--cap-add`、`--device`。
