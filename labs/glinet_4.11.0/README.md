# GL.iNet GL-MT3000 4.11.0 —— CVE-2026-156901 复现交付

GL.iNet GL-MT3000 4.11.0 固件拟真镜像（`role=firmware`，`rootfs-userspace` / qemu-user aarch64）+
CVE-2026-156901（AstroWarp / SD-WAN 云 API `cloud/astrowarp.lua` 的 `commands.astrowarp.virtual_ip_info`
命令注入，以 root 执行）的 PoC、抓包证据与报告。

> **安全声明**：本镜像为受控实验环境。容器以 uid 0 运行，8080 端口的云命令端点**没有认证**
> （对应漏洞语义：云端命令通道），厂商 Web UI 只提供静态页、无登录后端。默认 `docker run -P`
> 会把端口发布到宿主所有接口 —— **严禁暴露到公网或不可信网络**，仅在本机/隔离实验网使用。
> 镜像内含原厂固件（不可信代码），请勿挂载宿主敏感目录/凭据。

## 交付物

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（固件镜像 provenance / emulation / checks / verification / tar 校验和 / CVE 条目） |
| `FIRMWARE.md` | 固件镜像说明：来源与校验、rootfs 改动集、仿真方式与已知偏差、设备身份、验证方式 |
| `REPORT-CVE-2026-156901.md` | 复现报告（结论 PASS、证据、对照、边界） |
| `poc/cve-2026-156901.py` | 可独立运行的 PoC（含对照；末行 `REPRO_VERDICT: ...`） |
| `evidence/CVE-2026-156901.pcap` | 76 帧真实抓包（本次运行 nonce 绑定） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | pcap 校验和与抓包溯源 |
| `docs/CVE-2026-156901-nvd-candidates.md` | 扩展检索候选文档（NVD + CVE.org 关键词检索） |
| `gl-mt3000_4.11.0_firmware.tar` | 固件镜像 tar（镜像交付物；校验和见 MANIFEST `image.tar_sha256` / `tar_bytes`） |

## 快速开始

```bash
docker load -i gl-mt3000_4.11.0_firmware.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'gl-mt3000:4.11.0' | head -1)
docker run -itdP --name gl-mt3000-repro gl-mt3000:4.11.0
PORT=$(docker port gl-mt3000-repro 8080/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$PORT/health"     # 服务状态 / AstroWarp 开关（默认关闭 = 0）
curl --noproxy '*' "http://127.0.0.1:$PORT/" | head -c 200   # 原厂静态 Web UI（Admin Panel）
```

一键复现（PoC + 抓包 + nonce 绑定 + 回写 MANIFEST，<kit> 为 vul 插件 kit 目录）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156901.py \
     --target "http://127.0.0.1:$PORT" --cve CVE-2026-156901 \
     --capture-port "$PORT" --update-manifest --project .
```

只跑 PoC：

```bash
REPRO_NONCE=RV-demo-123456 python3 poc/cve-2026-156901.py --target "http://127.0.0.1:$PORT"
```

清理容器：`docker rm -f gl-mt3000-repro`。

## 镜像里是什么

- 厂商 GL-MT3000 4.11.0 squashfs rootfs（aarch64，原样）+ `qemu-aarch64-static`，入口用固件自带
  `/usr/bin/eco`（lua-eco 4.1.10）运行一个 **LAB** HTTP 桥接（`/usr/local/lib/lua/5.4/lab/cloud_bridge.lua`，端口 8080）：
  - 静态托管原厂 `/www`；
  - `POST /sys/MT3000/4.11.0/02:00:00:00:00:01/command/astrowarp/virtual_ip_info/request` —— 复刻
    `gl-cloud` 的 MQTT 主题布局与 `g_commands[feature][command](payload)` 派发，直接调用**厂商原始字节码**
    `cloud/astrowarp.lua` 的 `commands.astrowarp.virtual_ip_info`。
- 漏洞：`data[i].virtualIp` / `data[i].ip` 被 `string.format("... -d %s -j DNAT --to-destination %s")`
  拼进 shell 命令并 `os.execute()`（root）。固件默认 `mptun.global.enable='0'`（功能未启用）也会执行。
- 详情、改动集与已知偏差见 `FIRMWARE.md`；证据链见 `REPORT-CVE-2026-156901.md`。

## 边界（摘要）

- 未连接真实 GL.iNet 云端，未运行厂商 `gl-cloud` MQTT 守护进程（容器内无法提供 `/proc/gl-hw-info/*`）——
  其云 MQTT 传输由 LAB HTTP 桥接替代，处理器仍是厂商原代码。
- qemu-user 无内核/netfilter；`/bin/sh` 为 lab x86_64 BusyBox 垫片（原因：无宿主 binfmt_misc 时
  qemu-user 无法嵌套 execve aarch64 二进制）。完整列表见 `FIRMWARE.md` §已知偏差 与报告 §7。

## 扩展复现

见 `docs/CVE-2026-156901-nvd-candidates.md`（NVD + CVE.org 关键词检索结果与处理记录）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156901 | PASS | 76 | evidence/CVE-2026-156901.pcap | poc/cve-2026-156901.py | REPORT-CVE-2026-156901.md | virtual_ip_info injection executed as uid=0 in firmware rootfs: GET /lab_proof_RV-802f52c27e046c30a33a8495.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; control benign input -> HTTP 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
