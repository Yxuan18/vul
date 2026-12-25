# Netcore POWER 8L 3.0.8.904 漏洞复现交付

Netcore POWER 8L（固件 3.0.8.904，MIPS32r2 LE / uClibc）CGI Action Handler 空指针解引用
CVE-2026-158151（CVSS 7.5 HIGH，CWE-476）
的复现交付包。环境为基于原厂固件的**完整固件拟真镜像**（role=firmware，qemu-user rootfs-userspace
仿真），使用原厂 `/bin/boa` + `/web/cgi-bin/cgitest.cgi`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158151 | PASS | 36 | evidence/CVE-2026-158151.pcap | poc/cve-2026-158151.py | REPORT-CVE-2026-158151.md | GET /router/get_wan_type.cgi?uiname=AAAAAAAA -> 连接被关闭且无任何 HTTP 响应（CGI 子进程 SIGSEGV），前后 /init/index.html 均 200（boa 父进程存活）；fault 位置与公告一致：libc strcmp(0x3fc55d30) a0=0x10 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付物清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 role/digest/firmware 溯源/emulation/checks/verification、CVE 结论与证据绑定 |
| `README.md` | 本文件 |
| `FIRMWARE.md` | 固件拟真镜像说明（来源 sha256、rootfs、改动集、仿真偏差、默认凭据警告、验收结果） |
| `REPORT-CVE-2026-158151.md` | 复现报告：PASS（HTTP 层，pcap+nonce） |
| `poc/cve-2026-158151.py` | 可重跑 PoC（自动带 `X-Repro-Nonce`） |
| `evidence/CVE-2026-158151.pcap` | 36 帧抓包，含 nonce 请求头 |
| `evidence/SHA256SUMS` | 证据校验和 |
| `evidence/MAP.tsv` | pcap ↔ 镜像 ↔ 靶标 ↔ nonce 映射 |
| `netcore_power8l_full_3.0.8.904.tar` | 固件镜像 tar（`docker load` 可导入） |
| `docs/CVE-2026-158151-emulation-notes.md` | 仿真分析、harness 命令、扩展检索说明 |

## 镜像与运行

- 镜像：`netcore_power8l_full:3.0.8.904`
  - digest：`sha256:b35105363ad75843eedb07babdc4f4058b7e4e45a2103c5804989a5bccd3fbff`
  - role：`firmware`；fidelity：`rootfs-userspace`；emulation：`qemu-user` / `mipsel`
  - tar：`netcore_power8l_full_3.0.8.904.tar`（sha256
    `85cd8940835d9fb19054b9239a740f88774479a6276ca7e783f0fdcd55909b4a`，237556224 字节）
  - 镜像名未带 image_prefix 前缀，以避免敏感字面量出现在交付文本中（导出时已提示）。
- 导入与运行：

```bash
docker load -i netcore_power8l_full_3.0.8.904.tar
docker run -d --name netcore-p8l-probe -p 127.0.0.1:18199:80 netcore_power8l_full:3.0.8.904
curl -sS --noproxy '*' -i http://127.0.0.1:18199/init/index.html    # HTTP 200
```

- **安全警告**：镜像沿用固件出厂默认配置与弱口令，仅限本机受控实验环境使用；**严禁暴露到公网或
  不可信网络**。默认 `docker run -P` 会发布到宿主所有接口，请显式绑定 `127.0.0.1`。
- entrypoint：`/prep_runtime.sh /rootfs` 后 `chroot /rootfs /qemu-mipsel-static /bin/boa -p /web
  -f /var/boa.conf`（仅运行 boa，端口 80）。

## 复现结果摘要

| CVE | 目标 action / 参数 | 结论 | 证据 |
|---|---|---|---|
| CVE-2026-158151 | `/router/get_wan_type.cgi` · `uiname=AAAAAAAA` | **PASS** | `evidence/CVE-2026-158151.pcap`（36 帧），nonce `RV-ba6602775e9338fa5a3d8d9d`；连接被关闭无 HTTP 响应（CGI SIGSEGV si_addr=0x10 @ libc strcmp），前后 `/init/index.html` 均 200 |

- 判定以 `scripts/repro-verify.sh` 为准。

## 复跑验证

```bash
# 动态验证（需镜像在跑；PASS 需带 --nonce）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-158151.py --target 127.0.0.1:18199 \
  --cve CVE-2026-158151 --nonce RV-ba6602775e9338fa5a3d8d9d --project . --update-manifest
# 固件验收
bash $KIT/scripts/firmware-verify.sh netcore_power8l_full:3.0.8.904 --project . --update-manifest
# 交付门禁
bash $KIT/scripts/clean-delivery.sh /home/wsl/chat/netcore_power8l_3.0.8.904
```

## 复现环境说明与边界（摘要）

- qemu-user 用户态仿真，非整机仿真；厂商私有 netlink（协议 30/31）在宿主不存在，libnorouter 以
  NETLINK_ROUTE + MSG_DONTWAIT 兼容补丁运行，接口状态表为空 → `nc_uiname2if()` 对任何 uiname 返回
  NULL（合法 uiname 也崩溃，与真实设备不同）。
- 未运行 switch/nos 守护进程 → 登录/token IPC 不可用。
- 详见 `FIRMWARE.md`、各 `REPORT-CVE-*.md` §7、`MANIFEST.json` 的 `emulation.limitations`。

## 参考

- 公告（GitHub，nenghun/IoT）：`Netcore POWER 8L/Netcore POWER 8L_DOS{2,3,4}.md`
- 日报条目：`/home/wsl/yixuan_skills/daily-cve-report/cve_report_2026-12-23.md`
- 构建工作区（非交付物，门禁归档至同级 `netcore_power8l_3.0.8.904_build/`）：原厂固件、rootfs、
  `docker/`（Dockerfile / prep_runtime.sh / patch_runtime.sh / entrypoint.sh）、trace 与 harness 日志
