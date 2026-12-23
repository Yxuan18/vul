# D-Link DIR-882 A1 4.0.1 —— 完整固件镜像 + CVE-2026-156833 复现交付

本目录是交付根目录。包含一个原厂 rootfs 的固件拟真镜像（`role=firmware`，rootfs-userspace /
qemu-user）和 CVE-2026-156833（`/sbin/tr069` TR-069 CWMP Client UDP connection-request 栈缓冲区
溢出）的复现三件套（PoC / PCAP / 报告）。

- 交付契约：`MANIFEST.json`（镜像 digest、固件溯源、checks/verification、tar_sha256/tar_bytes、CVE 条目）
- 固件镜像说明：`FIRMWARE.md`（来源、rootfs 改动集、仿真方式、已知偏差、验证方式）
- 漏洞报告：`REPORT-CVE-2026-156833.md`
- PoC：`poc/cve-2026-156833.py`
- 证据：`evidence/CVE-2026-156833.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/`（含 NVD/CVE.org 扩展检索候选：`docs/CVE-2026-156833-nvd-candidates.md`）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156833 | PASS | 2 | evidence/CVE-2026-156833.pcap | poc/cve-2026-156833.py | REPORT-CVE-2026-156833.md | tr069 SIGSEGV at pc=0x41414141/ra=0x41414141 after UDP "GET <2000B> HTTP/1.1" datagram (nonce RV-a85c46e9995a02de314d0adb); benign GET / handled normally (returned to 0x473680) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
cd /home/wsl/chat/dlink_dir-882_4.0.1
sha256sum dir882_full_4.0.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['images'][0];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i dir882_full_4.0.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':4.0.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 digest
```

## 启动与访问

```bash
# 固件验收（仅状态 harness；只绑 127.0.0.1）
docker run -d --name dir882-cve -p 127.0.0.1:8080:80 "$IMG"
curl --noproxy '*' -s http://127.0.0.1:8080/ | head -20
curl --noproxy '*' -s http://127.0.0.1:8080/cgi-bin/tr069
```

> 安全提示：harness 状态页**无认证**；端口映射请显式绑 `127.0.0.1`（或仅在隔离实验网络内）。  
> **默认 `-P` 会把端口发布到宿主所有接口**（`0.0.0.0`），**严禁**把本镜像/容器暴露到公网或
> 不可信网络。测试完用 `docker rm -f <name>` 清理。

启动后 `docker logs dir882-cve` 应看到原厂 `/VERSION`（`NAME: DIR_882_MT7621AT`、`VERSION: 4.0.1`）、
`starting: /sbin/tr069 under qemu-mipsel-static` 等。tr069 在 qemu-user 下因原厂 deuteron 配置服务
不服务配置库而停在重试循环（见 `FIRMWARE.md` 已知偏差），不影响漏洞复现。

复现 CVE-2026-156833（需要 gdbstub 开关，端口只绑 127.0.0.1）：

```bash
docker rm -f dir882_repro 2>/dev/null
docker run -d --name dir882_repro -e DIR882_ARM_GDBSTUB=1 \
  -p 127.0.0.1:12345:12345/tcp -p 127.0.0.1:17747:17547/udp "$IMG"
sleep 3
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
  poc/cve-2026-156833.py --cve CVE-2026-156833 --project . \
  --capture-filter "udp port 17747" --iface lo --update-manifest
docker rm -f dir882_repro
```

或直接手动跑 PoC（`REPRO_NONCE` 必须是本次自定字符串，PoC 会把它放进触发数据报）：

```bash
REPRO_NONCE="RV-demo-$(date +%s)" python3 poc/cve-2026-156833.py \
  --gdb-host 127.0.0.1 --gdb-port 12345 --udp-host 127.0.0.1 --udp-port 17747
# 末行应为 REPRO_VERDICT: PASS ...（SIGSEGV at pc=0x41414141 ra=0x41414141）
```

> 注意：PoC 跑完后被调试的原厂 tr069 已崩溃退出，gdbstub 断开；**重跑请重建容器**。
> 端口被占用时用 `DIR882_GDB_PORT` / `DIR882_UDP_PORT` 环境变量或 `--gdb-port/--udp-port`，
> 并相应调整 `docker run -p` 与抓包过滤器。

## 默认凭据

- 本镜像**没有启动原厂 Web UI**，不需要/不提供 Web 登录。
- harness 状态页（80/tcp）无认证，仅用于受控实验；**严禁暴露到公网/不可信网络**。
- 复现用的 gdbstub（12345/tcp）与漏洞 UDP socket（容器 17547/udp）仅在 `DIR882_ARM_GDBSTUB=1`
  时存在，**只应绑定 127.0.0.1**。

## 已知现象

- `tr069` 在 qemu-user 下不会自行打开 TR-069 UDP connection-request 端口（deuteron 配置服务
  不工作）；复现通过 gdbstub 在原厂进程内建 socket/bind 并进入原厂 `FUN_0046e108` 接收循环，
  数据报经真实 UDP socket 到达（最小环境 shim，详见 `REPORT-CVE-2026-156833.md` §2/§3/§7）。
- 无持久化卷：`docker restart`/`docker rm` 后 `/tmp` 重建，状态回到初始态。

## 目录清洁与复核

交付前已运行 `clean-delivery.sh`：构建材料（`docker/`、`work/`）归档在兄弟目录
`dlink_dir-882_4.0.1_build/`，不在交付目录内。交付目录只保留 `poc/`、`evidence/`、`docs/`、
顶层 `*.md`、已登记的 tar、`MANIFEST.json`。
