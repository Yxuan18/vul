# TRENDnet TV-IP751WIC 1.03.03 —— 完整固件镜像 + CVE-2026-156589 复现交付

本目录是交付根目录。包含一个原厂 rootfs 的固件拟真镜像（`role=firmware`，rootfs-userspace /
qemu-user，跑原厂 `/bin/lanconfig`）和 CVE-2026-156589（`/bin/lanconfig` LANDAP 认证前栈缓冲区
溢出）的复现三件套（PoC / PCAP / 报告）。

- 交付契约：`MANIFEST.json`（镜像 digest、固件溯源、checks/verification、tar_sha256/tar_bytes、CVE 条目）
- 固件镜像说明：`FIRMWARE.md`（来源、rootfs 改动集、仿真方式、已知偏差、验证方式）
- 漏洞报告：`REPORT-CVE-2026-156589.md`
- PoC：`poc/cve-2026-156589.py`
- 证据：`evidence/CVE-2026-156589.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156589 | PASS | 11 | evidence/CVE-2026-156589.pcap | poc/cve-2026-156589.py | REPORT-CVE-2026-156589.md | benign 88-byte LANDAP opcode 0xA2 request answered with auth-failure reply eefe0001a20000000000000000000000020001000000 (daemon alive); 512-byte Base64 admin-ID overflow packet received no reply and a following benign request also got no reply -> /bin/lanconfig died from the stack overflow |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['images'][0];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i trendnet-tv-ip751wic_full-10303.tar
IMG=trendnet-tv-ip751wic_full:1.03.03
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 digest
```

## 启动与访问

```bash
docker run -d --name tvip751wic-cve -p 127.0.0.1::8080 -p 127.0.0.1::62976/udp "$IMG"
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' tvip751wic-cve)
docker logs tvip751wic-cve | head -8
curl --noproxy '*' -sS "http://$IP:8080/cgi-bin/emustatus.cgi"   # 仿真状态 + 良性 LANDAP 存活探测
```

启动后 `docker logs` 应看到开机行与
`starting: /bin/lanconfig (vendor MIPS uClibc, via qemu-mipsel-static)`，状态页应显示
`landap_udp62976_listen=up`、`landap_benign_probe=REPLY eefe0001a200...02`、`landap_alive=yes`。

一键验证（对照 = 良性 88 字节报文应有认证失败应答；触发 = 512 字节溢出报文后守护进程死亡）：

```bash
python3 poc/cve-2026-156589.py --target "$IP:62976"     # 末行 REPRO_VERDICT: PASS ...
```

注意：`lanconfig` 只能被溢出打死一次——PoC 之后需要 `docker rm -f` 重建容器再验证。
从宿主 `127.0.0.1:<docker 发布的 UDP 端口>` 访问可能收不到应答（本机 Docker 回环代理行为）；
请用**容器 IP:62976**（如上 `docker inspect`）或宿主非回环 IP 的发布端口。

## 默认凭据与安全声明

- 本镜像**没有暴露需要登录的网络服务**：原厂 Web UI（`alphapd`）因需要厂商 `/dev/gpio` 驱动
  在本仿真环境无法启动（见 `FIRMWARE.md`）；8080 端口是只读的仿真状态页与良性 LANDAP 探测。
  entrypoint 写入的合成 `/etc/passwd`（`admin`）仅对应原厂开机脚本的格式，没有登录服务使用它。
- **镜像内运行的是原厂二进制（不可信代码）**，`/bin/lanconfig` 默认监听 UDP 62976；`docker run -P`
  会把端口发布到宿主**所有接口**。**严禁把映射端口暴露到公网或不可信网络**；仅在受控实验主机
  上运行，必要时只发布到 `127.0.0.1`。
- 复现会**崩溃**容器内的 `/bin/lanconfig`（非破坏性，不改写 flash/配置）；重建容器即可恢复。

## 目录结构

```
MANIFEST.json                 交付契约（镜像/固件/checks/verification/tar/CVE 证据绑定）
FIRMWARE.md                   固件拟真镜像说明（来源、rootfs 改动集、仿真偏差）
README.md                     本文件（导入/启动/安全声明）
REPORT-CVE-2026-156589.md     漏洞复现报告（静态 + 动态 + 边界）
poc/cve-2026-156589.py        PoC（PRINT 最后一行 REPRO_VERDICT: ...）
evidence/CVE-2026-156589.pcap 抓包（11 帧，含本次 nonce）
evidence/SHA256SUMS           pcap 校验和
evidence/MAP.tsv              抓包溯源（iface/filter/时间/帧数/nonce）
trendnet-tv-ip751wic_full-10303.tar   镜像 tar 交付物（sha256/字节数见 MANIFEST）
```

构建材料（Dockerfile、解包 rootfs、qemu 二进制、日志等）不在交付目录，已归档到兄弟目录
`../trendnet_tv-ip751wic_1.03.03_build/`。
