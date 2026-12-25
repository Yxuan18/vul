# Edimax BR-6428nS V2 1.16 漏洞复现交付

目标：Edimax BR-6428nS V2（N300 无线路由器，Realtek RTL8196C，MIPS32 大端，uClibc）固件 1.16 的 `/bin/webs`
（Boa 0.94.14rc21 派生）三条漏洞。镜像为 **完整固件拟真镜像**（`role=firmware`，fidelity=`rootfs-userspace`，qemu-user
用户态仿真原厂 rootfs + 原厂 `/bin/webs`），镜像名 `edimax_br6428ns_v2_full:1.16`，
digest `sha256:9cc9f47502994352bf36201642fdbbe25fb20c6692efa1659eb54f3c95909538`。

## 快速开始

```bash
# 1) 载入镜像（项目根目录下唯一的镜像 tar；sha256/字节数见 MANIFEST.json 的 tar_sha256 / tar_bytes）
docker load -i /home/wsl/chat/edimax_br-6428ns_v2_1.16/*.tar
# 2) 仅监听回环，避免暴露到网络
docker run -d --name edimax-br6428ns -p 127.0.0.1:18216:80 edimax_br6428ns_v2_full:1.16
# 3) 基础检查
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18216/detect.asp   # 200
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18216/index.asp    # 401
# 4) 逐条复现（PoC 自动发现正在运行的容器端口映射，也可用 --target/--container）
python3 poc/cve-2026-156911.py
python3 poc/cve-2026-156912.py
python3 poc/cve-2026-156913.py
# 5) 结束
docker rm -f edimax-br6428ns
```

- 固件拟真细节、改动集与已知偏差见 `FIRMWARE.md`（与 `MANIFEST.json` 的 `images[].firmware / emulation /
  checks / verification` 一致）。
- 镜像验证：`firmware-verify.sh edimax_br6428ns_v2_full:1.16 --project <本目录> --wait 60 --update-manifest`
  结果 `FIRMWARE_VERIFY: PASS checks=5 manifest=updated`。

> **安全警告**：该 Web 管理界面使用原厂弱默认口令（`admin` / `1234`，401 realm 明文回显），且 goform 接口默认
> 未认证。镜像仅供本地隔离实验，**严禁暴露到公网或不可信网络**；`-P` 会把 80 发布到宿主全部接口，请只用
> `-p 127.0.0.1:<port>:80`。

## 漏洞与结论

| CVE | 类型 | CVSS | 结论 | 一句话证据 |
|---|---|---|---|---|
| CVE-2026-156911 | `/goform/formUpload` 固件签名/校验不当（未认证任意固件刷写） | 10.0 | PASS | 构造 `cr6g` 头 + 16 位校验和的 131088 字节镜像经 `formUpload` 写入模拟 flash 0x10000，返回 200 Upgrade 页，flash 与上传镜像逐字节一致；对照组全零被拒且 flash 不变 |
| CVE-2026-156912 | `/goform/formUploadConfig` 缺失认证（未认证任意配置改写） | 10.0 | PASS | 未认证上传构造配置（SSID 改为 PWNED-TEST），返回 200 Reloadsuccess，重启后设备自导出 `formSaveConfig` 解码显示 SSID=PWNED-TEST；对照组校验和未配平被拒 |
| CVE-2026-156913 | `/goform/setWAN` `pppUserName` 越界写 | 7.5 | PASS | 128 字节 `pppUserName` → 断开连接且 webs 进程死亡（守护日志记录 terminated/restarting）；127 字节对照 → 302 存活无重启 |

每条漏洞的详细过程、抓包证据（nonce 绑定）、对照组、边界与偏差见 `REPORT-<CVE>.md`；pcap 在 `evidence/`，
`evidence/SHA256SUMS` 记录校验和，`evidence/MAP.tsv` 记录抓包映射。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156911 | PASS | 50 | evidence/CVE-2026-156911.pcap | poc/cve-2026-156911.py | - | unauthenticated POST /goform/formUpload with crafted 131088-byte cr6g image (16-bit checksum rebalanced) -> HTTP 200 Upgrade page; emulated flash /dev/mtdblock0@0x10000 now byte-identical to the uploaded image (sha256 a29ae9466aefe914df401fd0715df4fb9f145ad82b0a49cd83c67c7a4c68c038); control all-zero payload -> HTTP 200 InvalidSomething/FileFormat page and flash unchanged |
| CVE-2026-156912 | PASS | 118 | evidence/CVE-2026-156912.pcap | poc/cve-2026-156912.py | - | unauthenticated POST /goform/formUploadConfig with crafted config archive (SSID edimax.setup -> PWNED-TEST, 8-bit checksum rebalanced) returned HTTP 200 page showText(Reloadsuccess); after webs restart the device's own export POST /goform/formSaveConfig decodes to SSID=PWNED-TEST; control (same change, checksum not rebalanced) -> HTTP 200 Invalidconfig page and SSID stays edimax.setup |
| CVE-2026-156913 | PASS | 80 | evidence/CVE-2026-156913.pcap | poc/cve-2026-156913.py | - | unauthenticated POST /goform/setWAN wanMode=2 with 128-byte pppUserName drops the connection and kills the single-process /bin/webs (emulated device unreachable, supervisor logged '2026-12-23T17:00:00Z webs process terminated; restarting' and restarted it); the identical request with 127 bytes returns HTTP 302 (-> /probe.asp) and the service stays alive with no restart |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 目录结构

```
MANIFEST.json           交付契约（镜像 firmware/emulation/checks/verification、3 条 CVE 条目）
README.md               本文件
FIRMWARE.md             固件拟真镜像说明（来源、哈希、改动集、仿真与偏差、验证）
REPORT-CVE-*.md         3 份复现报告
poc/cve-2026-*.py       3 个 PoC（可独立运行，带 X-Repro-Nonce）
evidence/*.pcap         3 条漏洞的抓包证据（+ SHA256SUMS、MAP.tsv）
*.tar                   完整固件镜像导出 tar（校验和见 MANIFEST.json）
```

## 环境与依赖

- 宿主：Docker（仅本机回环端口）、python3 标准库即可运行 PoC；抓包证据由 `dumpcap` 采集（状态在
  `~/.cache/vuln-repro-capture/`）。
- 镜像内：x86 busybox（`/emu/busybox`）+ `qemu-mips-static`（`/emu/qemu-mips-static`）运行原厂 `/bin/webs`；
  详见 `FIRMWARE.md`。
- 未使用 `--privileged` / `--cap-add` / `--device` / `--network host`，未修改宿主网络或 binfmt。
