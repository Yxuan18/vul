# TOTOLINK N350RT 9.3.5u.6469 漏洞复现（固件拟真镜像 + PoC + 证据）

本目录是 TOTOLINK N350RT 固件 `V9.3.5u.6469_B20251023` 的完整固件拟真镜像与三条 CVE 的可复现交付：

| CVE | CVSS | 类型 | 组件 |
|---|---|---|---|
| CVE-2026-158535 | 10.0 CRITICAL | `/cgi-bin/cstecgi.cgi` 请求分发器 `/var/kkkkkk` 条件导致未认证访问（CWE-287/306） | cstecgi.cgi `main` / `getInitCfg` |
| CVE-2026-158533 | 9.9 CRITICAL | `setPasswordCfg` 存储超长 `admpass`，`loginAuth`/`getInitCfg` 二次 `strcpy` 栈溢出（CWE-119/121） | cstecgi.cgi `setPasswordCfg` / `loginAuth` / `getInitCfg` |
| CVE-2026-158534 | 9.9 CRITICAL | `getNtpCfg` 的 `server`（ntp_server0..2）`sprintf` 越界写（CWE-119/787） | cstecgi.cgi `setNtpCfg` / `getNtpCfg` |

镜像角色：`firmware`（`rootfs-userspace`，qemu-user 7.2.22 运行原厂 rootfs 里的原厂 lighttpd 与 cstecgi.cgi）。
固件是官方下载站现今唯一可得的 V9.3.5u.6469（公告点名 6466/6468 已下架，`fallback=true`，见 `FIRMWARE.md`）。

## 安全警告

- 镜像内是**原厂出厂配置**，默认口令 `admin` / `admin`。只按下面命令绑定 `127.0.0.1` 使用；
  **严禁暴露到公网或任何不可信网络**，用完 `docker rm -f` 删掉容器。
- 镜像不注册宿主 binfmt，不使用 `--privileged` / `--cap-add` / `--device` / `--network host`。

## 一键启动

```bash
docker load -i n350rt_full-935u6469.tar
docker run -d --name n350rt_emul -p 127.0.0.1:18100:80 n350rt_full:9.3.5u.6469
# 等几秒后探活（应输出 200）
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18100/
```

宿主端口 18100 可换成任意空闲端口；容器内端口固定 80/tcp（镜像 `EXPOSE 80`）。
默认凭据 `admin/admin`（弱口令，仅供本机复现）。

## 重跑验证 / 复核证据

```bash
# 每条 CVE 验证前请用全新容器（出厂 nvram 初值；PoC 会改口令/ntp 配置）
docker rm -f n350rt_emul
docker run -d --name n350rt_emul -p 127.0.0.1:18100:80 n350rt_full:9.3.5u.6469

# 一体化抓包 + nonce 绑定 + 判定 + 回写 MANIFEST（示例：158535；另两条换 CVE 与 poc 路径）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158535.py \
     --target http://127.0.0.1:18100 --cve CVE-2026-158535 \
     --capture-port 18100 --max-secs 120 --project . --force --update-manifest

# 只跑 PoC（不抓包）
REPRO_NONCE=manualtest1234 python3 poc/cve-2026-158535.py --target http://127.0.0.1:18100

# 证据与门禁
sha256sum -c evidence/SHA256SUMS
bash "$KIT/scripts/firmware-verify.sh" n350rt_full:9.3.5u.6469 --project . --wait 90 --update-manifest
bash "$KIT/scripts/clean-delivery.sh" "$PWD"
```

`$KIT` = vul 插件 kit 目录（`${CLAUDE_PLUGIN_ROOT}/kit`）。宿主抓包用 `dumpcap`（无需 sudo）；
PoC 启动后与结束前各等 1.5 秒以配合抓包（见 `docs/CVE-2026-158535-cstecgi-analysis.md` §6）。

## 目录

- `MANIFEST.json` —— 交付契约：镜像 digest / tar / 固件溯源 / checks / verification / 每条 CVE 的
  verdict、evidence、poc、pcap、pcap_sha256、pcap_packets、nonce、report、verified_on
- `FIRMWARE.md` —— 固件来源与校验、解包与 rootfs 改动集、仿真方式与保真等级、已知偏差、验证方式
- `REPORT-CVE-2026-158535.md` / `REPORT-CVE-2026-158533.md` / `REPORT-CVE-2026-158534.md` —— 逐条复现报告
- `poc/cve-2026-158535.py` / `poc/cve-2026-158533.py` / `poc/cve-2026-158534.py` —— 独立可运行 PoC
  （末行 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`）
- `evidence/CVE-2026-1585xx.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包与溯源
- `docs/CVE-2026-158535-cstecgi-analysis.md` —— 逆向笔记、6469 vs 6466 差异、仿真与抓包要点
- `n350rt_full-935u6469.tar` —— 交付镜像 tar（sha256 / 字节数见 `MANIFEST.json`）

## 结论摘要

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158535 | PASS | 96 | evidence/CVE-2026-158535.pcap | poc/cve-2026-158535.py | REPORT-CVE-2026-158535.md | 未认证 getLanCfg: 之前 {'errcode':-1,'errmsg':'token invalid'} -> 之后返回 lanIp=192.168.0.1 等配置; getInitCfg 在 http_passwd 为空时创建 /var/kkkkkk（getLanCfg/getWanCfg 无 token 均成功, 改口令后仍成功） |
| CVE-2026-158533 | PASS | 70 | evidence/CVE-2026-158533.pcap | poc/cve-2026-158533.py | REPORT-CVE-2026-158533.md | setPasswordCfg 存入 600 字节 http_passwd 后，未认证 loginAuth 触发 strcpy 溢出，CGI 崩溃（lighttpd HTTP 500 + 日志 'CGI pid ... died with signal 11'）；对照组同请求为正常 JSON |
| CVE-2026-158534 | PASS | 60 | evidence/CVE-2026-158534.pcap | poc/cve-2026-158534.py | REPORT-CVE-2026-158534.md | setNtpCfg 存入 63+63+63 字节 ntp_server0..2 后，getNtpCfg 的 sprintf(191B->128B 栈缓冲) 触发越界写，CGI 崩溃（lighttpd HTTP 500 + 日志 'CGI pid ... died with signal 11'）；对照组同请求正常返回 JSON |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
