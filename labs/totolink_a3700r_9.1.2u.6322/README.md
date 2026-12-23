# TOTOLINK A3700R 9.1.2u.6322_20220609 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156605 | PASS | 87 | evidence/CVE-2026-156605.pcap | poc/cve-2026-156605.py | REPORT-CVE-2026-156605.md | unauthenticated action=telnet enable=2/1 with shipped TelnetKey KL@UHeZ0 and date code 12222026 returned errcode 0 twice and started telnetd: 127.0.0.1:2323 banner=fffb01fffb03fffd1f |
| CVE-2026-156585 | PASS | 36 | evidence/CVE-2026-156585.pcap | poc/cve-2026-156585.py | REPORT-CVE-2026-156585.md | unauthenticated POST getCrpcConfig returned { "status": 0, "url": "" } while getWanCfg/getLanCfg return token invalid; nvram crpc_enable changed 0 -> 1 |
| CVE-2026-156581 | PASS | 24 | evidence/CVE-2026-156581.pcap | poc/cve-2026-156581.py | REPORT-CVE-2026-156581.md | unauthenticated POST /cgi-bin/infostat.cgi: 3,773-byte body -> no crash; 4,177-byte body -> lighttpd logs 'CGI pid died with signal 11'; direct vendor CGI exit code 0 at 4,138 bytes and SIGSEGV (-11) at 4,139 / 4,177 bytes (saved return address overwritten) |
| CVE-2026-156583 | PASS | 84 | evidence/CVE-2026-156583.pcap | poc/cve-2026-156583.py | REPORT-CVE-2026-156583.md | authenticated setStaticDhcpRules stored crafted mac ';id>/tmp/p;#' into nvram dhcp_staticmac_x1; running the vendor rc applet /sbin/restart_dhcpd reached write_static_dhcp_hosts_and_arp and the unquoted 'arp -i br0 -s <ip> <mac>' command executed the injected shell command: /tmp/p contains 'uid=0 gid=0 groups=0' |
| CVE-2026-156584 | PASS | 96 | evidence/CVE-2026-156584.pcap | poc/cve-2026-156584.py | REPORT-CVE-2026-156584.md | authenticated setStaticDhcpRules with 17-char colon-free mac '1234567890abcdefg' stored 19 chars in nvram dhcp_staticmac_x2 ('1234567890abcdefg0D'): mac_del_split copies exactly 17 bytes without a length bound/NUL terminator, past the 13-byte local buffer, and nvram_set strlen then reads 2 adjacent stack bytes (0D) into the NVRAM value; 12-hex and colon-format MAC controls store exactly 12 chars; 26-char input truncates to the same 17+2 |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付内容

- 固件拟真镜像 tar：`totolink_a3700r_full-912u6322.tar`（37,015,040 字节，sha256 `98380c9f5c1caef1aeea20c10c51ddb5518fc2e0b58a00ab51dba1011f90f28d`）
  - 镜像标签 `totolink_a3700r_full:9.1.2u.6322`，digest `sha256:00ef17b8959aeaed67fa3b598d3506475108973130f60357746a0afd15aa27ba`
  - 原厂固件：TOTOLINK A3700R `V9.1.2u.6322_20220609`（`.web` sha256 `626ecf27334aed28bff5d49e5fa719296642aeef4908d990753dbf3e5f088f06`）
  - 镜像说明（来源/改动集/仿真边界/默认凭据）：见 `FIRMWARE.md`
- 每条漏洞三件套：`poc/cve-*.py`、`evidence/CVE-*.pcap`（+ `SHA256SUMS`、`MAP.tsv`）、`REPORT-CVE-*.md`
- 交付契约：`MANIFEST.json`（镜像 digest / tar / 固件溯源 / emulation / verification / 每条 CVE 的 verdict、nonce、pcap_sha256、verified_on）
- 构建与原始素材（不入交付目录，已归档到兄弟目录 `../totolink_a3700r_9.1.2u.6322_build/`）：`build/`（Dockerfile、entrypoint、nvram hook、默认值）、`work/`（解包 rootfs、分析脚本）、`fw/`（原厂固件）

## 快速起环境

```bash
docker load -i totolink_a3700r_full-912u6322.tar    # 或使用已有镜像 totolink_a3700r_full:9.1.2u.6322
docker run -d --name a3700r_test \
  -p 127.0.0.1:8080:80 -p 127.0.0.1:2323:23 \
  totolink_a3700r_full:9.1.2u.6322
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/   # 200
```

> **安全警告**：本镜像内置原厂**弱默认口令**（Web 管理 `admin/admin`）与未授权/后门接口（如 CVE-2026-156605 可未认证开启 telnetd）。只能在本机/隔离实验网络使用，**严禁把 80、23 等端口暴露到公网或不可信网络**；发布端口一律绑定 `127.0.0.1`（上例）。

## 复跑验证（单条）

```bash
# 1) 全新容器（entrypoint 会重置 NVRAM 与 rc 通知目录，回到出厂态）
docker rm -f a3700r_test; docker run -d --name a3700r_test \
  -p 127.0.0.1:8080:80 -p 127.0.0.1:2323:23 totolink_a3700r_full:9.1.2u.6322
# 2) 带抓包 + nonce 绑定 + 回写 MANIFEST（会覆盖对应 pcap）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156605.py \
  --target http://127.0.0.1:8080 --cve CVE-2026-156605 --project . \
  --iface lo --capture-filter "tcp and (port 8080 or port 2323)" --force --update-manifest
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156585.py \
  --target http://127.0.0.1:8080 --cve CVE-2026-156585 --project . \
  --iface lo --capture-filter "tcp port 8080" --force --update-manifest
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156581.py \
  --target http://127.0.0.1:8080 --cve CVE-2026-156581 --project . \
  --iface lo --capture-filter "tcp port 8080" --force --update-manifest
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156583.py \
  --target http://127.0.0.1:8080 --cve CVE-2026-156583 --project . \
  --iface lo --capture-filter "tcp port 8080" --force --update-manifest
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156584.py \
  --target http://127.0.0.1:8080 --cve CVE-2026-156584 --project . \
  --iface lo --capture-filter "tcp port 8080" --force --update-manifest
# 3) 固件验收 + 结构门禁
bash /home/wsl/yixuan_skills/vul/kit/scripts/firmware-verify.sh totolink_a3700r_full:9.1.2u.6322 \
  --project . --wait 60 --update-manifest
bash /home/wsl/yixuan_skills/vul/kit/scripts/delivery-check.sh .
```

## 本轮范围、未做与边界（如实）

- 本轮用户一次给定同固件的 6 个 CVE：CVE-2026-156605（10.0）、CVE-2026-156581（9.9）、CVE-2026-156586（9.9）、CVE-2026-156584（9.9）、CVE-2026-156583（9.1）、CVE-2026-156585（7.3）。
  - **PASS 5 条**：CVE-2026-156605、CVE-2026-156585、CVE-2026-156581、CVE-2026-156583、CVE-2026-156584（三件套 + nonce/PCAP 证据齐全，`verified_on` = 镜像 digest）。
    - CVE-2026-156583 的仿真触发边界见其报告 §2/§7：rc 消费端由 PoC 在容器内直接运行原厂 applet `/sbin/restart_dhcpd`（qemu-user 下原厂 `lktos_reload` 无法 exec），注入命令已实际执行（`/tmp/p` 内容 `uid=0 gid=0 groups=0`）。
    - CVE-2026-156584 的运行时后果见其报告 §1/§7：mac 只做去冒号、不校验长度与字符集，17 字节无冒号 mac 经 `mac_del_split` 固定 17 字节拷贝越过 13 字节局部缓冲区且无 NUL 终止，`nvram_set` 的 `strlen` 越界读相邻栈字节 → NVRAM 里落库 19 字符（17 输入 + `0D` 泄漏）；无崩溃/控制流改变。
  - **未完成/未交付 1 条**：CVE-2026-156586（setWiFiScheduleCfg 栈溢出，静态候选）。没有登记到 `MANIFEST.json`，也未创建同 ID 命名文件；原因与中间观察见下。
  - 156586：实测经认证调用 `setWiFiScheduleCfg` 可把 `enable` 文本存入 NVRAM `rt_radio_x`（如 `2147483647`、`-2147483648`），`guest` 分支同样存到 `rt_guest_enable`/`wl_guest_enable`；该 handler 的 `sprintf(buf, "%d,%d,%d,%d", rt_guest_enable, rt_radio_x, wl_guest_enable, wl_radio_x)` 目标在 sp+0x40（sp+0x60 起是保存的 s0/s1/...、sp+0x84 是 ra）。三字段取 `-2147483648` 时输出 37 字符（38 字节含 NUL）只覆盖到 sp+0x65（s0 与 s1 低字节），第五个值 `wl_radio_x` 只能通过 HTTP 设为 0/1，凑不出越过 ra 的 68 字节，因此实测无崩溃/无可见效果，未达到可判定 PASS 的运行时证据。
- 扩展复现（WORKFLOW §8）：本轮用户一次给了 6 个 CVE 种子（非“单 CVE 种子”场景），按 §8.1 不触发 `nvd-search.sh` 扩展；未生成 `docs/<种子>-nvd-candidates.md`。
- 详细边界见每份 `REPORT-CVE-*.md` 的 §7 与 `FIRMWARE.md` 的“已知偏差与无法仿真部分”。

## 目录结构

```
totolink_a3700r_9.1.2u.6322/
├── README.md
├── FIRMWARE.md                     # 固件拟真镜像说明（来源/改动集/仿真边界/默认凭据/验证）
├── MANIFEST.json                   # 交付契约（镜像、tar、firmware、emulation、verification、cves）
├── totolink_a3700r_full-912u6322.tar
├── REPORT-CVE-2026-156605.md
├── REPORT-CVE-2026-156585.md
├── REPORT-CVE-2026-156581.md
├── REPORT-CVE-2026-156583.md
├── REPORT-CVE-2026-156584.md
├── poc/
│   ├── cve-2026-156605.py
│   ├── cve-2026-156585.py
│   ├── cve-2026-156581.py
│   ├── cve-2026-156583.py
│   └── cve-2026-156584.py
└── evidence/
    ├── CVE-2026-156605.pcap
    ├── CVE-2026-156585.pcap
    ├── CVE-2026-156581.pcap
    ├── CVE-2026-156583.pcap
    ├── CVE-2026-156584.pcap
    ├── SHA256SUMS
    └── MAP.tsv
```
