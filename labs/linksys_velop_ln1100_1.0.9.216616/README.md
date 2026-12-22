# linksys_velop_ln1100_1.0.9.216616

Linksys Velop LN1100（LN11/LN12）1.0.9.216616 的漏洞复现工作区 —— 种子 CVE-2026-156256（btsetup
BLE GATT 预认证命令注入）及其 5 条 NVD / CVE.org 扩展候选（CVE-2026-156255 / 156254 / 156241 /
156240 / 156239），全部在容器仿真环境中复现（PASS，边界见各报告 §2 / §7）。

- 交付契约：`MANIFEST.json`（6 条 CVE，全部 PASS）
- 逐条报告：`REPORT-CVE-2026-156256.md`、`REPORT-CVE-2026-156255.md`、`REPORT-CVE-2026-156254.md`、
  `REPORT-CVE-2026-156241.md`、`REPORT-CVE-2026-156240.md`、`REPORT-CVE-2026-156239.md`
- PoC：`poc/cve-2026-<id>.py`（6 个）
- 证据：`evidence/CVE-2026-<id>.pcap`（6 个）+ `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156256-nvd-candidates.md`
- 复现环境源码：`docker/`（`Dockerfile`、`btsetup_emu.c`、`jnap_emu.c`、原版 `btjnap`、`jnap_index.cgi`
  桩、`run_central*.sh` / `service_container.sh` 桩、Lua 5.1.4、`acl.txt`、`build.sh`）
- 公告 / CVE / 固件与静态分析脚本：`work/`（构建期材料，交付后归档在 `<项目>_build/work/`）

> 交付目录只保留报告 / PoC / 证据 / 文档 / 清单；`docker/` 与 `work/`（含固件、提取脚本、Unicorn 仿真脚本）
> 已由 `clean-delivery.sh` 归档到兄弟目录 `linksys_velop_ln1100_1.0.9.216616_build/`（可逆，未删除）。

## 当前状态

**复现结果：6 条全部 PASS**（容器仿真环境；每条报告的 §2 / §7 列明边界）

| 项 | 状态 |
|---|---|
| 固件静态分析（LN11 2.0.8.216608 → btsetup、btjnap、btsetup_central、smartconnect / btsmartconnect / diagnostics Lua、container.cgi、service_container.sh 等） | 已完成（种子报告 §5.4，候选报告 §5.3） |
| 厂商机器码 Unicorn 仿真（种子 btsetup 注入经 sprintf/popen 执行） | 已完成（种子报告 §5.4.4） |
| 镜像构建 | 完成（`sha256:81e444d4…`，busybox:musl + 静态编译副本，含 Lua 5.1.4） |
| `repro-verify.sh`（种子 `--capture-port 18080`，候选 `--capture-port 18081`；`--iface lo`） | PASS ×6（PCAP 104 / 42 / 62 / 48 / 50 / 50 帧，nonce 绑定一致） |
| 扩展复现（NVD / CVE.org 关键词扩展，5 条候选逐条复现） | 6/6 PASS，见 `docs/CVE-2026-156256-nvd-candidates.md` |
| 门禁（delivery-check.sh） | 已跑（末行见最终汇报） |

## 构建与运行

```bash
# 构建（镜像标签前缀用配置的 image_prefix）
docker/build.sh <image_prefix>/velop_ln1100_btsetup:1.0.9.216616
# 运行：18080 -> 容器 2080（btsetup GATT 副本 / 种子），18081 -> 容器 8080（JNAP + container.cgi 副本）
docker run -d --name ln11-emu -p 127.0.0.1:18080:2080 -p 127.0.0.1:18081:8080 <image>
docker port ln11-emu
```

不记得镜像前缀时用自发现：

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.0.9.216616$' | head -1)
```

## 动态验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
# 种子（btsetup GATT，端口 18080）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156256.py \
     --target http://127.0.0.1:18080 --cve CVE-2026-156256 \
     --capture-port 18080 --iface lo --update-manifest
# 5 条候选（JNAP / container.cgi，端口 18081），逐条替换 <id>
for id in 156255 156254 156241 156240 156239; do
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-$id.py \
       --target http://127.0.0.1:18081 --cve CVE-2026-$id \
       --capture-port 18081 --iface lo --update-manifest
done
docker rm -f ln11-emu
```

说明：
- `--iface lo`：本机 WSL 上 `dumpcap -i any` 抓不到回环流量（0 帧）；
- PoC 首尾各有 2.0s / 1.5s 续时：dumpcap 打印 "Capturing on" 后约 1 秒才真正计入数据包。

## 边界

- 容器里的 `btsetup_emu` / `jnap_emu` 是公告 + 固件（LN11 2.0.8.216608）的 C 副本，**不是厂商 ARM
  机器码**；`run_central*.sh` / `service_container.sh` 是小脚本桩（只回显 argv / 路径，不调用
  `btsetup_central`、不 wget / tar / rm）；`/usr/bin/lua` 是真实 Lua 5.1.4（与设备同版本，x86_64 静态
  构建）；真实 `/usr/bin/btjnap` 是固件里的原版脚本；
- 传输层是 HTTP/TCP，**没有 BLE 射频链路**，种子“写入无需配对”这类 BLE 侧性质未验证；
- 固件分析用的是 **LN11 2.0.8.216608**（公告 / CVE 的 1.0.9.216616 镜像本次未取得）：种子偏移整体
  差 +0x20（`sub_13778` ↔ `0x13798`），指令序列一致；候选的 2.0.8 行号 / 差异见各报告 §2 / §5.3
  （例如 2.0.8 的 btsmartconnect 走 `run_central2.sh`，公告写 `run_central.sh`）；
- LN12 各版本未验证；`container.cgi` 的 `CMD=remove` `rm -rf` 分支未做 PoC。

详见 `REPORT-CVE-2026-156256.md` §5.4 与 §7，以及各候选报告的 §2 / §7。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156256 | PASS | 104 | evidence/CVE-2026-156256.pcap | poc/cve-2026-156256.py | REPORT-CVE-2026-156256.md | btsetup sub_13778 sprintf/popen command injection: naive auth -> _ErrorUnauthorized only; quote-closed X-JNAP-Authorization + CP 0x01 -> DATA readback contains uid=0(root) |
| CVE-2026-156255 | PASS | 42 | evidence/CVE-2026-156255.pcap | poc/cve-2026-156255.py | REPORT-CVE-2026-156255.md | container.cgi c_name=..%2Fetc -> 'Installing container ../etc', traversal reaches root service_container.sh (C_URL/resolved_path /var/config/etc) |
| CVE-2026-156254 | PASS | 62 | evidence/CVE-2026-156254.pcap | poc/cve-2026-156254.py | REPORT-CVE-2026-156254.md | ExecSysCommand raw-string whitelist bypass: /lib/libnl/cli/cls/../../../../usr/bin/lua runs as root, cmdresult has uid=0(root) |
| CVE-2026-156241 | PASS | 48 | evidence/CVE-2026-156241.pcap | poc/cve-2026-156241.py | REPORT-CVE-2026-156241.md | BTRequestGetSmartConnectStatus pin=x$(id)y -> root shell substitution, argv/readback contains uid=0(root) |
| CVE-2026-156240 | PASS | 50 | evidence/CVE-2026-156240.pcap | poc/cve-2026-156240.py | REPORT-CVE-2026-156240.md | BTRequestStartSmartConnectClient setupAP=x$(id)y -> root shell substitution, argv/readback contains uid=0(root) |
| CVE-2026-156239 | PASS | 50 | evidence/CVE-2026-156239.pcap | poc/cve-2026-156239.py | REPORT-CVE-2026-156239.md | BTRequestGetSmartConnectStatus pin=x$(id)y -> root shell substitution, argv/readback contains uid=0(root) |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
