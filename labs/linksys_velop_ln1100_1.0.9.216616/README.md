# linksys_velop_ln1100_1.0.9.216616

Linksys Velop LN1100（LN11/LN12）1.0.9.216616 的漏洞复现工作区 —— 种子 CVE-2026-156256（btsetup
BLE GATT 预认证命令注入）及其 5 条 NVD / CVE.org 扩展候选（CVE-2026-156255 / 156254 / 156241 /
156240 / 156239），全部在容器仿真环境中复现（PASS，边界见各报告 §2 / §7）。

- 交付契约：`MANIFEST.json`（schema=1；6 条 CVE，全部 PASS；`images[]` 两个镜像：`repro` + `firmware`）
- 镜像（`MANIFEST.images[]`）：
  - `role=repro` `velop_ln1100_btsetup:1.0.9.216616` =
    `sha256:81e444d468cb66c3deaa2665b2347907d27b88c2bf0df9444e23139f978b5303` —— 最小复现环境；
    **6 条 CVE 的 PASS 都在它上面验证**，`cves[].verified_on` 均指向该 digest
  - `role=firmware` `velop_ln1100_full:1.0.9.216616` =
    `sha256:c8804b6c8112f0f5bf1787fd22514614e845606cd532b895402c929597bd93d4` —— 完整固件拟真镜像
    （厂商 LN11 1.0.9.216616 rootfs + qemu-user 跑原版 ARM 服务，`fidelity=rootfs-userspace`），
    见 `FIRMWARE.md`
- 顶层 tar（firmware 镜像，已登记在 MANIFEST）：`<image_prefix>-velop_ln1100_full-109216616.tar`
  （130,919,424 字节，sha256 `5146c1899fa203b1ffcb40e038ee376472a23c25b49cbbaaecec35fbd4cd29ad`）
- 固件说明：`FIRMWARE.md`（固件来源与校验、提取与 rootfs 改动集、仿真方式与保真等级、已知偏差、
  设备身份与默认凭据、验证方式与结果）
- 逐条报告：`REPORT-CVE-2026-156256.md`、`REPORT-CVE-2026-156255.md`、`REPORT-CVE-2026-156254.md`、
  `REPORT-CVE-2026-156241.md`、`REPORT-CVE-2026-156240.md`、`REPORT-CVE-2026-156239.md`
- PoC：`poc/cve-2026-<id>.py`（6 个）
- 证据：`evidence/CVE-2026-<id>.pcap`（6 个）+ `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156256-nvd-candidates.md`
- 完整固件镜像详细说明：`docs/CVE-2026-156256-full-firmware-env.md`（厂商 rootfs + 原版 ARM 服务）
- 复现环境源码：`docker/`（`Dockerfile`、`btsetup_emu.c`、`jnap_emu.c`、原版 `btjnap`、`jnap_index.cgi`
  桩、`run_central*.sh` / `service_container.sh` 桩、Lua 5.1.4、`acl.txt`、`build.sh`）
- 公告 / CVE / 固件与静态分析脚本：`work/`（构建期材料，交付后归档在 `<项目>_build/work/`）

> 交付目录只保留报告 / PoC / 证据 / 文档 / 清单 / 已登记的镜像 tar；`docker/` 与 `work/`（含固件、
> 提取脚本、Unicorn 仿真脚本）及 2.0.8 对照镜像的构建材料已由 `clean-delivery.sh` 归档到兄弟目录
> `linksys_velop_ln1100_1.0.9.216616_build/`（可逆，未删除）。

## 当前状态

**复现结果：6 条全部 PASS**（容器仿真环境；每条报告的 §2 / §7 列明边界）

| 项 | 状态 |
|---|---|
| 固件静态分析（LN11 2.0.8.216608 → btsetup、btjnap、btsetup_central、smartconnect / btsmartconnect / diagnostics Lua、container.cgi、service_container.sh 等；另 LN11 1.0.9.216616 同版本确认） | 已完成（种子报告 §5.4 / §5.4.5，候选报告 §5.3） |
| 厂商机器码 Unicorn 仿真（种子 btsetup 注入经 sprintf/popen 执行；2.0.8 与 1.0.9 都跑过） | 已完成（种子报告 §5.4.4 / §5.4.5） |
| 复现镜像构建（role=repro） | 完成（`sha256:81e444d4…`，busybox:musl + 静态编译副本，含 Lua 5.1.4） |
| 完整固件拟真镜像（role=firmware，`fidelity=rootfs-userspace`） | 完成：`velop_ln1100_full:1.0.9.216616`（`sha256:c8804b6c…`）；固件 `FW_LN11_1.0.9.216616_prod.signed.img`（sha256 `6416afdd…`），原始 rootfs sha256 `db656d1c…`；见 `FIRMWARE.md` |
| 固件镜像验收 `firmware-verify.sh`（12 checks + restart） | `FIRMWARE_VERIFY: PASS checks=12`（含 `restart_ok=true`，`verification` 已回写 MANIFEST） |
| 固件镜像 tar（顶层交付物，`export-image.sh` 原子导出 + 回写） | `<image_prefix>-velop_ln1100_full-109216616.tar`（130,919,424 字节，sha256 `5146c189…`） |
| `repro-verify.sh`（种子 `--capture-port 18080`，候选 `--capture-port 18081`；`--iface lo`） | PASS ×6（PCAP 104 / 42 / 62 / 48 / 50 / 50 帧，nonce 绑定一致） |
| 扩展复现（NVD / CVE.org 关键词扩展，5 条候选逐条复现） | 6/6 PASS，见 `docs/CVE-2026-156256-nvd-candidates.md` |
| 每条 CVE 的 `verified_on` | 6/6 均指向 repro 镜像 digest `sha256:81e444d4…`（未在 firmware 镜像上重跑，不冒充） |
| 门禁（clean-delivery.sh / delivery-check.sh） | 已跑（末行见最终汇报） |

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

## 镜像角色（MANIFEST.images[]）与完整固件镜像

| role | 镜像标签（MANIFEST 写法） | digest | 用途 |
|---|---|---|---|
| `repro` | `velop_ln1100_btsetup:1.0.9.216616` | `sha256:81e444d468cb66c3deaa2665b2347907d27b88c2bf0df9444e23139f978b5303` | 最小复现环境（btsetup / JNAP / container.cgi 副本 + 桩）；**6 条 CVE 的 PASS 与 PCAP 都在它上面验证**，`cves[].verified_on` 均指向它 |
| `firmware` | `velop_ln1100_full:1.0.9.216616` | `sha256:c8804b6c8112f0f5bf1787fd22514614e845606cd532b895402c929597bd93d4` | 完整固件拟真镜像（厂商 LN11 1.0.9.216616 rootfs + qemu-user 跑原版 ARM 服务），`fidelity=rootfs-userspace`，见 `FIRMWARE.md` |

完整固件镜像 = 厂商 LN11 **1.0.9.216616** 固件（`FW_LN11_1.0.9.216616_prod.signed.img`，sha256
`6416afddd2a27ff2609cd1e867d6d197e8663c8f40955d4cb3ffba982e4fd8a3`）的 squashfs rootfs 原样入镜像，
用 qemu-user 跑厂商原版 ARM 二进制（lighttpd 1.4.39、jnap、syscfg、syseventd、lua 5.1.4、Web UI、
JNAP Lua 模块、CGI），**不需要 `--privileged` / 宿主 binfmt**，`docker run -dP` 即启动。
详细说明见顶层 `FIRMWARE.md` 与 `docs/CVE-2026-156256-full-firmware-env.md`。
2.0.8.216608 的对照镜像（`velop_ln1100_full:2.0.8.216608`，digest `sha256:718dd2fd…`）只留在构建
归档 `linksys_velop_ln1100_1.0.9.216616_build/`，不在 `MANIFEST.images[]` 里。

固件镜像的 tar 是**顶层交付物**（`<image_prefix>-velop_ln1100_full-109216616.tar`，130,919,424 字节，
sha256 `5146c1899fa203b1ffcb40e038ee376472a23c25b49cbbaaecec35fbd4cd29ad`；校验和与字节数以
`MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，不保留 `.tar.sha256` 伴生文件）：

```bash
# 在交付目录内：校验、恢复、启动（tar 文件名含镜像前缀）
sha256sum <image_prefix>-velop_ln1100_full-109216616.tar
docker load -i <image_prefix>-velop_ln1100_full-109216616.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'velop_ln1100_full:1.0.9.216616$' | head -1)
docker run -dP --name velop-full "$IMG"
docker port velop-full            # 80 / 443 / 8080 / 11161 / 52000 / 10000 各映射一个宿主端口
docker rm -f velop-full           # 用完清理（也作废所有随机身份/配置，重建即重置）
```

浏览器打开（自签证书，可用 `curl -k`）：

```bash
H=$(docker port velop-full 443/tcp | head -1 | sed 's/.*://')
# https://127.0.0.1:$H/ui/local/dynamic/login.html   ← 真实 Web UI 登录页
curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' \
     "https://127.0.0.1:$H/ui/1.0.99.216616/dynamic/login.html"    # 200 16989
H80=$(docker port velop-full 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -s -o /dev/null -w '/ -> %{http_code}\n' "http://127.0.0.1:$H80/"   # 308（跳 HTTPS）
# JNAP（容器 80 端口也可直接 POST /JNAP/）：
curl --noproxy '*' -s -X POST -H 'X-JNAP-Action: http://linksys.com/jnap/core/GetDeviceInfo' \
     -H 'X-JNAP-Authorization: Basic YWRtaW46YWRtaW4=' -H 'Content-Type: application/json' \
     -d '{}' "http://127.0.0.1:$H80/JNAP/" | head -15
```

- **默认账号 `admin` / `admin`**（固件 `/etc/system_defaults` 的默认口令，`http_admin_is_default=1`；
  首次启动为出厂未配置态 `smart_mode::mode=0`）；JNAP 用 `X-JNAP-Authorization: Basic YWRtaW46YWRtaW4=`，
  CGI（`/cgi-bin/container.cgi`）用 HTTP Basic `admin:admin`（无凭据 401）。
- HTTP 80 → HTTPS 308 的 `Location` 用 `Host` 头端口拼接，`-P` 随机端口映射下会指向 80 的宿主端口；
  直接访问 443 的宿主端口即可。
- 实测（1.0.9.216616 镜像）：HTTPS `login.html` 200（16,989 B，`<title>Linksys Smart Wi-Fi</title>`）、
  `index.html` 200（14,498 B）、`home.html` 200（27,321 B）、11161 `/` 200 HTML；
  JNAP `core/GetDeviceInfo` → `firmwareVersion=1.0.9.216616`（144 services）、
  `CheckAdminPassword2` admin → OK / 错口令 → `_ErrorUnauthorized`、`/cgi-bin/container.cgi` 无凭据 401 /
  admin:admin 200。
- 固件验收：`bash "$KIT/scripts/firmware-verify.sh" <image_prefix>/velop_ln1100_full:1.0.9.216616 --project . --wait 60 --update-manifest`
  → 末行 `FIRMWARE_VERIFY: PASS checks=12`（12 条 HTTP/TCP 探测 + `docker restart` 复测，
  `verification.restart_ok=true` 已回写 MANIFEST）。
- **弱口令安全警告**：`admin/admin` 是厂商固件默认口令、极弱；`docker run -dP` 会把端口发布到宿主
  **所有接口**，**严禁把本镜像暴露到公网或不可信网络**，只在本地受控实验环境使用（需要时把端口绑定到
  `127.0.0.1`，如 `-p 127.0.0.1::443 -p 127.0.0.1::80`）。容器内以 root 运行原厂 ARM 二进制，不要给
  它挂载宿主目录/凭据或接入外网敏感环境。
- 边界：qemu-user 用户态仿真（无内核 / 驱动 / MTD / 无线 / 蓝牙 HCI），`device::*` 身份
  （serial/uuid/mac）每次启动随机合成，启动脚本是手写的（不是完整设备 init），默认口令弱；
  逐条 limitations 见 `FIRMWARE.md` 与 `MANIFEST.images[role=firmware].emulation.limitations`。
  **BLE/GATT 的 btsetup 链路在这份镜像里跑不了**，它不替代复现镜像的 PASS 证据；复现镜像
  `velop_ln1100_btsetup:1.0.9.216616` 未改动，6 条 CVE 的 PCAP/nonce 证据未动。

## 边界

- 容器里的 `btsetup_emu` / `jnap_emu` 是公告 + 固件（LN11 2.0.8.216608）的 C 副本，**不是厂商 ARM
  机器码**；`run_central*.sh` / `service_container.sh` 是小脚本桩（只回显 argv / 路径，不调用
  `btsetup_central`、不 wget / tar / rm）；`/usr/bin/lua` 是真实 Lua 5.1.4（与设备同版本，x86_64 静态
  构建）；真实 `/usr/bin/btjnap` 是固件里的原版脚本；
- 传输层是 HTTP/TCP，**没有 BLE 射频链路**，种子“写入无需配对”这类 BLE 侧性质未验证；
- 固件分析覆盖两个 LN11 版本：**2.0.8.216608** 与与公告同版本的 **1.0.9.216616**
  （`FW_LN11_1.0.9.216616_prod.signed.img`，种子报告 §5.4.5）：两者 `btsetup` 同一段处理代码
  （1.0.9 相对 2.0.8 偏移 -0x20，`sub_13778` ↔ `0x13798`），1.0.9 的机器码在 Unicorn 里同样复现
  注入；候选的 2.0.8 行号 / 差异见各报告 §2 / §5.3（例如 2.0.8 的 btsmartconnect 走
  `run_central2.sh`，公告写 `run_central.sh`）；
- LN12 各版本未验证；`container.cgi` 的 `CMD=remove` `rm -rf` 分支未做 PoC；
- 每条 CVE 的 `verified_on` 均为 **repro** 镜像 digest（`sha256:81e444d4…`）：6 条 PASS 是在最小复现
  环境上跑 `repro-verify.sh` 得到的，**没有**在 `role=firmware` 的完整固件镜像上重跑（该镜像无蓝牙
  HCI，BLE GATT 链路不可用），也没有把旧 PASS 改挂到固件镜像；完整固件镜像的验收是
  `firmware-verify.sh` 的 12 条 HTTP/TCP 探测 + 重启复测（见 `FIRMWARE.md`）。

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
