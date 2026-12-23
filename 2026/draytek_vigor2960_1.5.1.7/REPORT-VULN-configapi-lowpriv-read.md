# VULN-configapi-lowpriv-read —— DrayTek Vigor2960 1.5.1.7 配置读取 API（`get_table_detail` 等）level-1 会话可达且返回含凭据的完整 UCI 段（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229，`/etc/version` = `Vigor2960 / 1.5.1.7_Beta / 1.0`），本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的配置读取 handler 族：`get_table_detail`（vaddr 0x26b28，门 0x26b70）、`get_config`（0x28a08）、`get_config_grouping`（0x288f8）、`get_valuelist`（0x2804c）、`get_multiconfig`（0x28f6c）、`get_subconfig`（0x28534）等。这些 handler 的会话门都是 `subs r?, r0, #0` 后 `ble`，即 **level > 0**，任何已认证账号都能过
- 触发机理：这些 handler 把 `uci_load` 出来的段落原样 JSON 序列化返回，**不按角色过滤字段**——level-1（`user`）会话的响应与管理员（level 7）会话的响应逐字节相同，包含 `password`、`wpa_passphrase_*`、`secret` 等凭据字段
- 可观察现象（对照 → 触发）：
  - 对照（无 Cookie）：`get_table_detail&config=cwmp&table=tr069` → HTTP 200 `status: -10`
  - 触发：level-1 会话 `get_table_detail&config=cwmp&table=tr069` → HTTP 200，793 字节 JSON（sha256 `8fc725f474b178233966e05c...`），字段含 `url`、`username`、`password` 等 TR-069 段内容
  - 上下文：管理员会话同请求 → 同一 sha256（逐字节相同）
  - 触发 2：level-1 `get_config_grouping&config=apm_wlan_profile` → HTTP 200，3430 字节（含 `profile_name`、`password` 等字段），与管理员响应同 sha256
  - 触发 3：level-1 `get_subconfig&config=cwmp` → HTTP 200，115 字节段列表（`tr069`、`ap`）
- 证据（本目录）：
  - `evidence/VULN-configapi-lowpriv-read.pcap` —— 153 帧真实 dumpcap 抓包（sha256 `ad18d446592ef20621e78d0c2861b8305c299badddc0c361f046970cbaf5546f`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-configapi-lowpriv-read.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`（耗时 7s，nonce `RV-f4d3278c6346134c8f63f966`）

## 2. 前置条件与边界

- 需要**已认证的 level-1（`user` 组）会话**；`get_*` 读 API 的门是 level > 0
- 出厂快照没有低权限账号，实验由 PoC 通过 `docker exec` 幂等追加测试账号 `w5user`（uid 705，主组 `user`(502)，口令哈希固化在 PoC 内）到 `/fw/etc/persistence/data/passwd`；并重置每 IP 登录失败计数 `/fw/tmp/login_ip` 为 `{}`
- 已认证的 level-1 会话（`user` 组）与管理员会话（admin/admin，仅本地仿真环境默认口令）各登录一次做 sha256 对照
- PoC 只打印正文长度、sha256 与字段名是否出现，**不打印任何凭据值**
- 只在 Docker + qemu-user 固件仿真验证，未上真机

## 3. 复现环境

- 固件：`Vigor2960_v1.5.1.7.zip` 内 `V2960_1517.all`；UBIFS rootfs 解包到镜像 `/fw`
- 架构：ARM 32-bit EABI4 LSB（glibc 2.7）；容器内 `qemu-arm-static` + `chroot /fw` 跑原厂 lighttpd
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 draytek-vigor2960:1.5.1.7`；本次验证实例是容器 `vigor2960-rv5`（宿主 18125→容器 80）

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done
bash "$KIT/scripts/preflight.sh" --profile repro
VIGOR_CONTAINER=vigor2960-1517 bash "$KIT/scripts/repro-verify.sh" \
     "$PROJ/poc/vuln-configapi-lowpriv-read.py" --target http://127.0.0.1:18096 \
     --cve VULN-configapi-lowpriv-read --project "$PROJ" \
     --capture-port 18096 --update-manifest --timeout 180
docker rm -f vigor2960-1517
```

本次生成上述 PCAP 时实际用的容器是 `vigor2960-rv5`、宿主端口 18125（抓包 filter `tcp port 18125`，见 `evidence/MAP.tsv`）；换端口时把 `--target` 与 `--capture-port` 同步改掉即可。

PoC 用法：`REPRO_NONCE=RV-xxx python3 poc/vuln-configapi-lowpriv-read.py --target http://127.0.0.1:18096`
（`REPRO_NONCE` 由 `repro-verify.sh` 注入，PoC 把它放进每个请求的 `X-Repro-Nonce` 头；容器名用 `--container` 或环境变量 `VIGOR_CONTAINER` 指定）

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-configapi-lowpriv-read.pcap`，153 帧，27448 字节，sha256 `ad18d446592ef20621e78d0c2861b8305c299badddc0c361f046970cbaf5546f`
- 本次运行 nonce：`RV-f4d3278c6346134c8f63f966`（见 `MANIFEST.json`；PCAP 原始字节里可检索到 10 次，证明抓包来自本次 PoC 运行）
- 登记时间（`MANIFEST.json` 的 `verified_at`，finalize 回填）：`2026-12-22T04:13:40Z`
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18125`，started_at=`2026-12-22T04:06:38Z`，stopped_at=`2026-12-22T04:06:45Z`，tag=`rv-VULN-configapi-lowpriv-read-1797912398-2489662`；MAP.tsv 该行 nonce 列已按 MANIFEST.json 对齐为本次运行 nonce `RV-f4d3278c6346134c8f63f966`
- 逐流摘要（`tshark -r ... -Y 'http.request'`，10 个 POST；最后一个 `get_subconfig` 请求与它的响应在抓包停止瞬间未被抓到，PoC 输出里有该结果）：

| 帧 | 请求（POST `/cgi-bin/mainfunction.cgi`） | 响应帧 | 响应 |
|---|---|---|---|
| 6 | `action=get_validation_code` | 12 | 200 |
| 22 | `action=login`（w5user base64） | 26 | 200，`user` + `Set-Cookie: SESSION_ID_VIGOR` |
| 36 | `action=check_skip_login`（level-1） | 42 | 200，`1\nw5user` |
| 53 | `get_table_detail&config=cwmp&table=tr069`，**无** Cookie（对照） | 59 | 200，`status -10` |
| 69 | 同请求，level-1 会话（触发） | 75 | 200，793 B，sha256 `8fc725f474b17823...` |
| 85 | `action=get_validation_code` | 91 | 200 |
| 101 | `action=login`（admin/admin base64） | 105 | 200，`admin` + Cookie |
| 115 | 同 `get_table_detail`，管理员会话（上下文） | 121 | 200，793 B，同一 sha256 |
| 132 | `get_config_grouping&config=apm_wlan_profile`，level-1（触发 2） | 140 | 200，3430 B，sha256 `162ef7c6bd51240f...` |
| 148 | 同 `get_config_grouping`，管理员会话 | 152 | 200，同一 sha256 |
| （未抓到） | `get_subconfig&config=cwmp`，level-1（触发 3） | — | PoC 观察到 200，115 B 段列表 |

### 5.2 关键响应 / 日志

- 对照（无 Cookie）：HTTP 200 `{"response": {"status": -10,"startRows": 0,"endRow": 0,"totalRows": 0,"data": []}}`
- 触发（level-1 `get_table_detail config=cwmp table=tr069`）：HTTP 200，793 字节，`data[0]` 是 TR-069 段的字段集合，含 `url`、`username`、`password` 等敏感字段名（PoC 只检测字段名是否出现，不打印值）
- 上下文（管理员同请求）：同样 793 字节、同一 sha256（`8fc725f474b178233966e05c...`），即**角色之间没有任何字段过滤**
- 触发 2（level-1 `get_config_grouping config=apm_wlan_profile`）：HTTP 200，3430 字节，含 `profile_name`、`password` 等字段，与管理员响应同 sha256
- 触发 3（level-1 `get_subconfig config=cwmp`）：HTTP 200，115 字节 `{"data": [{"label": "tr069"},{"label": "ap"}],...}`
- PoC 每次请求都带 `X-Repro-Nonce: RV-f4d3278c6346134c8f63f966`，该值可在 PCAP 原始字节中检索到

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 认证 | `action=login`（w5user） | 返回 `user` + Cookie | 200 `user`，带 `SESSION_ID_VIGOR` |
| 上下文 | level-1 `check_skip_login` | `1\nw5user` | 200 `1\nw5user` |
| 对照 | `get_table_detail` 无 Cookie | 门拒绝 | 200 `status -10` |
| 触发 | level-1 `get_table_detail cwmp/tr069` | 返回整段配置 | 200，793 B，字段含 `password` |
| 上下文 | 管理员同请求 | 与 level-1 相同 | sha256 相同 |
| 触发 2 | level-1 `get_config_grouping apm_wlan_profile` | 返回整段配置 | 200，3430 B，与管理员同 sha256 |
| 触发 3 | level-1 `get_subconfig cwmp` | 返回段列表 | 200，115 B（`tr069`、`ap`） |

## 7. 没测 / 未成功的部分（如实边界）

- 只在 Docker + qemu-user 固件仿真（`chroot /fw`）验证，未上真机
- 只动态验证了 `get_table_detail`、`get_config_grouping`、`get_subconfig` 三个 handler；`get_config`、`get_valuelist`、`get_multiconfig`、`configcount`、`get_invert_config` 等未在本报告逐一动态测（hunt 阶段记录过部分）
- 敏感字段的实际值未写入本报告与交付（PoC 只比较 sha256 与字段名）；本报告中出现的 `8fc725f4...`/`162ef7c6...` 是正文哈希
- 本次抓包在 PoC 退出瞬间停止，最后一个 `get_subconfig` 请求/响应不在 PCAP 里（PoC 输出里有该结果）
- 低权限账号为实验预置（出厂快照无 user 组账号）
- 本报告引用的 hunt 阶段证据（无 PCAP）在 `../draytek_vigor2960_1.5.1.7_hunt12/hunt/findings/VULN-configapi-lowpriv-read.md`，与本复现交付互相独立

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` `get_table_detail` 0x26b28（门 0x26b70）、`get_config` 0x28a08、`get_config_grouping` 0x288f8、`get_valuelist` 0x2804c、`get_multiconfig` 0x28f6c、`get_subconfig` 0x28534；会话门 0x1e0d4
- CWE-862: Missing Authorization；CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
