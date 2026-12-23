# VULN-modifyrow-lowpriv —— DrayTek Vigor2960 1.5.1.7 level-1（user）会话可通过 `modifyrow` 写入任意 uci 配置（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229）；本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的 `action=modifyrow`（handler vaddr 0x27a78）
- 触发机理：
  - `config`/`table`/`presection`/`sectiontype` 都过 0xad38 清洗 + 0xbde0 uciname 白名单（违规返回 -2）
  - 但**会话门只要求 `level > 0`**：0x27b3c `bl 0x1e0d4`；0x27b40 `cmp r0,#0; ble` → 最低角色 `user`（level 1）就能通过
  - 处理函数构造 `uci set <config>.<section>=<sectiontype>?`（0x35414 / 0x35400）交 `system()`，成功后 0x17f2c 再跑 `uci fchanges all <config>` 与 `/bin/config_apply <config>`；`/bin/config_apply` 按 `/etc/apply_mapping` 以 root 执行对应 apply 脚本
  - 对照：`set_table`（0x26aa0）要求 `level > 3`，同一 level-1 会话返回 `status 1`
- 可观察现象（HTTP，session 级别 1）：
  - 认证：login `rv4user`（主组 `user`，gid 502）→ 正文 `user`，`/fw/tmp/session.json` 里 `level` = **1**
  - 对照（无会话）：`modifyrow` → HTTP 200 `{"response": {"status": -10, ...}}`
  - 对照（权限门）：同一 level-1 会话发 `set_table` → `status 1`
  - 对照（字符集）：`sectiontype` 带反引号 `x\`id>/tmp/rv4mr_pwn\`` → `status -2`（0xbde0 拒绝），无命令执行
  - 触发：`modifyrow&config=ddns&table=<name>&sectiontype=<type>` → HTTP 200 `status 0`，`ddns.<name>=<type>` 出现在**持久化**的 `/etc/persistence/config/ddns` 文件里（`uci show ddns` 也能看到）
- 证据（本目录）：
  - `evidence/VULN-modifyrow-lowpriv.pcap` —— 94 帧真实 dumpcap 抓包（sha256 `2349b4db9fce2c60854e0bbd8b90fdd81dd6966d220c77dc328131ee631f36a4`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-modifyrow-lowpriv.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`

## 2. 前置条件与边界

- 需要**一个 level-1（主组 `user`，gid 502）本地账号**；出厂快照只有 `admin`（gid 500），PoC 用 `docker exec` 对 `/fw/etc/persistence/data/passwd` 追加/替换 `rv4user`（uid 601、gid 502、口令哈希 `openssl passwd -1` 现算）——等价于管理员创建的 appuser/sysuser 账号
- 需要 `docker exec` 读 `session.json`（只读 `username`/`level`，不输出 session key）并核对持久化配置文件
- 只写入了一个新的 `ddns` section（`sectiontype` 由 nonce 派生，内容只有 `uciid`），未改动既有配置项，未做破坏性操作
- 明确规定不覆盖：真机；`modifyrow` 后 `/bin/config_apply` 各映射脚本的利用面（本次只观察到了写配置与 apply 被调用）；其它 `level > 0` 门处理函数（见本批 `VULN-certcontent-lowpriv` / `VULN-cmdtbl-lowpriv-direct`）

## 3. 复现环境

- 固件：`Vigor2960 1.5.1.7`（revision 8229）UBIFS rootfs 解包到镜像 `/fw`；ARM 32-bit EABI4 LSB（glibc 2.7）
- 容器内 `qemu-arm-static` + `chroot /fw` 跑原厂 lighttpd（mod_cgi 调 `mainfunction.cgi`）；`/etc/config` → `/etc/persistence/config`、`/etc/passwd` → `/etc/persistence/data/passwd`；会话表 `/var/session.json`（`/fw/tmp/session.json`）
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 <镜像 1.5.1.7>`（**本次验证实例**：容器 `vigor2960-rv4`、端口 `18124`、filter `tcp port 18124`）；验证完 `docker rm -f`

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
timeout 90 bash -c 'until curl -s --noproxy "*" -o /dev/null -w "%{http_code}" \
  http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done'
cd "$PROJ"
VIGOR_CONTAINER=vigor2960-1517 bash "$KIT/scripts/repro-verify.sh" \
  poc/vuln-modifyrow-lowpriv.py --target http://127.0.0.1:18096 \
  --cve VULN-modifyrow-lowpriv --project "$PROJ" \
  --capture-port 18096 --update-manifest --timeout 180
docker rm -f vigor2960-1517
```

PoC 单独试跑：`REPRO_NONCE=RV-xxx VIGOR_CONTAINER=vigor2960-1517 python3 poc/vuln-modifyrow-lowpriv.py --target http://127.0.0.1:18096`（PoC 自己建账号，幂等）。

本次生成该 PCAP 的实例：容器 `vigor2960-rv4`、端口 `18124`、filter `tcp port 18124`（`evidence/MAP.tsv` 可查）。PoC 每次运行用 nonce 派生 section 名/类型，可重复执行。

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-modifyrow-lowpriv.pcap`，94 帧，sha256 `2349b4db9fce2c60854e0bbd8b90fdd81dd6966d220c77dc328131ee631f36a4`
- 本次运行 nonce：`RV-47a0d4137a2906686e9289e1`（见 `MANIFEST.json`；PCAP 原始字节可检索），`verified_at` `2026-12-22T04:16:07Z`
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18124`，started_at=`2026-12-22T04:09:10Z`，stopped_at=`2026-12-22T04:09:15Z`，tag=`rv-VULN-modifyrow-lowpriv-1797912550-2507662`
- 逐流摘要（共 6 个 POST / 6 个响应；全部请求带 `X-Repro-Nonce` 头）：

| 帧 | 请求（POST `/cgi-bin/mainfunction.cgi`） | 响应帧 | 响应 |
|---|---|---|---|
| 6 | `action=get_validation_code` | 12 | 200 `disable` |
| 22 | `action=login`（base64 用户名 `rv4user` / 口令） | 26 | 200 `user` + `Set-Cookie: SESSION_ID_VIGOR` |
| 36 | `action=modifyrow&config=ddns&table=...&sectiontype=...`，**无**会话（对照） | 42 | 200 `status -10` |
| 50 | `action=set_table`（level-1 会话，权限门对照） | 58 | 200 `status 1` |
| 68 | `action=modifyrow&config=ddns&table=rv4bad_RV47a0d413&sectiontype=x\`id>/tmp/rv4mr_pwn\``（0xbde0 对照） | 74 | 200 `status -2` |
| 84 | `action=modifyrow&config=ddns&table=rv4mr_RV47a0d413&sectiontype=rv4mrt_RV47a0d413`，level-1 会话（**触发**） | 90 | 200 `status 0` |

### 5.2 关键响应 / 容器观测

- `session.json`：`rv4user` 的 session `level=1`（PoC 只打印 level）
- 帧 84→90 后：`chroot /fw /sbin/uci show ddns` 含 `ddns.rv4mr_RV47a0d413=rv4mrt_RV47a0d413`；持久化文件 `/etc/persistence/config/ddns` 含 `config 'rv4mrt_RV47a0d413' 'rv4mr_RV47a0d413'`
- 帧 36→42（无会话）：`{"response": {"status": -10,...}}`
- 帧 50→58（同 level-1 会话发 `set_table`）：`{"response": {"status": 1,...}}` —— 证明该会话确实只有 level 1
- 帧 68→74（反引号 sectiontype）：`status -2`，且容器内 `/fw/tmp/rv4mr_pwn` 不存在（无命令执行）
- 每次请求都带 `X-Repro-Nonce: RV-47a0d4137a2906686e9289e1`

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 账号 | `rv4user` gid 502 | passwd 中 1 条 | 1 条 |
| 认证 | login `rv4user` | 正文 `user`，session level=1 | 200 `user`，level 1 |
| 对照 | 无会话 modifyrow | `status -10` | 200 `status -10` |
| 对照（门限） | level-1 会话发 set_table | `status 1` | 200 `status 1` |
| 对照（字符集） | sectiontype 含反引号 | `status -2`，无执行 | 200 `status -2`，无 marker |
| 触发 | level-1 会话 modifyrow ddns | `status 0`，配置落地 | 200 `status 0`，持久化文件含新 section |

## 7. 没测 / 未成功的部分（如实边界）

- 只在 Docker + qemu-user 固件仿真（`chroot /fw`，仅 vendor lighttpd + mainfunction.cgi）验证，未上真机；未验证 WAN 侧暴露
- level-1 账号是 PoC 通过 `docker exec` 写入本地 passwd 的模拟（出厂无 low-priv 账号）；真机上需管理员先建号
- 只验证了 `ddns` 一个 config；`/bin/config_apply` 对各 config 的映射脚本（例如其它会被以 root 执行的 apply）未逐一测试，也未利用 `modifyrow` 写入内容做进一步提权
- `modifyrow` 的可写字段（`uci set` 的 `?` 分支）未穷举；本次只写了新 section 的 `uciid`
- PCAP 里可见本 PoC 自建 lab 账号 `rv4user` 的 base64 用户名与口令（仅本地仿真测试凭据）
- hunt 阶段证据在 `../draytek_vigor2960_1.5.1.7_hunt10/hunt/findings/VULN-modifyrow-lowpriv.md`，与本复现交付互相独立

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` `modifyrow` handler 0x27a78（门 0x27b3c `bl 0x1e0d4`；`uci set` 模板 0x35414 / 0x35400；成功后 0x17f2c 调 `/bin/config_apply`）、0xad38 清洗、0xbde0 uciname、`set_table` 0x26aa0 的 `level > 3` 门对照；`/etc/apply_mapping`
- 关联：`VULN-operator-l4-settable-eval`、`VULN-certcontent-lowpriv`、`VULN-cmdtbl-lowpriv-direct`
- CWE-269: Improper Privilege Management / CWE-284（越权写配置）
