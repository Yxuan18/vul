# VULN-session-token-predictable —— DrayTek Vigor2960 1.5.1.7 `SESSION_ID_VIGOR` 会话标识可预测（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229，`/etc/version` = `Vigor2960 / 1.5.1.7_Beta / 1.0 / 2026-09-01 20:42:20`，来自 `V2960_1517.all`）；本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的会话生成例程（file offset 0xbaf0，`Set-Cookie: %s=%d:%s;path=/`）与会话校验例程（file offset 0x15c00）
- 机理：`SESSION_ID_VIGOR` = `<privilege>:<32 位大写 hex>`，hex 部分是
  `MD5(username + ":password@" + REMOTE_ADDR + <uptime 秒数> + ":" + privilege)` 的大写十六进制；`uptime` 来自 `/proc/uptime`（file offset 0xba8c，读不到则取 0）。**没有服务器随机数、没有服务端密钥**，同一账号每次登录得到同一标识；校验例程只把 Cookie 文本当 key 去查 `/var/session.json`（有时间窗），不复算哈希、不比对来源 IP（传入校验器的 `remote_addr` 参数 0x15d40 未参与绑定判断）
- 触发/验证：出厂默认账号 `admin/admin` 登录，本地按公式离线复算 MD5 并与 `Set-Cookie` 中的 32 位 hex 比对；注销后重新登录复看标识是否相同；再用 `action=check_skip_login` 走会话校验路径（有效 Cookie / 伪造 Cookie / 无 Cookie）
- 可观察现象（对照 → 结论）：
  - 本地复算 `MD5("admin" + ":password@" + "172.17.0.1" + "0" + ":" + "7")` 的大写 hex **等于** `Set-Cookie: SESSION_ID_VIGOR` 中的 32 位 hex（本次运行实测 REMOTE_ADDR=172.17.0.1、uptime=0）
  - 注销后重新登录得到**完全相同**的标识（无随机化、不轮换）
  - `check_skip_login`：有效 Cookie → HTTP 200 正文 `7\nadmin`；伪造 Cookie `7:0000…0` → HTTP 200 正文 `-1`；无 Cookie → HTTP 200 正文 `-10`
- 证据（本目录）：
  - `evidence/VULN-session-token-predictable.pcap` —— 124 帧真实 dumpcap 抓包（sha256 `e8094ebea815371286eb82fd7adab6ccecadaf41157651a2f53c59c7ea57b74a`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-session-token-predictable.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`

## 2. 前置条件与边界

- 需要一次成功登录（出厂默认凭据 `admin/admin`，仅本地仿真环境）；会话标识本身是凭据，本报告与 `MANIFEST.json` 不刊出它的值（PCAP 中可见，见 §7）
- 推导公式的凭据输入是字面量 `:password@`，不是账号口令；口令只影响登录是否成功
- 实验室仿真环境缺少 `/proc/uptime`，所以 uptime 项为 `0`，标识是本仿真环境里的**常量**；真机上 uptime 非零，属**低熵可枚举**（AC:H），不是常量——这一区别在 §7 明确写出
- “会话不绑定来源 IP”来自反汇编（0x15c00/0x15d40），本次没有从第二个源地址实测复用
- 明确规定不覆盖：非 admin 账号、会话超时/续期细节、真机

## 3. 复现环境

- 固件：`Vigor2960_v1.5.1.7.zip`（sha256 `996316fa351d41c31ab68de364e5bf88c3f332e5873adf5bf9d5a8fa44cad185`）内 `V2960_1517.all`（sha256 `3367ec205f75bc0e02182f45d87484f0192f8951cb52866861820208d203584c`）；UBIFS rootfs 解包到镜像 `/fw`
- 架构：ARM 32-bit EABI4 LSB（glibc 2.7），容器内 `qemu-arm-static` + `chroot /fw` 跑 vendor lighttpd（mod_cgi 调 `mainfunction.cgi`）；容器内 `/var` 是指向 `/tmp` 的符号链接，会话表落在 `/tmp/session.json`
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 <镜像 1.5.1.7>`，验证完 `docker rm -f vigor2960-1517`
- 与真实设备的差异：qemu-user 仿真、无 `/proc`（`/proc/uptime` 读不到 → uptime=0）；宿主经 docker 网桥访问，CGI 看到的 REMOTE_ADDR 是 `172.17.0.1`

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done
bash "$KIT/scripts/repro-verify.sh" "$PROJ/poc/vuln-session-token-predictable.py" \
     --target http://127.0.0.1:18096 --cve VULN-session-token-predictable \
     --project "$PROJ" --capture-port 18096 --update-manifest
docker rm -f vigor2960-1517
```

PoC 用法：`REPRO_NONCE=RV-xxx python3 poc/vuln-session-token-predictable.py --target http://127.0.0.1:18096`（可选 `--container`/`--remote-addr`；默认用 `docker inspect` 取容器网关作为 CGI 看到的 REMOTE_ADDR，并回退到 `172.17.0.1`/`127.0.0.1`）。PoC 把 `REPRO_NONCE` 放进每个请求的 `X-Repro-Nonce` 头，且不打印/不落盘会话标识的完整值。

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-session-token-predictable.pcap`，124 帧，18108 字节，sha256 `e8094ebea815371286eb82fd7adab6ccecadaf41157651a2f53c59c7ea57b74a`
- 本次运行 nonce：`RV-baad10f343a7adb144bcc267`（见 `MANIFEST.json`；PCAP 原始字节里可检索到它，证明抓包来自本次 PoC 运行）
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18096`，started_at=`2026-12-21T05:11:50Z`，stopped_at=`2026-12-21T05:11:54Z`，tag=`rv-VULN-session-token-predictable-1797829909-1212432`
- 复核：`capinfos evidence/VULN-session-token-predictable.pcap`；`grep -a 'RV-baad10f343a7adb144bcc267' evidence/VULN-session-token-predictable.pcap`
- 逐流摘要（`tshark -r ... -Y 'http.request'`，8 个 POST，全部 HTTP 200）：

| 帧 | 请求 body（urlencoded 解码后） | 对应检查 |
|---|---|---|
| 6 | `action=get_validation_code&rtick=...` | 登录前取验证码状态 |
| 22 | `action=login&formusername=YWRtaW4=&formpassword=YWRtaW4=&formcaptcha=bnVsbA==&rtick=...` | 首次登录，响应带 `Set-Cookie: SESSION_ID_VIGOR=7:<32 hex>` |
| 36 | `action=logout&rtick=...` | 注销 |
| 52 | `action=get_validation_code&rtick=...` | 注销后重新登录 |
| 68 | `action=login&...`（同上） | 第二次登录，标识与首次完全相同 |
| 82 | `action=check_skip_login&rtick=...` + 有效 Cookie | 200 `7\nadmin` |
| 96 | `action=check_skip_login&rtick=...` + 伪造 Cookie `7:000…0` | 200 `-1` |
| 114 | `action=check_skip_login&rtick=...`（无 Cookie） | 200 `-10` |

### 5.2 关键响应 / 推导核对

- `action=get_validation_code` → HTTP 200 正文 `disable`（出厂默认验证码未触发）
- `action=login`（admin/admin）→ HTTP 200 正文 `admin`，`Set-Cookie: SESSION_ID_VIGOR=7:<32 位大写 hex>`
- 本地复算（PoC 内 `hashlib.md5(...).hexdigest().upper()`）：`MD5("admin" + ":password@" + "172.17.0.1" + "0" + ":" + "7")` 与上面 32 位 hex **完全一致**（PoC 输出：`matched REMOTE_ADDR=172.17.0.1 uptime=0`）
- 注销后重新登录：第二次 `action=login` 返回的 `SESSION_ID_VIGOR` 与第一次 **逐字节相同**（PoC 输出 `identical=True`，未打印 Cookie 值）
- 会话校验路径（`action=check_skip_login`）：有效 Cookie → HTTP 200 正文 `7\nadmin`；伪造 → `-1`；缺失 → `-10`

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 认证 | `action=login`（admin/admin） | 200 正文 `admin` + `SESSION_ID_VIGOR` | 200 `admin`，Cookie 形如 `7:<32 位 hex>` |
| 可预测性 | 按公式本地复算 MD5 | 与 Cookie 中的 hex 相同 | 完全一致（REMOTE_ADDR=172.17.0.1，uptime=0） |
| 无随机化 | 注销后重新登录 | 若随机则两次不同 | 两次完全相同 |
| 校验路径（有效） | 有效 Cookie + `check_skip_login` | 接受 | 200 `7\nadmin` |
| 校验路径（伪造） | `7:0000…0` + `check_skip_login` | 拒绝 | 200 `-1` |
| 校验路径（缺失） | 无 Cookie + `check_skip_login` | 拒绝 | 200 `-10` |

## 7. 没测 / 未成功的部分（如实边界）

- **仿真与真机差异（重要）**：本仿真容器是 `qemu-user` + `chroot /fw`，没有 `/proc/uptime`，所以公式里的 uptime 项恰为 `0`，标识在仿真里是常量。真实设备上 uptime 非零（秒数，随时间增长），攻击者能拿到的是**低熵、可枚举**的输入空间而不是固定值；本报告不声称真机上标识是常量，也未在真机上验证
- “会话不绑定来源 IP”来自 `mainfunction.cgi` 0x15c00（查表 + 时间窗）与 0x15d40（`remote_addr` 未参与绑定）的反汇编结论，本次没有从第二台主机/第二个源地址实测跨 IP 复用
- 仅测了出厂默认管理员账号；未测普通账号、会话超时/续期、CSRF 等
- 会话标识是凭据：本报告与 `MANIFEST.json` 不刊出它的值（PoC 输出也只给前缀/比较结果）；`evidence/VULN-session-token-predictable.pcap` 的 HTTP 头里可见实验环境的 `Set-Cookie`/`Cookie` 值与默认口令的 base64（出厂默认、仅本地仿真）
- 只在 Docker + qemu-user 仿真验证；未上真机，未验证 WAN 侧暴露，未验证其他固件版本
- hunt 阶段的证据（sealed JSON、无 PCAP）在归档目录 `../draytek_vigor2960_1.5.1.7_build/hunt/findings/VULN-session-token-predictable.md`

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` file offset 0xbaf0（会话生成）、0xba8c（`/proc/uptime` 读取）、0x15c00/0x15d40（会话校验）、0x15dcc（`check_skip_login`）、0x23a84（login handler）、0x24038（已有有效会话时跳过生成）；字符串 `:password@`、`/proc/uptime`、`/var/session.json`；反汇编存档 `../draytek_vigor2960_1.5.1.7_build/work/dis17.txt`
- CWE-340: Generation of Predictable Numbers or Identifiers
