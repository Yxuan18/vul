# VULN-v12-sweep2-formwanredirect-if —— Tenda V12 V56.1.1.11 `/boaform/formWanRedirect` `if` 参数全局缓冲区溢出（Boa 崩溃）（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：Tenda V12，固件 V56.1.1.11（`US_V12V1.0re_V56.1.1.11_multi_TDE01.bin`；MIPS32 大端 /
  uClibc 0.9.33；镜像 digest `sha256:e94c36333951ff50402b88c27fe8deda274cdeaee51fc5e939e09fb493cc4b86`）
- 发现来源：本轮用户要求「深入挖掘超危与高危，直到找不到为止」（切片 2 内存破坏类穷尽扫，
  本报告是其第 4 个新 PASS）。非单 CVE 种子流程，未做 NVD 扩展。
- 漏洞组件：厂商 `boa`（Boa/0.93.15，`/bin/boa`，**未改动**）的 `formWanRedirect`（boa `0x4b2eac`，
  URL `/boaform/formWanRedirect`）
- 触发：未授权 `POST /boaform/adminX/boaform/admin/formWanRedirect`（使用
  `REPORT-VULN-v12-misc-authbypass.md` 的 `auth_authorize` 前缀边界缺陷）带 `if=<725 字节>`；
  普通路径 `/boaform/formWanRedirect` 未登录时被 Boa 302 到 `/admin/login.asp`（对照）
- 可观察现象（对照 → 触发）：
  - 对照 A：未授权 `POST /boaform/formWanRedirect`（同 payload）→ `302` `/admin/login.asp`，Boa 存活
  - 对照 B：绕过路径 + `if=724 字节`（边界前一字节）→ `HTTP 200`，Boa 存活
  - 触发：绕过路径 + `if=725 字节` → `HTTP 200` 返回后 **Boa 进程死亡**（下一次
    `GET /admin/login.asp` 连接失败；`/busybox ps` 确认 qemu boa 进程消失只剩 configd）
- 证据（本目录）：
  - `evidence/VULN-v12-sweep2-formwanredirect-if.pcap` —— 115 帧真实抓包（34,656 字节，sha256 见
    `evidence/SHA256SUMS`）
  - `poc/vuln-v12-sweep2-formwanredirect-if.py` —— 可独立运行的 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告 —— 静态反汇编、pcap 逐流摘要、实测阈值与边界

## 2. 前置条件与边界

- 需要：能访问设备管理口 TCP 80（Boa 的 `/boaform/` 接口）。
- **不需要**管理员会话：`formWanRedirect` 自身没有认证检查。普通路径 `/boaform/formWanRedirect`
  未登录被 Boa 的 Auth 网关 302 到 `/admin/login.asp`（对照 A），但 `auth_authorize` 前缀边界缺陷
  （`REPORT-VULN-v12-misc-authbypass.md`）让
  `/boaform/adminX/boaform/admin/formWanRedirect` 以 `strstr(path, "/boaform/admin/")` 取到
  `formWanRedirect` 并在无会话状态下执行。
- 需要字段 `if` 首字节非零（0x4b2f34 `lb $t8,($t8); beqz -> 0x4b2f60`）。
- 溢出类型：**全局（BSS）缓冲区溢出**，不是栈溢出。`strcpy` 目的为全局地址 `0x530b48`
  （`lw $t8, GOT->0x530000; addiu $a0, $t8, 0xb48`，0x4b2f40..0x4b2f44），无长度上限。
  该全局是「所选 WAN 接口名」，被 `getWanIfDisplay()`（0x4b2d84 / 0x4b2de0 / 0x4b2e3c）
  与 `formEth()` / `initPageWaneth()` 以 `strncmp(0x530b48, "ptm"|"eth"|"pon", 3)` 读取；
  符号表未保留该缓冲区名字与声明大小（最近具名符号: `dbg_enable@0x530a80`、`eth@0x530b90`），
  其后的具名全局有 `mime_type@0x530d00`（256 B）、`alias_hashtable@0x530e00`（68 B）。
- 触发阈值（实测，重启后两次复现一致）：`if` 724 字节 → Boa 存活；725 字节 → Boa 死亡。
  725 字节的 NUL 落在 `0x530b48+0x2d5 = 0x530e1d`（`alias_hashtable` 区域）附近；
  具体被破坏的那个全局/指针未进一步定位（见 §7）。
- 证据强度边界（如实）：
  - 本报告证明的是**全局内存破坏 → 进程崩溃（DoS）**；未构造可控写目标/ROP，不声称 RCE 或控制流劫持。
  - 触发请求本身**能拿到 200 响应**（150 字节，handler 正常返回），Boa 在其后（响应收尾/下一轮事件循环）
    死亡；因此「触发」的判据是「200 之后存活探测失败」，不是上一轮那类「连接无响应」。
  - 触发崩溃后，本实验镜像的 supervisor 不会自动拉起 Boa（见 §3 差异 3）；同一容器复跑前
    需要 `docker restart`。`repro-verify.sh` 重跑前已重启容器。
  - 未测真机固件（仅 qemu-mips-static + chroot 镜像）。

## 3. 复现环境

- 镜像 digest：`docker image inspect --format '{{.Id}}'` →
  `sha256:e94c36333951ff50402b88c27fe8deda274cdeaee51fc5e939e09fb493cc4b86`
  （镜像名按脱敏约定不写前缀，`docker images --format '{{.Repository}}:{{.Tag}}' | grep ':56.1.1.11$'`
  自发现）。
- 启动：`docker run -itdP --name v12b <image>`（`-P` 随机宿主端口，`docker port v12b 80/tcp`
  现查；无额外权限）。就绪约 1–2 秒（`HEALTHCHECK` 打 `/admin/login.asp`）。
  **注意**：`docker restart v12b` 之后 `-P` 的宿主端口会**变化**（本轮实测 56967 → 57009），
  每次重启后必须重新 `docker port v12b 80/tcp` 取端口。
- 与真实设备的差异（均为仿真垫片，厂商 `boa` 原样未改）：
  1. 厂商 MIPS32 二进制经 `qemu-mips-static` + `chroot /v12root` 运行。
  2. `/bin/configd` 打了 `mib_init()` 强制成功的补丁；MIB 播种默认凭据 `admin`/`admin`（本漏洞不依赖）。
  3. **崩溃后 Boa 不会被 entry.sh 的 supervisor 拉起**：判活命令
     `/busybox ps | /busybox grep -q 'qemu-mips-static /bin/boa'` 会匹配到 `grep` 自身命令行，
     所以 supervisor 永远认为 Boa 还活着。复跑前必须 `docker restart`。
  4. 厂商 `boa` 未改动；本漏洞不依赖任何配置改动。

## 4. 复现步骤（可重跑）

```bash
# 0) 起环境
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':56\.1\.1\.11$' | head -1)
docker run -itdP --name v12b "$IMG"
PORT=$(docker port v12b 80/tcp | sed 's/.*://')
#    等 /admin/login.asp 200（约 1–2 秒）

# 1) 抓包（macOS 手工流程；状态在 ~/.cache/vuln-repro-capture/<ID>）
bash $KIT/scripts/capture-pcap.sh start VULN-v12-sweep2-formwanredirect-if --port $PORT --iface lo0 --max-secs 10
#    记下 STARTED 行的 nonce（本报告为 RV-e6d68cf4128a1249903a29c6）

# 2) 跑 PoC（REPRO_NONCE 带进每个请求的 X-Repro-Nonce 头）
REPRO_NONCE=<nonce> python3 poc/vuln-v12-sweep2-formwanredirect-if.py --target "http://127.0.0.1:$PORT"
#    → 6 项 check 全 PASS，末行 REPRO_VERDICT: PASS ...；Boa 被崩溃

# 3) 停包并归档
bash $KIT/scripts/capture-pcap.sh stop VULN-v12-sweep2-formwanredirect-if --summary
bash $KIT/scripts/capture-pcap.sh archive VULN-v12-sweep2-formwanredirect-if \
     evidence/VULN-v12-sweep2-formwanredirect-if.pcap        # 与其它写者串行化（withlock）
bash $KIT/scripts/capture-pcap.sh discard VULN-v12-sweep2-formwanredirect-if

# 4) 重启容器（崩溃的 Boa 不会自愈），取新端口
docker restart v12b
PORT=$(docker port v12b 80/tcp | sed 's/.*://')
#    等 /admin/login.asp 200

# 5) 动态验证 + 写回 MANIFEST（withlock 包住）
python3 coordination/withlock.py bash $KIT/scripts/repro-verify.sh \
     poc/vuln-v12-sweep2-formwanredirect-if.py --target "http://127.0.0.1:$PORT" \
     --cve VULN-v12-sweep2-formwanredirect-if --nonce <nonce> \
     --report REPORT-VULN-v12-sweep2-formwanredirect-if.md --update-manifest
#    → REPRO_VERIFY: PASS（PoC 会再次崩溃 Boa；下一步候选前需再 docker restart）

# 6) 写报告后跑 delivery-check.sh
```

## 5. 判定依据（证据）

### 5.1 静态根因（厂商 `/bin/boa`，未改动；sha256 `eb3b4547033954804b68d4f980ed9a59e52a52d2042e055bdc6df629f6eda3ac`）

`formWanRedirect`（`0x4b2eac`，帧 `0x28`；整个 handler 只做几件事）：

```
0x4b2f20  jalr  boaGetVar(req, "if", "")
0x4b2f2c  sw    $v0, 0x1c($fp)                     ; 保存 if
0x4b2f30  lw    $t8, 0x1c($fp)
0x4b2f34  lb    $t8, ($t8)
0x4b2f38  beqz  $t8, 0x4b2f60                      ; if[0] == 0 则跳过 strcpy
0x4b2f40  lw    $t8, GOT->0x530000
0x4b2f44  addiu $a0, $t8, 0xb48                    ; dst = 全局 0x530b48
0x4b2f48  lw    $a1, 0x1c($fp)                     ; src = if 值
0x4b2f4c  lw    $t8, GOT->strcpy
0x4b2f54  jalr  $t9                                ; strcpy(0x530b48, if)，无界
0x4b2f60  lw    $t8, 0x18($fp)                     ; redirect-url
0x4b2f64  lb    $t8, ($t8)
0x4b2f68  beqz  $t8, 0x4b2f8c
0x4b2f78  jalr  boaRedirectTemp(req, redirect-url)  ; redirect-url 非空才调用
```

全局 0x530b48 的读取点（说明它是「WAN 接口名」全局）：
- `getWanIfDisplay()`（0x4b2d50）：`strncmp(0x530b48, "eth",3)` / `strncmp(0x530b48,"ptm",3)` /
  `strncmp(0x530b48,"pon",3)`（0x4b2d84 / 0x4b2de0 / 0x4b2e3c），命中则 `boaWrite` "Ethernet"/"PTM"/"PON"。
- `formEth()`（0x4a917c，0x4a91c8）与 `initPageWaneth()`（0x4b06dc，0x4b0844）同样按 "ptm" 比较。

### 5.2 PCAP

- 文件：`evidence/VULN-v12-sweep2-formwanredirect-if.pcap`
- 帧数：115，字节数：34,656
- sha256：`fe6c8246daa829a03ec42b135528ad61686768eca4990e3900c1b3743119e0c8`
- 本次运行 nonce：`RV-e6d68cf4128a1249903a29c6`（MANIFEST `nonce` 字段；pcap 原始字节中出现 11 次
  —— 来自每个请求的 `X-Repro-Nonce` 头，证明抓包来自本次 PoC 运行）
- 会话摘要：11 条 TCP 会话；最后 4 条（存活探测）只有 SYN/SYN-ACK/ACK（对端无 HTTP 响应，Boa 已死）
- HTTP 请求/响应序列（`tshark -Y http.request/http.response`）：

| 帧 | 请求 | 响应码 | 说明 |
|---|---|---|---|
| 5 | GET `/admin/login.asp` | 200（frame 9） | 基线：Boa 在线 |
| 17 | GET `/easySet.html` | 302（frame 21） | setup：未授权 |
| 29 | POST `/boaform/formWanRedirect`（if 725 B） | 302（frame 33） | **对照 A**：普通路径被拦，handler 不执行 |
| 41 | GET `/admin/login.asp` | 200（frame 45） | 对照 A 后 Boa 存活 |
| 52 | POST `/boaform/adminX/boaform/admin/formWanRedirect`（if 724 B） | 200（frame 57） | **对照 B**：边界长度，handler 执行 |
| 65 | GET `/admin/login.asp` | 200（frame 69） | 对照 B 后 Boa 存活 |
| 77 | POST `/boaform/adminX/boaform/admin/formWanRedirect`（if 725 B） | 200（frame 81） | **触发**：返回 200 后 Boa 死亡 |
| 89 / 99 / 106 / 113 | GET `/admin/login.asp` | 连接失败 | Boa 已死 |

请求体实测（pcap 原文）：frame 29 = `if=<725×A>`（Content-Length 728）；
frame 52 = `if=<724×A>`（Content-Length 727）；frame 77 = 同 frame 29（Content-Length 728）。

### 5.3 关键响应

- 触发（frame 77 → response frame 81）：`HTTP/1.0 200 OK`、150 字节（`X-Frame-Options: SAMEORIGIN`）。
- 触发后：4 次 `GET /admin/login.asp` 均 `connect-failed`（`ConnectionRefusedError`），
  `/busybox ps` 显示只剩 `configd`，qemu boa 进程已消失。
- 对照 B（frame 52 → frame 57）：`HTTP/1.0 200 OK`，随后 `GET /admin/login.asp` 200。

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 基线 | GET `/admin/login.asp` | 200 | 200 |
| setup | GET `/easySet.html` | 302 login | 302 `/admin/login.asp` |
| 对照 A | 未授权 POST `/boaform/formWanRedirect`，if 725B | 302 login，handler 不执行，Boa 存活 | 302 `/admin/login.asp`，随后 200 存活 |
| 对照 B | 绕过路径 POST，if 724B | 200，Boa 存活 | 200，随后 200 存活 |
| **触发** | 绕过路径 POST，if 725B | 200 后 Boa 死亡 | 200，随后 4 次探测 connect-failed |
| 复现 | `repro-verify.sh` 重跑 | REPRO_VERIFY: PASS | （见 MANIFEST `verdict`/`verified_at`） |

判定标准：对照（普通路径）被拦且 handler 不执行；边界对照（724B）不崩溃；触发（725B）后 Boa
进程退出 → PASS。`repro-verify.sh` 复核结论：`REPRO_VERIFY: PASS`（6/6 checks，退出码 0）。

## 7. 没测 / 未成功的部分（如实边界）

- 只证明到**全局内存破坏 → 进程崩溃（DoS）**：未定位被破坏造成崩溃的具体全局/指针（0x530b48 的
  声明大小在剥离符号表中未保留；725B 时 NUL 落在 `alias_hashtable@0x530e00` 区内），
  未构造可控写目标/ROP，不声称 RCE 或控制流劫持。
- 触发请求本身返回 200，Boa 在响应后死亡；判据为「200 后存活探测失败」。
- 同 handler 的 `redirect-url` 参数走 `boaRedirectTemp`（0x4b2f78），未测其行为/是否有独立问题。
- 未验证真实硬件固件（仅实验镜像 qemu-mips-static + chroot）。
- 崩溃后容器需 `docker restart`（见 §3 差异 3）；重跑前须重新取端口。
- 未逐一枚举绕过路径的其它同义写法（只用了 `adminX` 这一种，已在 authbypass 报告中记录）。

## 8. 参考

- 同目录 `REPORT-VULN-v12-misc-authbypass.md`（未授权可达前置：`auth_authorize` `0x42122c`，
  `handleForm` `strstr(path, "/boaform/admin/")` `0x42343c`）
- 同目录 `REPORT-VULN-v12-sweep2-formpptp-server.md`（栈溢出，本线第 1 个 PASS）
- 同目录 `REPORT-VULN-v12-sweep2-formurl-urlfqdn.md`（栈溢出，本线第 2 个 PASS）
- 同目录 `REPORT-VULN-v12-sweep2-formsetvpn-server.md`（栈溢出，本线第 3 个 PASS）
- 厂商固件：`US_V12V1.0re_V56.1.1.11_multi_TDE01.bin`；`boa` sha256
  `eb3b4547033954804b68d4f980ed9a59e52a52d2042e055bdc6df629f6eda3ac`
