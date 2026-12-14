# BlackVue K970X Plus v1.003 — 未认证栈溢出复现报告

**标的固件**：BlackVue K970X Plus v1.003（English build，2026-01-26）
**固件包**：`k970x-plus-v1003-rev1569-eng.zip`，SHA-256 `9de2efb60206d49e683f29882033e5cc98faf824ec442e8bc8288478827911aa`
**来源**：<https://media.blackvue.com/k970x-plus-firmware/>
**公告来源**：<https://github.com/Zimo-666/cves/tree/main/blackvue-k970x-plus>
**复现日期**：2026-12-14

---

## 一、结论（先说结果）

| # | CVE | 组件 | 类型 | 结论 |
|---|---|---|---|---|
| 01 | CVE-2026-150458 | `/res/System/www/blackvue_gps.cgi` | 栈溢出 CWE-121 | **复现成功** — PC 被控制为 `0x42424242` |
| 02 | CVE-2026-151106 | `/res/System/www/blackvue_log.cgi` | 栈溢出 CWE-121 | **复现成功** — PC 被控制为 `0x42424242` |
| 03 | CVE-TBD | `/res/System/www/blackvue_vod.cgi` | 栈溢出 CWE-121 | **复现成功** — PC 被控制为 `0x42424242` |
| 04 | CVE-TBD | `/customer/bin/main_app` DMC FOTA :9772 | 栈溢出 CWE-121 | **仅静态确认，未复现**（见 §五） |

"复现成功"的判据不是"返回 502"，而是**返回地址真的被攻击者字节覆盖**：

```
Program received signal SIGSEGV
0x42424242 in ?? ()
pc   0x42424242
```

`0x42424242` 是 payload 末尾写进去的 `BBBB`。三个 CGI 各自独立跑到这一步，
证据见 `evidence/gdb-*.cgi.txt`。

**未做到的部分**：只有崩溃 + 控制流劫持，**没有做出完整 RCE 链**。固件非 PIE，
理论上可以摆 ROP，但本报告没有验证。不要把它读成"可以执行任意命令"。

### 交付物

| 产物 | 位置 |
|---|---|
| PCAP | `evidence/CVE-batch-blackvue-k970x-plus.pcap` + `evidence/by-cve/` 逐条拆分 + `SHA256SUMS` |
| POC | `poc/poc.py`（末行 `REPRO_VERDICT`）+ `poc/verify-pc.py`（PC 取证） |
| 文档 | 本文件 + `README.md` + `evidence/by-cve/INDEX.md` |
| 镜像 | `dist/yixuan-blackvue-k970x-plus-1.003.tar` + `.sha256` |

---

## 二、环境怎么起

镜像 `yixuan/blackvue-k970x-plus:1.003`（685 MB），tar 包在 `dist/`。

```bash
docker load -i dist/yixuan-blackvue-k970x-plus-1.003.tar
docker run -itdP --name bvk970 yixuan/blackvue-k970x-plus:1.003
docker port bvk970 80/tcp          # 每次重建端口都会变，必须现查
curl --noproxy '*' http://127.0.0.1:<端口>/index.html
```

`--noproxy '*'` 是本机必须的：不加会被全局代理劫持，表现为卡死几十秒后超时。

镜像里跑的是**固件自己的二进制**，不是重写的模拟：

```
7dcb6494db2b4e1bc7f91986751adaf7a934f95d1e391a6f3cf24cfb6bef1ab9  blackvue_gps.cgi
e8ecf28282205374cfbf7d36944564e8f01c0aa1df0d5459e0f1a38b1ffd650b  blackvue_log.cgi
386c8ae157ac3aa842a4aeaf98947f297ceb82dff5f5dd224f5b42047e1dc44b  blackvue_vod.cgi
```

三个哈希与公告写的完全一致，可用 `sha256sum` 复核。

### 为什么是 qemu-user 而不是整机仿真

SoC 是 SigmaStar/MStar ARM32，QEMU 和 mainline Linux 都没有对应的 machine model，
厂商内核只能在真机上跑。能忠实跑起来的是 SoC **以上**的部分：userland 是标准
ARM32 EABI5 hard-float，qemu-arm-static 直接执行。boa、CGI、厂商 glibc 都是固件原文件。

**没有建模的部分**：图像传感器、视频编码器、MMC 控制器、Wi-Fi/BT、MICOM 串口、
后摄 DMC 总线。前三项不影响 Web 栈——所以三个 CGI 溢出能复现；后摄 DMC 总线缺失，
正是第 04 条复现不了的原因。

---

## 三、三个 CGI 溢出的复现

```bash
python3 poc/poc.py --target http://127.0.0.1:<端口>
# 末行输出 REPRO_VERDICT: PASS|FAIL <证据>
```

### 判定方式：差分，不是状态码

Boa 对任何"没吐合法 CGI 头"的 CGI 都返 502——包括"它自己找不到文件"这种良性原因。
所以**单看 502 什么都证明不了**。PoC 每条都做对照：

```
良性请求   -> CGI 正常吐头，200
溢出请求   -> CGI 在吐头之前就死了，502
```

良性那一侧**必须真的拿到 CGI 正文**，200→502 的跳变才算"它死于我的输入"。
实测：

| CGI | 良性 | 溢出 | Boa 存活 |
|---|---|---|---|
| `blackvue_log.cgi` | 200 `v:2.00` | 502 | 200 |
| `blackvue_vod.cgi` | 200 `v:3.00` | 502 | 200 |
| `blackvue_gps.cgi` | 无正文 | 502 | 200 |

`blackvue_gps.cgi` 良性侧拿不到正文——它要 `scandir()` 一个 GPS 目录，那个调用在
qemu-user 下失败。所以**这一条的 HTTP 层没有差分信号**，PoC 不做猜测，直接转去用
gdb 证据（见下），FAIL 时也会明说卡在哪。

### 控制流劫持证据

`poc/verify-pc.py` 把固件自己的 CGI 放进 qemu-arm-static 的 gdb stub 里跑，
用 gdb remote 协议直接读故障时的 PC（不需要 gdb 二进制）：

```bash
docker exec <容器> python3 /fw/poc/verify-pc.py blackvue_gps.cgi
# faulting pc  : 0x42424242
# REPRO_VERDICT: PASS ... pc=0x42424242 == marker
```

`poc/poc.py` 在 HTTP 差分不可用时会自动调用它，所以 gps 那一条也是现场取证，
不读任何历史文件。三条都能这样单独复核。

### 偏移量复核

| CGI | 写入点 | 目标缓冲 | 到保存的 LR |
|---|---|---|---|
| `blackvue_gps.cgi` | `strcpy(sp+8, p+4)` | 64 B | 476 |
| `blackvue_log.cgi` | `sprintf(sp+0x40, "/app/sd/BlackVue%s", ...)` | 128 B | 148（前缀 16 B） |
| `blackvue_vod.cgi` | `sprintf(sp+0xb8, ...)` | 128 B | 164（前缀 16 B） |

三个都是非 PIE、无 canary（`rabin2 -I` 里 `canary false`），所以是干净的
返回地址覆盖。

---

## 四、抓包

`evidence/CVE-batch-blackvue-k970x-plus.pcap`（120 包），抓的是**完整 PoC 一轮**：
先起抓包、再跑 PoC、等包落盘再停。逐条拆分在 `evidence/by-cve/`，校验用
`sha256sum -c SHA256SUMS`。

```sh
tshark -r evidence/CVE-batch-blackvue-k970x-plus.pcap -Y http.response \
  -T fields -e tcp.stream -e http.response.code
```

```
0  200     <- index.html，起始存活
1  502     <- gps 溢出
2  502
3  200
4  200
5  200
```

200 与 502 交替出现，就是"服务还活着、只有 CGI 死了"的网络层证据。

抓包用 `dumpcap`（不是 `tcpdump`）：本机 tcpdump 没有 file caps，且无免密 sudo。
dumpcap 带 `cap_net_admin,cap_net_raw=eip`，当前用户在 wireshark 组即可。

---

## 五、第 04 条：DMC FOTA（TCP 9772）——未复现，如实说明

### 静态确认的部分

`main_app` 里这条链是完整的：

```
FotaServerInitForDMC  0x237ab4   (caller 0x262f86: movs r0,#1; bl 0x237ab4)
  -> DMC_FotaServerStart  0x2b4938
  -> dmc_command_proc     0x2b762c
       push {r4,r5,r6,r7,lr}; sub.w sp,sp,#0x2b4
       0x2b8a7e  ldr.w r2,[r7,#0x208]   ; size，攻击者控制
       0x2b8a82  add.w r3,r7,#0xf6      ; dst = 栈缓冲
       0x2b8a88  blx   memcpy           ; memcpy(dst, packet+24, size)
```

`dst` 到保存的 `lr` 是 422 字节，`size` 没有任何上下界检查，也没有 canary。
**与公告逐字对得上。**

### 为什么跑不起来

FotaServerInitForDMC 只有在后摄 DMC200/DMC300 被检测到之后才被调用。仿真环境里
没有这个摄像头，main_app 正常启动但走不到那里。我尝试过旁路进入该函数，全部失败：

| 尝试 | 结果 |
|---|---|
| 跳到 `0x40237ab4`（ARM 态） | SIGILL @ `0x40237ab8` |
| 跳到 `0x40237ab5`（补 Thumb 位） | SIGILL @ `0x40237ab8` |
| gdb `call` + `add-symbol-file` | SIGSEGV @ `0xae68`（PLT thunk，函数依赖的重定位在正常 init 之外没初始化） |

**没有把 sink 抽出来单独调用。** 那样能"证明字符串可控"，但绕过了入口，
证据强度比静态分析还低，而且容易被下一个读者误读成复现成功。

静态细节见 `analysis/CVE-4-fota-static.txt`。

### 要怎样才能复现

接一台 DMC200/DMC300 后摄（或做总线级仿真），让固件自己的检测路径去调它；
或者上整机 SoC 仿真，跑厂商内核和驱动。

---

## 六、目录

```
blackvue-k970x-plus/
├── README.md                    交付说明（起环境、跑 PoC）
├── REPORT.md                    本报告
├── poc/
│   ├── poc.py                   可执行 PoC，末行 REPRO_VERDICT
│   └── verify-pc.py             PC 取证（gdb remote 协议，无外部依赖）
├── evidence/
│   ├── CVE-batch-blackvue-k970x-plus.pcap      真抓包（dumpcap，120 包）
│   ├── CVE-batch-blackvue-k970x-plus.pcap.sha256
│   ├── by-cve/                  逐条拆分 + SHA256SUMS + INDEX.md
│   ├── poc-run.txt              PoC 全量输出
│   └── transcript.txt           repro-verify.sh 三态结论
├── analysis/CVE-4-fota-static.txt
├── docker/                      Dockerfile + entrypoint + 构建上下文（含 poc/）
├── tools/                       build-root.sh / split-pcap.sh / run-mainapp.sh / fota-start.sh
├── dist/yixuan-blackvue-k970x-plus-1.003.tar(+.sha256)
└── work/                        提取出来的固件树与中间产物
```

---

## 七、诚实清单

- **做到了**：三个 CGI 的未认证栈溢出，返回地址被完全控制，有 gdb 和 pcap 双证据。
- **没做到**：完整 RCE 链（非 PIE 理论上可摆 ROP，本报告未验证）。
- **没做到**：第 04 条 DMC FOTA 的动态复现，卡在缺少后摄硬件，只有静态确认。
- **环境偏差**：`blackvue_gps.cgi` 在 qemu-user 下良性请求也拿不到 CGI 正文，
  所以它那一条用的是 gdb 证据而不是 HTTP 差分——这是环境限制，不是漏洞强弱。

> 判据：别人按本 README 重跑得出来，才算复现成功。
