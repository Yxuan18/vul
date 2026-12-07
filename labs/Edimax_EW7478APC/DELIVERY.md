# 交付说明 — CVE-2026-19959 / EDIMAX EW-7478APC v1.04

## 镜像

| 镜像 | 状态 |
|---|---|
| `yixuan/edimax-ew7478apc:1.04` | 有漏洞（该型号只找到 1.04） |

单容器：固件原生 `bin/webs`（Boa 0.94.14rc21，MIPS-II **小端**）由 qemu-user
执行，`system()` 子进程走固件自己的 MIPS `/bin/sh`。`bin/webs` 与官方包
逐字节一致，未改一行。

## tar 包 + 校验

```bash
sha256sum -c yixuan-edimax-ew7478apc-104.tar.sha256
docker load -i yixuan-edimax-ew7478apc-104.tar
```

`export-image.sh` 会 `docker save` → 生成 sha256 → 校验结构 → 实际
`docker load` 回环。不是"构建成功即交付"。

## 验证记录（实测，独立容器）

| 项 | 结果 |
|---|---|
| `docker logs` 就绪行 | `webs listening on :80 (2s, mode native)` |
| `GET /` 无凭据 | **401**（Boa basic auth 生效） |
| `GET /` `admin:1234` | 302 → 跟随 → **200，1231 字节** |
| Server 头 | `Boa/0.94.14rc21` |
| `CVE-2026-19959.py` | 4 行全 OK，退出码 0，`REPRO_VERDICT: PASS` |
| 阈值对照 800 字节 | HTTP 200，daemon 存活 |
| 溢出 5000 字节 | daemon 死亡，`si_addr=0x41414140` |
| 无认证头 5000 字节 | HTTP 401，不崩（PoC 原样打不通） |
| 错误口令对照 | 401 |
| 抓包 | 53 包（溢出，`evidence/CVE-2026-19959.pcap`）+ 271 包（注入，`evidence/injection-stainfo-formAccept.pcap`） |

## 关键实测结论（修正后）

### 0. 我第一轮把这个 CVE 认错了，已改

第一轮我复现的是 `/goform/stainfo`、`/goform/formAccept` 的**命令注入**，并把它
标成了 CVE-2026-19959，同时在文里写明"编号对应关系未验证"。用户随后给了公开
PoC：真正的 CVE 是 `/goform/formWanTcpipSetup` 的 `pppUserName` **栈溢出**。
两个 bug 都真实存在，但只有溢出对得上这个 CVE。

结论是：标了"未验证"不等于结论对。编号到 bug 的映射没拿到公告之前应该算
**没有结论**，而不是"带保留的结论"。命令注入部分仍然成立，已单独放到
`report/stainfo-formAccept-injection.md`。

### 1. 栈溢出是可控的，不只是"会崩"

`0x466928  strcat(sp+0x18, value)`，没有长度检查。实测：

| `pppUserName` 长度 | 结果 |
|---|---|
| 200 / 400 / 600 / 800 | HTTP 200，daemon 存活 |
| **≥ 1000** | **SIGSEGV，daemon 死亡** |

关键证据不是崩溃本身，而是崩溃地址跟着 payload 走：

| 填充字节 | `si_addr` |
|---|---|
| `A` | `0x41414140` |
| `B` | `0x42424242` |
| `C` | `0x43434342` |

`si_addr` 逐字节等于填充值，说明被覆盖的那个字就是保存的返回地址，且由攻击者
选择。只崩不改地址只能证明 SIGSEGV。

`#` 的位置不影响：开头、中间、结尾都会溢出（`0x466948` 那条分支会先截断再拷，
照样溢出）。

### 2. 公开 PoC 漏了认证头

公开 PoC 是 `requests.post(url, data=data)`，没有 `Authorization`。实测：

| 请求 | 结果 |
|---|---|
| 5000 字节，**无** `Authorization` | **401，不崩，处理函数没进** |
| 同上，`admin:wrong` | 401，不崩 |
| 同上，`admin:1234` | 溢出，daemon 死亡 |

所以这个 PoC 在出厂设备上能用，是因为默认口令就是 `admin:1234` 且上游已经有
会话。按原样贴出来是打不通的。改了管理员口令的设备走这个端点打不到。

### 3. 命令注入（另一个 bug，不是这个 CVE）

| 端点 | 参数 | 结论 |
|---|---|---|
| `/goform/stainfo` | `interface` | **以 root 执行** |
| `/goform/formAccept` | `submit-url` | **以 root 执行** |
| `/goform/mp` | `command`、`band` | 处理函数根本没进 |

`mp` 里未转义的 `sprintf("/bin/rftest.sh %s %s ...")` + `system()` 确实存在，
但 `/goform/mp` 在 `auth_authorize` 的分发前白名单里（`0x40673c`、`0x406760`），
请求在进表单分发器之前就被 302 了，`strace` 里一条 `execve` 都没有。

### 4. 读回陷阱（做注入那部分时踩的）

固件 busybox **没有 `id`/`uname`/`whoami`**，`id>/tmp/x` 会生成 0 字节文件——
空文件不等于没执行。反方向：`cat: No such file` 走 stderr，非空字符串，
`if output:` 会把没执行报成 PASS。`poc-injection-NO-CVE.py` 第一版就这么错过，现在只认干净 stdout。

## 仿真踩的四个坑（都是补环境，不是改代码）

1. **`/dev/mtdblock3` 必须在偏移 0 放厂商 config.bin（`"HS02"` 魔数）。**
   `apmib_hwconf` 是 `open` + `lseek(0)` + `read(6)`。放全零文件不够——
   `apmib_init` 失败后每个请求都在 `si_addr=0x3bda` 空指针崩，症状是
   "发一个请求服务器就死"，和 PoC 写错无法区分。
2. **`etc.tmp/*` 必须拷进 `/etc`。** SquashFS 里的 `/etc` 几乎是空的，
   设备启动时才从模板拷。缺 `passwd` 时 boa 直接 `No such user: root` 起不来。
3. **binfmt_misc 必须用 `printf %b` 注册，不能用 `echo`。** dash 的 `echo`
   不解析 `\xNN`，内核收到字面量，写 register 返回 **EINVAL**——不检查退出码
   就静默失败，容器落进 mode B，看起来像注入根本不工作。小端 MIPS 是
   `\x7fELF\x01\x01\x01`，偏移 18 处 `\x08\x00`（大端才是 `\x00\x08`）。
4. **解释器路径在 chroot 内解析。** binfmt 条目里写的是
   `/usr/local/bin/qemu-mipsel-static`，所以 `/fw/` 下也必须有同一份，
   否则 `system()` 的 `execve("/bin/sh")` 返回 ENOEXEC。

另外 `verify-image.sh` 默认断言首页 200，这台设备 `/` 是 401（认证正确行为），
所以镜像改用带凭据的手工复验，见上表。

## 没做到的 / 未验证

- **没上真机。** qemu-user 跑厂商二进制，但内核、MTD、无线驱动是模拟的。
  `stainfo` 正常路径那段 `iwpriv` 没有驱动，不产生实际效果；注入那段不受影响。
- **没找到修复版固件。** 该型号只找到 1.04，所以结论是"1.04 有漏洞"，
  **不是**"X 版本修复"。
- **公开公告仍然没取到。** NVD / cve.org / GitHub Advisory 从本机全部失败或
  为空。终于是用户给的公开 PoC 才把端点对上。编号到 bug 的映射现在有依据
  （用户提供的 PoC），但不是我自己从公告核实的。
- **没有做出能用的利用。** 返回地址可控已证明，但精确 `$ra` 偏移没测（只测了
  ≤800 不崩 / ≥1000 崩的阈值），也没有选返回目标、没处理编码里的坏字节。
  **"证明可控的崩溃"不等于 shell。**
- **只测了 `pppUserName`。** PoC 里另外 11 个字段没有逐个变化。
- **只深查了三个 handler**（溢出这一个 + 两个注入）。`webs` 有 92 个
  `form*`、93 个调用 `system`/`popen` 的函数，扫描结果在
  `report/sink-sweep.txt`，没有逐个构造请求。
- **`stainfo` 执行完会把 daemon 带崩**（不回复就断开）。命令先执行、文件先
  写入，一次性够用，但没有做稳定复用。
- **`mp` 是否曾可达未验证。** 只能确定这个 build 里被白名单挡在分发之前。

## 环境注意

- 访问宿主机映射端口必须 `--noproxy '*'`（本机有全局代理）。
- `-P` 随机端口在本机这次没连上，改用显式 `-p 127.0.0.1:PORT:80` 验证。
- 模式 A（`--privileged`）会注册内核全局 binfmt 条目，`docker stop` 时撤销。
  用 `docker rm -f` 则来不及，手动清：
  `echo -1 > /proc/sys/fs/binfmt_misc/qemu-mipsel`

## 目录

```
README.md                            怎么起、怎么验、边界
DELIVERY.md                          本文件
poc-injection-NO-CVE.py                               复现脚本，末行 REPRO_VERDICT
report/CVE-2026-19959.md             二进制分析 + 地址 + 认证结论
report/sink-sweep.txt                system/popen 调用点扫描结果
evidence/injection-stainfo-formAccept.pcap                271 包，明文 payload，含认证对照
evidence/injection-stainfo-formAccept.pcap.sha256
evidence/transcript.txt              两轮 PoC 全量输出
evidence/strace-execve.txt           execve 证据（stainfo/formAccept 有，mp 无）
docker/Dockerfile                    两阶段 qemu-user 仿真镜像
docker/entrypoint.sh                 假 flash + etc.tmp + binfmt + supervisor
docker/EXTRACT.md                    解包记录 + 关键地址 + 四个环境要求
docker/manual-probe.sh               定位阶段用的手工探测脚本
docker/rootfs/                       厂商 SquashFS 解包树（未改动）
docker/EW7478APC_1.04.zip            官方固件原包
yixuan-edimax-ew7478apc-104.tar       镜像
yixuan-edimax-ew7478apc-104.tar.sha256
```

---

## 另外 13 条 CVE

全部指向同一固件 EW-7478APC 1.04。官方记录从 `CVEProject/cvelistV5` 拉取，
原文存 `cve-records/`。完整分析、每条 handler 的前置字段（gate）、三轮返工的
教训见 `report/CVE-2026-suite.md`、`report/gates.md`、`report/methodology.md`。

**最终：13 条里 11 条实测复现，2 条未复现。**

| CVE | 端点 | 参数 | 实测 |
|---|---|---|---|
| CVE-2026-19963 | `/goform/stainfo` | `interface` | **root RCE** |
| CVE-2026-13560 | `/goform/formAccept` | `submit-url` | **root RCE** |
| CVE-2026-19962 | `/goform/setWAN` | `pppUserName` | **root RCE** |
| CVE-2026-19960 | `/goform/formWlbasic` | `rootAPmac` | **root RCE** |
| CVE-2026-13561 | `/goform/formiNICbasic` | `rootAPmac` | **root RCE** |
| CVE-2026-13563 | `/goform/formL2TPSetup` | `L2TPUserName` | 栈溢出，daemon 死 |
| CVE-2026-19961 | `/goform/formWlSiteSurvey` | `selSSID` | 栈溢出，daemon 死 |
| CVE-2026-13562 | `/goform/formiNICSiteSurvey` | `selSSID` | 栈溢出，daemon 死 |
| CVE-2026-13564 | `/goform/formPPPoESetup` | `pppUserName` | 栈溢出，daemon 死 |
| CVE-2026-13582 | `/goform/formUSBAccount` | `UserName` | 栈溢出，daemon 死 |
| CVE-2026-13583 | `/goform/formUSBFolder` | `ShareName` | 栈溢出，daemon 死 |
| CVE-2026-13581 | `/goform/formStaDrvSetup` | `rootAPmac` | **未复现** |
| CVE-2026-13580 | `/goform/formQoS` | `selSSID` | **未复现** |

以 `evidence/CVE-2026-suite-transcript.txt` 里的 `REPRO_VERDICT` 为准，上表是摘要。

### 我前两轮错在哪（这一节比结论更重要）

第一轮 4/13，第二轮 7/13，第三轮 11/13。差异**不是 payload 变好了**，而是把
"猜哪些请求字段能进到漏洞点"换成了"从反汇编里读它到底判断哪些字段"。五个具体错误：

1. **共享容器会带着上一条的污染测下一条。** `apmib_set` 会把 payload 写回
   `/dev/mtdblock3`，一条溢出跑完 flash 与厂商 `config.bin` 差 303 字节，
   下一条于是报 `daemon was already down`——看着像否定结果，其实是上一条的残骸。
   现在每条 CVE 一个全新容器。
2. **缺前置字段 = 假阴性。** 三个 `rootAPmac` handler 都先判断 `doConnectTest`
   （`0x4579bc beqz r2, 0x457b98`），空就 200 返回、根本不碰 `rootAPmac`。
   只发 CVE 给的参数，与"固件已修复"在状态码上无法区分。
3. **`system()` 被调用 ≠ 参数进了 `system()`。** `formiNICbasic` 每个请求都执行
   `echo 1 > /tmp/show_reboot_info`，那是常量。只看 execve 会误判命中。
4. **能用的 shell 元字符不是想当然的那个。** 汇点是 `echo '%s'`，值被单引号包住；
   `1;hostname>/tmp/x;` 会在 `;` 处被截断（`0x457880 sb zero,(r5)`），
   `1';...;'` 会变成未闭合引号。只有 ``'`hostname>/tmp/x`'`` 能打。
5. **"GOT 在 `.bss` 里所以静态分析不可能"是错的。** 槽值确实在 EOF 之后，但
   这个 ELF **没有重定位表**，`.got` 在文件里已是成品；gp 是
   `lui+addiu+函数自身地址`；每个 libc 调用都过 `.MIPS.stubs` 的
   `addiu t8,zero,<dynsym 序号>`。`docker/sink-scan.py`、`docker/handler-map.py`
   据此还原出全部调用点和参数名。

### 两条未复现的具体原因（不是"没有漏洞"）

**CVE-2026-13581 / formStaDrvSetup**：`rootAPmac` 确实被读（`0x491828`），也有
`sprintf("echo '%s' > /tmp/apcli0_rootMAC")` + `system()`，但 `sprintf` 取的是
`a2 = s2`——一个固定哨兵值，不是请求值（`0x4918f8 move a2,s2`）。handler 拿它
探测链路，再把结果写进配置。**记录里的参数在这个 build 上不进 `system()`。**
是"参数不对"，不是"不存在"。

**CVE-2026-13580 / formQoS**：`0x49ccd8` 读了 34 个参数，**没有 `selSSID`**
（那个名字属于 site-survey 两个 handler）。它的 `strcpy` 只拷常量或 `apmib_get`
结果，没有 `system`/`popen` 拿到请求值。

### 另有一个"超时不等于没命中"的坑

`formUSBAccount` / `formUSBFolder` **不会回应它崩掉的那个请求**，客户端看到的是
超时（status 0）而不是 200。要求 safe 请求必须返回 200/302 的判定，会在尝试
崩溃长度之前就把这一行跳过，报成 "threshold not observed"。现在改成判断
"safe 请求之后 daemon 还活着"。

### 抓包证据的一个坑（本轮踩到并修好）

`run-capture.sh` 最初用"pcap 文件非空"判断 dumpcap 已就绪。这是错的：
dumpcap 打开文件就写 360 字节 pcapng 头，此时网卡可能还没开始抓，一次很快
的请求会整个落在窗口之前，文件"非空"但 **0 个包**。本轮因此产生了 3 个空
抓包（13560、13580、19963），已按包数审计、隔离并重抓。

现在两个约束：等 dumpcap 自己的 `Capturing on` 行；按 `capinfos -c` 的**包数**
而不是文件大小判定有效。13 个 pcap 全部 32–108 包，`sha256sum -c` 全 OK。

### 逐个 CVE 的产物

```
cve-suite.py                          13 条，每条一个结论
run-capture.sh                        每条一个全新容器 + 一个 pcap
recapture.sh                          重抓指定 CVE（空包时用）
summarize.py                          把 transcript 汇总成一条结论
run-suite.sh                          同上，不抓包
trace-one.py                          结论为负时逐长度追一遍
docker/sink-scan.py                   把 handler 里每个调用解析成符号
docker/handler-map.py                 导出真实参数名 + 拷贝源
docker/mklab.sh                       单实例 strace 取证
docker/port-after-overflow.sh         溢出是否会改 web 端口（A/B，结论：不会）
cve-records/CVE-2026-*.json           13 份官方记录原文
evidence/CVE-2026-<id>.pcap           每条复现的单独抓包 + .sha256
evidence/CVE-2026-suite-transcript.txt 全量输出
report/gates.md                       每个 handler 到底判断哪些字段
report/methodology.md                 三轮返工的完整教训
```
