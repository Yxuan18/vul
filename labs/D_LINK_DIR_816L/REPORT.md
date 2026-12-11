# CVE-2026-147590 复现报告

**D-Link DIR-816L SharePort `GetDirectServer` 命令注入（CWE-78）**

| | |
|---|---|
| 固件 | DIR-816L rev.B **2.06b01** |
| 包 | `DIR816L_FW206b01.zip` / `DIR816L_FW206b01.bin` |
| sha256 | zip `29e2e8735c6afae028637b30a05234748d514c56b90cd236a2e9b83cf5c338dd` |
| 二进制 | `htdocs/fileaccess.cgi`，`29132dfefa0511d04f32932eacf647513017db5a281133071b13b98c26e12838` |
| 架构 | MIPS-I **big endian**，uClibc 0.9.30.3，linuxthreads，stripped |
| 镜像 | `yixuan/dlink-dir816l:2.06b01` |

---

## 1. 漏洞本体

`GetDirectServer` 处理函数把两个**未经过滤、未加引号**的字符串拼进一个 shell 命令行。

调用链（地址均可在本版二进制上复算，见 `analysis.py`）：

| 地址 | 内容 |
|---|---|
| `0x43332c` | handler 表基址，第 30 项 `GetDirectServer` → `0x40f700` |
| `0x40f700` | `HandleGetDirectServer` 入口 |
| `0x40f8bc` | 唯一调用点 `jal 0x40c770` |
| `0x40c770` | 注入构造函数入口 |
| `0x40c788` | `lui $a1,0x42` → 格式串基址 |
| `0x40c7b0` | `jalr sprintf` |
| `0x40c7c8` | `jalr system` |
| `0x420cfc` | 格式串 |

格式串（`python3 analysis.py cstr 0x420cfc`）：

```
xmldbc -P /etc/scripts/wfa_igd_handle.php -V MODE=DS_IPT -V C_IP=%s
       -V E_PORT=%d -V SSL=%d -V IGD_PORT=%d -V S_ID=%s &
```

栈上缓冲区从 `sp+0x28` 开始、帧长 `0x430`，即 0x408 字节，`sprintf` 无长度上限。

### 两个 `%s` 的来源，以及哪个才是真正的注入点

| 占位符 | 来源 | 可注入？ |
|---|---|---|
| `C_IP` | 查询参数 `clientip` | **否** |
| `S_ID` | `HTTP_COOKIE` 里 `uid=` 的值（WebAccess 会话 id） | **是** |

**`clientip` 不可注入，这一点与本报告早期版本的说法相反，已实测证伪。**
参数解析器在 `0x40b6c0` 调 `inet_pton(AF_INET, clientip, ...)`，返回值不等于 1
就走到 `0x40b71c` 返回 `errno = -0x16`，最终响应 `{"status":"fail","errno":5001}`。
实测：

```
clientip=203.0.113.9;id   -> {"status":"fail","errno":5001}
clientip=1.2.3.4`id`      -> {"status":"fail","errno":5001}
```

只有合法点分四段地址才会走到 sink。

**`S_ID` 可注入。** 参数对象由 `0x407010` 分配（`malloc(0x1024)`），其 `0x1c`
字段指向对象内 `+0x24` 处的 0x1000 字节缓冲区；`0x403484` 加载的字符串
`0x41fd20` 就是 `"HTTP_COOKIE"`，其值（`uid=` 之后的部分）被拷进该缓冲区。
`0x40f87c` 取出这个指针后传给 `0x40c770`，在 `0x40c770` 里：

| 格式占位符 | 取自 | 实参寄存器 |
|---|---|---|
| `C_IP` | `*(p+0)`，指向 `clientip` 字符串 | `$a2` |
| `E_PORT` | `*(p+0x24)` | `$a3` |
| `SSL` | `*(p+0x28)` | `$t0` |
| `IGD_PORT` | `*(p+0x2c)` | `$v1` |
| `S_ID` | `p+4`，即上面那个内联缓冲区 | 栈上 `0x18($sp)` |

会话校验只比对**记录内容是否与 uid 完全相等**（`0x419db8` 读 0xe8 字节记录，
偏移 8 起是 uid），不限制字符集——因此 uid 里能出现的元字符会原样落到
`system()` 的命令行上。

### 环境限制，决定了 payload 只能长成一种样子

1. 固件的 `/bin/sh` 是 **BusyBox v1.14.1 ash，不实现 `$(command)`**。
   `$(...)` 原文直通，不会执行（实测：`echo "x=[$(echo A)]"` 打印 `x=[echo A)]`）。
2. **反引号单个可以通过 cookie 解析，出现两次就不行**——实测
   `` uid=A1abc`def `` 返回 `status:ok`，而 `` uid=A1abc`de`f `` 返回
   `errno 5003`。命令替换至少要两个反引号，所以**命令替换这条路在交付层就被
   掐断了**，根本到不了 sink。
3. **字面空格会终止 cookie 值**；`;` 同样让 cookie 解析失败（5003）。
   payload 因此用 `${IFS}` 代替空格，用 `&` 代替 `;`。

三条合起来只剩一个形态：**用 `&` 直接接一条新命令，用 `${IFS}` 提供空格**。
`& $ { } > |` 都能通过 cookie 解析到达 `system()`。

实测可用的最小 payload（`uid=` 的值）：

```
A1x&echo${IFS}[MARKSTART]CVE2026147590PWNED[MARKEND]
```

## 2. 为什么不用 qemu-user 搭

常规做法（`qemu-mips-static` + 解包 SquashFS + 直接跑 CGI）在这一版**走不通**，
原因不在 rootfs，在模拟器。

CGI 能跑起来，会话、参数、派发都打通了，然后死在 handler 里。`-strace`：

```
clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_SYSVSEM,
      child_stack=0x0044c2f0, parent_tidptr=0x00040f00,
      tls=0x2b2e3400, child_tidptr=0x2b3624e0) = -1 errno=22 (Invalid argument)
```

这是 uClibc 0.9.30.3 的 linuxthreads `pthread_create`：不带 `CLONE_THREAD` 的裸
`CLONE_VM` clone。**qemu-user 拒绝这个组合**。

`docker/probe-user-clone.c` 把这条边界钉死（qemu 7.2 与 10.0 一致）：

```
linuxthreads: VM|FS|FILES|SIGHAND|SYSVSEM    REJECTED errno=22
same + CLONE_THREAD (modern glibc)           accepted
```

线程起不来 → handler 提前返回 `{"status":"fail","errno":5001}` →
`system()` 从未执行。给 `xmldb` 装记录桩，桩文件始终为空，证实这一点。

## 3. 改用真内核

QEMU malta 板 + 主线 big-endian MIPS 内核（TCG，不需要 KVM），固件 SquashFS 树作
initrd，跑固件自带的 `/sbin/httpd`。

**两个必须做对的点，都做错过一次：**

1. **字节序。** `malta_defconfig` 默认小端。固件是大端 MIPS-I，小端内核会让每个
   二进制 `exec` 失败。必须 `CONFIG_CPU_BIG_ENDIAN=y`。
2. **端口不能撞。** guest 的 httpd 绑 :80，QEMU user 网络在 host 侧再听 :80 会
   和它冲突。QEMU 听容器内 :8000，转发到 guest :80，`docker -p` 映射到 8000。

httpd 配置照固件自己的 `/etc/services/HTTP/httpcfg.php` 抄：

```
Alias /dws              -> Location /htdocs/fileaccess.cgi
PathInfo On
External { /htdocs/fileaccess.cgi { * } }
```

只有 `Family/Address/Port` 三行不是它给的（那三行来自设备 daemon 的运行时状态）。
`Family` 写 `inet`，不是数字——这版 httpd 只认关键字。

## 4. 证据通道

`system()` 是 `fork` + `/bin/sh -c "<命令>"`，注入的命令因此是 **CGI 的子进程，
继承 CGI 的 stdout**。而 CGI 的 stdout 就是那条 HTTP 连接的 socket。所以注入
命令自己的输出，直接出现在**同一次请求的响应体里**：

```
{"status":"ok", "errno":5002, "serverip":"10.0.2.15", "port":"1313162331"}
[MARKSTART]CVE2026147590PWNED[MARKEND]
```

这种取证方式的好处是**归因由构造本身保证**：良性请求的响应体里根本不出现这个
标记，不需要读 guest 文件系统，也不需要借助串口。

早期版本试过的三条通道，都被实测否掉了：

| 通道 | 结果 |
|---|---|
| 串口 `docker logs` | 固件自己的 `wfa_igd_handle.php` 的 `SEND_IGD` 分支也在上面打印 `upnpc` 的 usage 文本，标记混在里面无法归因 |
| 写 `/tmp/sinkproof` + CGI 包装脚本回读 | 命令串以 `&` 结尾，注入的写文件命令是后台 job，CGI 退出时被杀；实测 `/tmp` 里只留下一个 0 字节的 `A1x` |
| 包装脚本回读 | 同上，加上"读完即删"的对冲逻辑反而引入了跨请求串扰 |

前两条的失败还引出一个必须记录的坑：**从宿主用 `curl -H "Cookie: uid=..."` 发
payload 时，`$`、`&`、反引号会先被宿主 shell 展开**。曾经因为这一点把一次成功的
注入读成了失败。`tools/probe_sink.py` 因此用 Python 发请求，payload 不经过任何
shell。

镜像里仍然保留 `/usr/sbin/xmldbc` 记录桩（打印 pid/argv 到 `/dev/console`），
用来观察 shell 实际收到的 argv——`S_ID=A1x` 在 `&` 处被截断正是"shell 做了词法
切分"的旁证。它不参与 PASS/FAIL 判定。

## 5. 断言

| kind | 断言 | 为什么需要 |
|---|---|---|
| control | 良性请求到达 handler | 证明管道通 |
| control | 良性 uid 的响应体里没有标记 | 证明标记不是无条件出现的 |
| negative | `clientip=203.0.113.9;id` 被 `inet_pton` 拒绝（5001） | 证伪 `clientip` 是注入点 |
| negative | `clientip=1.2.3.4\`id\`` 同样被拒绝 | 同上，换元字符 |
| exploit | cookie uid 触发新命令执行 | 核心结论 |
| exploit | 标记带 `[MARKSTART]…[MARKEND]` 包裹 | 证明它是被注入命令自己打印的，不是回显 |
| exploit | 同一 sink 上反引号替换也成立 | 证明是通用 shell 直达，不是单一操作符 |
| evidence | 响应体仍带 handler 自己的 JSON | 证明注入没有替换掉正常流程 |

判定：`REPRO_VERDICT: PASS` / `FAIL`。guest 跑在 TCG 下较慢，每个用例重试
若干次再下结论。

## 6. 不声称 / 未验证

- **不是认证绕过。** 公告的前提是"已认证的 WebAccess 用户"。镜像里那条 0xe8
  字节会话记录是构造好的（`docker/mkrootfs.sh` 的 SESSION 段），与真实登录留下的
  结构相同，但**没有跑过真实登录流程**。攻击面是认证之后。会话记录必须与
  cookie 里的 uid 逐字相等才能通过校验，这一点是实测的（未预置的 uid 一律 5003）。
- **会话槽位必须连续。** 查找是按 `sprintf("%s/webfa%d", "/var/session", n)` 递增
  试开（`0x419c38` 处加载 `"%s/webfa%d"`、`"/var/session"`），遇到第一个不存在的
  编号就停。调试时列表里留了空洞，后面的槽位就整体查不到——症状是 5003，
  和"payload 被 cookie 解析拒绝"完全一样。镜像里现在只放 PoC 需要的 9 条，
  编号 1 到 9 连续。
- **`xmldb` 是桩。** `system()` 起来的 `/usr/sbin/xmldbc` 在镜像里被换成记录
  脚本。注入是否成立与 xmldb 的实现无关——`system()` 交给 `/bin/sh` 的字节才是
  本漏洞的对象——但"设备真的改了什么 IGD 端口映射"这一层没有验证。
- **`iptables` 的副作用没有验证。** 固件自带 `/usr/sbin/iptables`（→ `iptables-multi`），
  但镜像用的内核是否带 `nat` 表、`wfa_igd_handle.php` 里那几条
  `iptables -t nat -A ...` 是否真的改了规则，**没有检查**。注入结论不依赖它——
  `system()` 交给 `/bin/sh` 的字节才是本漏洞的对象——但"端口映射真的被改了"
  这一层本报告不声称。
- **硬件没建模。** Realtek RTL8xxx 的交换/WLAN 部分不存在。注入路径不经过它。
- **没跑真机。**
- **没测修复版本。** 手上只有 2.06b01 一份固件，没有更高版本对照，因此没有
  `PAPER-FIX-CONFIRMED` 对照组。
- **公告把注入点写成 `clientip` 的说法在本版不成立**，见第 1 节。本报告只声称
  实测到的东西：`S_ID` 可注入。

## 7. 交付物

| 文件 | sha256 |
|---|---|
| `dist/yixuan-dlink-dir816l-2.06b01.tar`（310 554 112 B） | `37d28077781781ba8ab5e34c62b7eaa1f48345c925669bab09e54a45ff669c90` |
| `evidence/CVE-2026-147590.pcap`（16 156 B） | `38bbc322b824012e2c0f8ae3cf0307cd7e7af075aef9bb00b2e96c2f5e564892` |

镜像 `yixuan/dlink-dir816l:2.06b01`，ID `sha256:10ccca888c21…`。

验证方式（都实际跑过）：

```
docker load -i dist/yixuan-dlink-dir816l-2.06b01.tar
docker run -d --name dir816l -p 127.0.0.1:18080:8000 yixuan/dlink-dir816l:2.06b01
python3 poc.py            # REPRO_VERDICT: PASS
```

`docker/export-image.sh` 会做 `sha256sum -c` 和"重新 load 后镜像 ID 不变"两步校验；
本次两项均通过。

### pcap 里的对应关系

抓包 9 个请求 / 9 个响应，用 `tshark` 解码 `http.file_data`：

| 帧 | 响应体 | 对应用例 |
|---|---|---|
| 10 | `{"status":"ok", ... "port":"8080"}` | 良性 control |
| 20, 30 | `{"status":"fail","errno":5001}` | `clientip` 两条例例 |
| **50** | **`[MARKSTART]CVE2026147590PWNED[MARKEND]…`** | **注入成功** |
| 62–98 | `{"status":"fail","errno":5003}` | 命令替换投递失败 |
| 112 | `{"status":"ok", ... "port":"8080"}` | 收尾，正常流程未被破坏 |

第 50 帧是唯一带标记的响应，且标记就在响应体最前面——注入命令的输出和 handler
自己的 JSON 走了同一条 stdout。
