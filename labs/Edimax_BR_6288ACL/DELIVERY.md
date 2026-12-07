# 交付说明 — CVE-2026-145768 / EDIMAX BR-6288ACL 未认证 RCE

## 镜像

| 镜像 | 状态 |
|---|---|
| `yixuan/edimax-br6288acl:1.12` | 有漏洞（v1.12 是拿到的版本，未找到更新的官方固件） |

单容器：固件原生 `bin/webs`（Boa 0.94.14rc21，MIPS-I **大端**）由 qemu-user
执行，`system()` 子进程走固件自己的 MIPS `/bin/sh`。`bin/webs` 与官方包
逐字节一致，没有改过一行。

## tar 包 + 校验

```bash
sha256sum -c yixuan-edimax-br6288acl-112.tar.sha256
docker load -i yixuan-edimax-br6288acl-112.tar
```

| tar | 大小 | sha256 |
|---|---|---|
| `yixuan-edimax-br6288acl-112.tar` | 185 MB | `b4cc519bb0b67decd7afda2a1d88ffa19a6199c1f01256a60743b8b0540645aa` |

校验通过后 `docker rmi` 再 `docker load` 回环验证，然后从 load 出来的镜像
重跑 PoC，PASS。不是"构建成功即交付"。

## 验证记录（实测）

| 项 | 结果 |
|---|---|
| `docker logs` 就绪行 | `webs listening on :80 (2s, mode native)` |
| `GET /` | 302 → `/index1.asp` → 200，`Server: Boa/0.94.14rc21` |
| `GET /file/set.css` | 200 |
| `poc --expect vulnerable`（load 出来的镜像） | 5 行全 OK，退出码 **0** |
| 反向 `--expect fixed` 打漏洞版 | **2 行 MISMATCH**，退出码 **1** |
| 注入结果读回 | `uid=0(root) gid=0(root)` |
| 抓包 | 62 帧；frame 26 良性对照 / **frame 40 payload 明文** / frame 54 无认证对照 |

## 关键实测结论

### 1. `action` 必须是 `vpn`，这是最容易踩的坑

处理函数按 `action` 做 `strcmp` 链分发，`tftpsIP` **只在
`strcmp(action,"vpn")==0` 的分支里被读取**（`0x00450bf4` strcmp，
`0x00450bfc` `bnez v0, 0x451810` 不跳才进 tftp 块）。

设备自己的 `auto_upgrade.asp` 表单发的是 `action=download_FW`——那条路走
`getfw.sh` 然后 `/bin/reboot.sh 30 &`，**根本到不了 sink**。

我一开始按表单填 `download_FW`，没有回显、服务还被重启脚本打挂，
差点判定"不能复现"。重读反汇编后才改对。**照抄 ASP 页面里的参数值的人
会得出同样错误的结论。**

### 2. 判定不能只看状态码

| 行 | 作用 |
|---|---|
| 良性 `tftpsIP=127.0.0.1` → 200 | 证明"返 200"本身不是漏洞 |
| 无 `Authorization` 头 → 200 | 证明 pre-auth，不是"我们有凭据" |
| **读回 `uid=0`** | **唯一能区分"执行了"和"答应了"的一行** |

状态码那一行只能证明请求进了处理函数。一个仍然分发
`formAutoFWupgrade`、但拒绝执行参数值的版本同样会通过那一行。所以
`--readback` 是可选但强烈建议的；不加时脚本会明说结论偏弱。

### 3. 命令每次请求执行两遍

代码把同一段 `sprintf`+`system` 重复了一次，第二次用 `md5file` 当第一个
参数。注入的命令会跑两次，写文件类的 payload 要写成幂等的。

### 4. 23 秒是固件的行为，不是 PoC 的问题

处理函数先跑 `tftp -g -r <zipfile> <tftpsIP>`，没 TFTP 服务器应答时
阻塞到超时，然后才执行注入部分。三种逃逸写法都成立，`$(...)` 最快
（在 tftp 之前展开）：

| payload | 何时执行 |
|---|---|
| `127.0.0.1;id>/tmp/x;` | tftp 超时之后 |
| `127.0.0.1$(id>/tmp/x)` | tftp 之前 |
| `127.0.0.1;(id>/tmp/x)&` | 立即，后台 |

尾部那个 `;` 要留，否则模板后半段的文件名会被拼到你的命令后面当参数。

## 仿真踩的三个坑（都不是改代码，是补环境）

1. **`/dev/mtdblock0` 必须存在且头部正确。** `apmib_init()`（`0x00484fc4`）
   `lseek(0x6000)` + `read(6)`，校验 `"H601"` 和长度 `0x0c8e`。失败就
   打印 `Initialize AP MIB failed!`，之后 `apmib_get()` 返回 NULL，
   `auth_authorize`（`0x00404ff0`）直接解引用 → **每个请求处理完 webs 就
   SIGSEGV**。症状是"发一个请求服务器就死"，看起来极像 PoC 写错了。
   解决：放 4 MiB 普通文件，把厂商 `etc/config.bin` 写到偏移 24576。
2. **binfmt_misc 的解释器路径在 chroot 内解析。** 注册了
   `/usr/local/bin/qemu-mips-static` 之后，`/fw/usr/local/bin/` 里也得有
   同一份，否则 `system()` 的子进程 `execve("/bin/sh")` 返回 ENOEXEC，
   现象是 `Illegal instruction (core dumped)`，看着像注入没生效。
3. **`/tmp` 是 `-> /var` 的符号链接。** 注入写 `/tmp/pwn.txt`，
   宿主机上要从 `rootfs/var/pwn.txt` 读。

另外 `boa.conf` 里确实有 `Auth / /etc/boa/boa.passwd`，但 `/goform/*` 的
分发在鉴权之前，所以整个漏洞不需要任何凭据——这是实测的对照行，不是假设。

## 没做到的 / 未验证

- **没上真机。** qemu-user 跑的是厂商二进制，但内核、MTD、无线驱动是模拟的。
  依赖真内核的行为未测。
- **没找到修复版固件。** 该型号没找到更晚的官方发布，所以结论是
  "1.12 有漏洞"，**不是**"X 版本修复"。
- **没做内存破坏利用。** `websGetVar` 的结果（68 字节）确实流进固定栈缓冲区，
  超长值会打崩进程，但没有做返回地址控制。RCE 的结论建立在**命令注入**上，
  不需要内存破坏。
- **`zipfile` 没单独验证。** 它进同一个 `sprintf`，`tftpsIP` 已足够，
  没有分开测。
- **其余约 350 个 `/goform/*` 处理函数没审计。**
- **默认管理员口令没解出来。** `boa.passwd` 里的 MD5 crypt 哈希没匹配常见
  口令表。但不需要它：漏洞端点根本不要认证。

## 环境注意

- 访问宿主机映射端口必须 `--noproxy '*'`（本机有全局代理）。
- 模式 A（`--privileged`）会注册内核全局 binfmt 条目，`docker stop` 时撤销。
  用 `docker rm -f` 则来不及，需要手动 `echo -1 > /proc/sys/fs/binfmt_misc/qemu-mips`。
- 非特权模式也能复现（注入命令走 x86 busybox，`webs` 仍是 MIPS），
  启动日志会明确写明当前模式，降级不会静默发生。


## 另外四条 CVE（767/769/770/771）：2 条成立，2 条不成立

详细见 `report/four-more-cves.md`。

| CVE | 端点 | 参数 | 结论 |
|---|---|---|---|
| CVE-2026-145767 | `/goform/formAccept` | `submit-url` | **root RCE** |
| CVE-2026-145769 | `/goform/formWlanMP` | `e2pTxFreqOffset` | **root RCE** |
| CVE-2026-145770 | `/goform/formWlbasic` | `repeaterSSID` | 不可执行 |
| CVE-2026-145771 | `/goform/formWlbasic5G` | `repeaterSSID` | 不可执行 |

实测（`poc-edimax-4cves.py --expect 145767,145769`）：767 和 769 读回
`uid=0(root)`，770 和 771 读回为空。

### 767 的特殊之处：参数本身就是命令

`0x0044f418` 取 `submit-url`，`0x0044f43c` 直接 `system()`，**中间没有
`sprintf`**。所以没有前缀可以"逃逸"，整个值必须是一条合法命令。
`submit-url=;id>/tmp/x;` 会得到 `/bin/sh: syntax error: ";" unexpected`
——这个报错本身就证明值到了 shell，但照抄 `;` 开头的 PoC 会记成失败。

### 769：30 个参数共用一个 sink

`0x0045cc4c` 是 30 个 `%s` 的 `/bin/rftest_old.sh` 拼接，全部未转义。
只验证了 `e2pTxFreqOffset`，另外 29 个没逐个测（很可能同样成立）。

### 770/771 为什么不成立（这一条必须写清）

`repeaterSSID` 确实未经校验进了 `apmib_set(0x1be)`，值也确实进了 MIB。
但**后面没有 shell**：

- `apmib_set` 只写 RAM，不落 flash（实测请求前后 `mtdblock0` 字节相同）
- 使用它的两行是 `wlan.sh:177` / `wlan_5G.sh:76` 的
  `$SET_WLAN_PARAM ssid="$REPEATER_SSID"`
- **`$REPEATER_SSID` 在整个固件里从未被赋值**
- 唯一从 nvram 读它的是 `saveiq.sh:17` 的 ``eval `flash get REPEATER_SSID` ``，
  而 `flash get` 输出 `REPEATER_SSID='value'`，`eval` 把它当**赋值**执行，
  payload 在单引号内，不执行
- 三种加载方式（未设置 / eval 加载 / 裸 `cut` 取值）实测均不执行；
  且消费行是双引号内的词分割、没有 `eval`，`$(...)` 不会二次展开

把 770/771 报成 RCE 是错的。如果将来固件版本对存储的 SSID 加了 `eval`，
这两个参数就会变成活的——这是检查新固件时该看的地方，但该型号没有新固件。

### 环境前提

- `formWlbasic` 只在 `apMode` 为 6 或 2 时才写 `repeaterSSID`，不带这个字段
  整块被跳过，测了等于没测
- `formAccept` 执行后会把 payload 原样放进 `Location:` 头重定向

## 目录

```
README.md                            使用说明：怎么起、怎么验、边界
DELIVERY.md                          本文件
poc-cve-2026-145768.py               tftpsIP，--expect vulnerable|fixed
poc-edimax-4cves.py                  另外四条，--expect 145767,145769
report/CVE-2026-145768.md            二进制分析 + 地址 + 局限
report/four-more-cves.md             另外四条：2 成立 2 不成立
captures/CVE-2026-145768.pcap        62 帧，含 payload 明文
captures/poc-run-vulnerable.txt      PoC 输出
captures/CVE-2026-145767.pcap        32 帧：formAccept 的 POST + 对照
captures/CVE-2026-145769.pcap        22 帧：formWlanMP
captures/CVE-2026-145770.pcap        12 帧：formWlbasic（不执行）
captures/CVE-2026-145771.pcap        14 帧：formWlbasic5G（不执行）
captures/CVE-2026-145767-145771.pcap 90 帧，未拆分的原始文件
captures/captures.sha256             以上全部文件的 sha256
captures/poc-4cves-run.txt           上面那轮的 PoC 输出
docker/                              镜像定义（Dockerfile / entrypoint / EXTRACT.md）
docker/rootfs/                       固件 SquashFS 解包树（未改动）
docker/BR6288ACL_1.12.zip            官方固件原包
yixuan-edimax-br6288acl-112.tar      镜像
yixuan-edimax-br6288acl-112.tar.sha256
```
