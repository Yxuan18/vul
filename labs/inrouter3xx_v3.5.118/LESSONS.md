# InRouter3XX V3.5.118 —— 本项目的踩坑记录

**通用的固件仿真方法论不在本文档**，见全局
`~/.claude/references/firmware-emulation-lab.md`（路线选择、SquashFS 符号链接、
就绪探测、guest 网络、syslog、检查清单等）。

本文只记**这个固件特有**、下一个项目不一定适用的结论。所有论断都能用
`./tools/check_assumptions.sh` 复跑（15 项）。

---

## 一、固件分解的确定结论

| 项 | 值 |
|---|---|
| 镜像 | 12,755,468 B，sha256 `3b3f68f2…24e0` |
| `0x30000` | uImage，Linux 3.10.14，lzma，load `0x80000000`，entry `0x80458B40` |
| uImage header CRC | `0x507D8FBD`（重算相等） |
| uImage data CRC | `0x8D486749`（重算相等） |
| `0x230000` | SquashFS 4.0，xz，`bytes_used=10459862` 与切出长度相等 |
| SoC | MT7628（`mt7628_phy_init` 等，无 machine model） |
| 用户态 | `ELF 32-bit LSB MIPS32 rel2`，uClibc 0.9.33.2 |

前 `0x30000` 字节的 JBOOT/SCH2/STAG 命中是 binwalk 对 U-Boot 环境块的误判，
不是真镜像头。有效切口只有上面两个。

## 二、这个固件的 qemu-user 死因

```
ipc(23,...) = 0                      shmget 成功
ipc(21,...) = -1 errno=13 (EACCES)   shmat 被拒
--- SIGSEGV si_addr=0xffffffff ---   libnvram 没检查返回值
```

`libnvram.so` 把整个配置放在 SysV 共享内存段。这是本项目必须走全系统的原因。

## 三、httpd 的形态

- `chdir("/www")`，JSP 由内嵌解释器 `_eval` 解析（不是外部 CGI 进程）
- 配置**全部来自 nvram**，没有配置文件（`/etc/httpd.conf` 不存在）
- 启动：`chdir → SockInit → openlog("httpd") → nvram_init/lock/open → _eval → bind/listen`
- `g_cgi_table` 编进了 40 个 CGI 名字，但**根文件系统里一个 `.cgi` 文件都没有**
  ——它们在可写分区，固件包只带只读分区。所以 CGI 路径 401/404 是如实反映，
  不是仿真失败
- 认证：`web_auth_pam` → `pam_start/pam_authenticate/pam_acct_mgmt/pam_authorize`，
  `pam.conf` 只挂 `pam_unix`（含固件自定义的 `author` 类型）

## 四、登录失败的真正原因（曾误判两次）

**症状**：`GET /check_auth.jsp?_ajax=1&_username=adm&_passwd=123456` 返回 200，
body 是裸 `FAILED`，控制台无任何提示。

**误判 1**：以为入口是 POST `/getinfo.cgi`。
实际入口在 `www/login.jsp:339`：`creatAjaxReq("check_auth.jsp?_ajax=1&_username=…")`。
页面上的 `<form action='/'>` 是装饰，按钮走 `onOk()` 发 GET。

**误判 2**：以为 `libcrypt` 不支持 `$6$`，把 hash 换成 `$1$`。**错的**：

```sh
$ readlink -f extract/rootfs/lib/libcrypt.so.1
/libcrypt.so.1.1.0          # libxcrypt，256204 B，支持 $6$
```

我先前查的是 `libcrypt-0.9.33.2.so`（uClibc 老库，11012 B），链接并不指向它。

**真正原因**：接到 syslogd 之后一条命令就看到：

```
pam_unix(http:account): expired password for user adm (root enforced)
error: You are required to change your password immediately (administrator enforced)
```

shadow 的 `lastchg`（第 3 字段）写成了 `0`。改成今天的日数（2026-12 是 `20797`）。

**对照**：`$1$` 的 hash 现在能用，但 `$6$` 本来也能用。选 `$1$` 只是保守，
不是必需。

## 五、boot shim 里哪些步骤是必须的

按顺序，每一步删掉都会坏：

| 步骤 | 删掉的后果 |
|---|---|
| `mount -t tmpfs tmpfs /var` **在**建 `/etc` 之前 | `/etc` 指向 `var/etc`，挂载顺序错会遮蔽 |
| `cp -a /usr/etc/. /var/etc/` | 没 passwd/shadow/pam.conf，登录全失败 |
| 写 `/var/etc/{passwd,shadow,group}` | PAM 无账号库 |
| `ip link/addr/route` 配 eth0 | `Slirp: Failed to send packet` + 请求静默超时 |
| `syslogd -O - -n &` | 认证失败无任何提示，只能看到裸 `FAILED` |
| `mkdir -p /nvram` + 拷 `nvram.txt` | httpd 读不到配置 |
| `httpd -d -p 80 &` + `wait` | 前台跑则 shim 无法报状态；不 wait 则 PID 1 退出 panic |

## 六、状态变更接口曾经全部失效，根因是 nvram 段是空的（已解决）

早期现象：`/apply.cgi` 一律回
`the user adm does not have permission to modify the configuration`，
`/upload.cgi` 回 `does not have permission to upload files`，
严重时 `/apply.cgi` 把 QEMU 打崩（`exit=139`）。

**根因只有一个：libnvram 的 shm 段里没有任何配置。**
`nvram_get("adm_user")` 返回空，权限判断自然不过；键全缺也会走进
未初始化分支，这才是那个 SIGSEGV 的来源。

定位过程里踩了三个坑，值得记下来：

1. **把 busybox 的 `nvram` 当成厂商 CLI。** `$BB nvram` 走 applet
   dispatcher，得到 `nvram: applet not found`，我一度以为 CLI 不可用。
   真正的二进制是 `/usr/sbin/nvram`（7128 B，`NEEDED libnvram.so`）。
2. **以为事故是 checksum 不匹配。** 文件尾是 `#END-CONFIG CHKSUM:0`，
   像校验失败。反汇编 `nvram_file_verify` 才看到它只 `strncmp` 这个前缀
   当终止标记，**根本不校验数值**。
3. **以为是 ASLR。** `get` 会 SIGSEGV，两次崩溃地址不同。关掉
   `randomize_va_space` 后崩溃确实消失——但值仍然为空，是**两个独立问题**。

决定性判别是 set-then-get：

```
/usr/sbin/nvram set probe_key=PROBE   → 另一个进程 get 得到 PROBE
/usr/sbin/nvram get tm_tz             → nvram tm_tz not found!（文件里有）
```

shm 通、单键不通用 → 只有"文件→段"那一步没发生。库的所有失败串
（`failed to read nvram file`、`invalid nvram format`、`Load %s fail`）
一条都不出现，说明加载路径**没被执行**，而不是执行失败。

**处置**：启动时用 `/usr/sbin/nvram set` 把 `/usr/share/nvram.txt` 逐条
灌进段里（772 条，全成功）。这是还原设备首启读取工厂配置的状态，
不是绕过——没有账号表任何请求都过不了授权。此后 `/apply.cgi` 全程正常，
`adm_users` 也不用再手填。

通用方法论见全局参考文档「七之二」节。

## 六之二、`_service` 没有消费者，是环境缺件

HTTP 里 `_service=portal-restart` 走完后，控制台只有：

```
set_service_action: portal-restart
set_service_buffer: portal-restart,portal-restart
nvram: _action_service = portal-restart
```

而 `/tmp/service-action` **从未被创建**——libnvram 里那条路径在本固件
走不到，真正的交接点是 nvram 键 `_action_service`。

读这个键的只有 `systools` 和 `libnvram` 自己，而没有东西拉起
`systools`：`rcS` 全文不提它，`/usr/etc/init.d` 为空。所以真机上的
常驻监督进程在本镜像里根本不存在。

`poc/service-guard.sh` 是这个缺失消费者的替身。它按字面名读一个键、
字面比较、跑一条固定命令，不解析攻击者数据。它同时代写
`/etc/chilli/config`，因为 `sysinit start_portal` 在本镜像会重跑整套
`rcS`（含 reboot），无法充当消费者。

**去掉 guard，HTTP 写入那一段依然成立，只是没人接手。**这是"补环境"
而不是"改被测程序"的分界。

## 六之三、这个 httpd 的响应码完全不可信

它对任何未知 `.txt` 路径都回 `200 text/plain` 空体：

```
/marker.txt        -> 200, text/plain, 0 bytes
/no_such_file.txt  -> 200, text/plain, 0 bytes   ← 完全相同
```

所以"文件存在"用 HTTP 判不出来。所有证据改从串口控制台取
（`docker logs`）。另注意 `docker exec` 进的是**容器**不是 **guest**，
读不到 guest 的文件，这条路一开始就是死的。

## 七、交付物

| 项 | 值 |
|---|---|
| 镜像 | `yixuan/inrouter3xx:3.5.118` |
| 镜像 ID | `sha256:2af83782354536b4e8cf990f3e1b50573946018652d13ef0b93af86a50e2fb7b` |
| tar | `dist/yixuan-inrouter3xx-3.5.118.tar`（321,802,752 B） |
| tar sha256 | `5487f5714d4be54bb09bd8d3d0f2139be238069e39b9f27e54072ee4a325ae71` |

实测结果见 `DELIVERY.md`，端点探测见 `evidence/probe.txt`，
登录验证见 `evidence/login.txt`，串口全量日志见 `evidence/serial-console.log`。

## 八、复核

```sh
./tools/check_assumptions.sh     # 15 项，全过才可信
```

覆盖：固件切点与超块一致性、MT7628 证据、libnvram 的 shmat、三个悬空链接、
busybox `cp -a` 语义、libcrypt 真实指向、shadow 的 lastchg、运行中容器行为。
