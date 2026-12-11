# 交付：InRouter3XX V3.5.118 固件仿真环境

| 项 | 值 |
|---|---|
| 镜像 | `yixuan/inrouter3xx:3.5.118` |
| 镜像 ID | `sha256:2af83782354536b4e8cf990f3e1b50573946018652d13ef0b93af86a50e2fb7b` |
| 包 | `dist/yixuan-inrouter3xx-3.5.118.tar`（321,802,752 B） |
| 包 sha256 | `5487f5714d4be54bb09bd8d3d0f2139be238069e39b9f27e54072ee4a325ae71` |
| 固件 | `InRouter3XX-V3.5.118.bin`（12,755,468 B，sha256 `3b3f68f249382d1dc46334de22192601c35458b13d19af221eae95e528b8240e`） |
| 访问 | `127.0.0.1:<映射端口>`，必须 `--noproxy '*'` |

## 一分钟上手

```sh
docker load -i yixuan-inrouter3xx-3.5.118.tar

docker run -itd -P --name inrouter3xx yixuan/inrouter3xx:3.5.118
PORT=$(docker port inrouter3xx 8000/tcp | sed 's/.*://')

# 就绪：必须是真实 HTTP 200，不能只看 TCP 握手（见"坑"一节）
python3 tools/wait_http.py 127.0.0.1 "$PORT" /login.jsp 300

# 端点
python3 tools/probe.py 127.0.0.1 "$PORT"

# 登录（adm / 123456）
python3 tools/login_test.py 127.0.0.1 "$PORT"
```

## 实测结果

`evidence/probe.txt`（未认证）：

```
/favicon.ico                       302   Location: login.jsp
/js/menu.jsx                       302   Location: login.jsp
/css/inhand.css                    302   Location: login.jsp
/lang_pack/English.res             302   Location: login.jsp
/products/inhand/networks.drv      302   Location: login.jsp
/login.jsp                         200   8745 B
/index.jsp                         302   Location: login.jsp
/init.jsp                          302   Location: login.jsp
/about.jsp                         302   Location: login.jsp
/getinfo.cgi                       401
/nonexistent-xyz                   302   Location: login.jsp
```

`evidence/login.txt`（真实登录流程）：

```
anonymous:      GET /js/menu.jsx          -> 302
submit:         GET /check_auth.jsp?...   -> 200, body=OK
                cookie: web_session=234d15ec
authenticated:  GET /js/menu.jsx          -> 200, 18465 B
                GET /index.jsp            -> 200, 11045 B
REPRO_VERDICT: PASS (authenticated surface reached)
```

guest 侧 syslog 独立佐证：

```
httpd[91]: Web auth succeeded for adm from 172.17.0.1
httpd[91]: adm login from 172.17.0.1
```

`/nonexistent-xyz` 返回 302 而不是 200，这一行是**对照**：说明"能访问"不是通配放行的
假象，是认证门真的在起作用。

## 跑的是什么

固件自己的 `/usr/sbin/httpd`，从 SquashFS 里带出来的整套 `/www`（JSP + JSX + 语言包），
`libnvram.so` 管配置，PAM 管认证。内核换成主线 Linux 5.10.199 小端 MIPS。

**换内核的原因**：厂商内核是 MT7628 的，主线和 QEMU 都没有那块板子的 machine model，
启动不了。qemu-user 也不行——`libnvram` 的 SysV 共享内存被模拟器拒绝（`shmat` 返回
EACCES），httpd 起来就 SIGSEGV。这两条都是实测结论，细节见 `README.md` / `ANALYSIS.md`。

## 已知限制（重要）

### 1. 状态变更类 CGI —— 曾经全部失效，已解决

早先 `/apply.cgi`、`/upload.cgi` 一律回 "does not have permission"，
严重时把 QEMU 打崩（exit 139）。**根因已定位并修掉**：libnvram 的 shm
段里是空的，`nvram_get("adm_user")` 拿不到值，权限判断自然不过，缺键
也会走进未初始化分支。

现在镜像启动时会用 `/usr/sbin/nvram set` 把 `/usr/share/nvram.txt` 的
772 条工厂配置逐条灌进段里（等价于设备首启读取工厂分区），
`/apply.cgi` 因此全程可用，`adm_users` 也不用手填了。

细节与三次误判见 `LESSONS.md` 第六节。

### 2. 无 WLAN / 蜂窝 / flash 分区

MT7628 的交换芯片和 WLAN 驱动没加载（`wl0_*` 配置读得到但生不了效）；
jffs2 分区 `/nvram`、`/app` 是普通目录；硬件看门狗 `/dev/misc/wdt` 不存在；
蜂窝模组（`/dev/ttyS2`、QMI、AT 通道）不连。

### 3. 认证账号是补的

固件包的 `/usr/etc/passwd` 是 0 字节——真文件在可写分区。镜像里按 nvram 出厂值
补了 `adm`（口令 `123456`）。**补的位置和格式都写明了**（`docker/init.sh`），
且用的是这个固件 `libcrypt` 支持的 `$1$` md5-crypt。

## 踩过的坑

通用方法论（路线选择、SquashFS 符号链接、就绪探测、guest 网络、syslog、
检查清单）见全局 `~/.claude/references/firmware-emulation-lab.md`。
**本项目特有**的结论见 **[`LESSONS.md`](LESSONS.md)**，
每条论断都能用 `./tools/check_assumptions.sh` 复跑（15 项全过）。

最短版本：

1. **TCP 连上不等于服务就绪。** QEMU hostfwd 在 guest 网络栈可用前就接受握手，
   connect-only 探测 0.0 秒返回成功，随后每个请求超时。→ 打应用层，校验真实状态行。
2. **guest 的 eth0 默认没 IP。** 配网是固件 `sysinit` 的活，仿真里没跑。
   表现是 `Slirp: Failed to send packet` 刷屏 + 静默超时。
3. **认证失败先接 syslogd。** 只有 HTTP body 里一个裸 `FAILED` 时猜了三次全错；
   `busybox syslogd -O - -n &` 之后一条命令就看到
   `pam_unix: expired password for user adm (root enforced)`。
4. **shadow 的 `lastchg` 不能是 0**，要用今天的日数（2026-12 是 20797）。
5. **shmat 在 qemu-user 下是 EACCES**，这条决定了整个技术路线。

两条自我纠错（曾写错、已实测推翻）：`cp -a /usr/etc /var/` **不会**造出
`/var/etc/etc`；`libcrypt.so.1` 指向 libxcrypt，**支持** `$6$`，所以换 hash
前缀对登录失败无用。详见 `LESSONS.md` 4.3 和 5.2。

## 目录

```
InRouter3XX-V3.5.118.bin        原厂包
extract/rootfs.squashfs         从 0x230000 切出
extract/kernel.uImage           从 0x30000 切出的厂商内核（MT7628，起不了，留作对照）
extract/vmlinux                 上者解压后的 3.10.14
docker/Dockerfile               镜像定义
docker/build-malta-kernel-le.sh 编主线小端内核（约 10 分钟 / 4 核）
docker/mkrootfs.sh              组装 initrd
docker/init.sh                  guest PID 1
docker/entrypoint.sh            容器入口
docker/kernel-out/vmlinux       编好的内核（11,189,144 B）
tools/probe.py                  端点探测
tools/wait_http.py              有界就绪等待（真实 HTTP）
tools/login_test.py             登录流程验证
tools/check_assumptions.sh      逐条复核 LESSONS.md 的论断（15 项）
LESSONS.md                      踩坑记录 + 可推广的规矩
run.sh                          起容器 + 就绪 + 探测 + 存日志
export-image.sh                 打包 tar + sha256 + load 回环
evidence/probe.txt              未认证探测输出
evidence/login.txt              登录验证输出
evidence/serial-console.log     guest 串口全量日志
dist/                           tar + sha256
```

## 漏洞复现产物

14 个 CVE 的复现状态见 **`REPRO-STATUS.md`**（哪条闭环、哪条环境不具备、
哪条在本版本找不到 sink，逐条给出依据）。

已端到端闭环的 4 条：

| CVE | 报告 | POC | PCAP |
|---|---|---|---|
| 142340 | `REPORT-CVE-2026-142340-e2e.md` | `poc/cve_2026_142340_e2e.py` | `evidence/CVE-2026-142340-e2e.pcap` |
| 142342 | `REPORT-CVE-2026-142342.md` | `poc/cve_2026_142342.py` | `evidence/CVE-2026-142342.pcap` |
| 142348 | `REPORT-CVE-2026-142348.md` | `poc/cve_2026_142348.py` | `evidence/CVE-2026-142348.pcap` |
| 142353 | `REPORT-CVE-2026-142353.md` | `poc/cve_2026_142353.py` | `evidence/CVE-2026-142353.pcap` |

每个 POC 最后一行输出 `REPRO_VERDICT: PASS|FAIL <证据>`。
判定标准：**HTTP 请求打通到命令执行才算 PASS**，返回 200 不算。

辅助文件：

```
poc/dnsmasq-gen.sh             复刻 dnsmasq.conf 生成（格式串取自 systools rodata）
poc/service-guard.sh           消费 _action_service，替代无法启动的 syswatcher
poc/lab-shell.sh               实验用的 guest 命令通道（不是漏洞，已在文件头声明）
poc/cve_142348_probe.sh        被注入执行的探针，记录自己的 uid 和能否写 /etc
tools/lab.py                   通过 lab-shell 在 guest 内执行命令
evidence/incomplete/           未闭环的抓包（不对应任何已复现漏洞）
```
