# CVE-2026-151118 复现报告

**TRENDnet TEW-635BRM 1.00.1C `upnpd` AddPortMapping / DeletePortMapping 预认证命令注入（CWE-78）**

| | |
|---|---|
| 固件 | TEW-635BRM hardware v1.0R，firmware **1.00.1C** |
| 包 | `fw_tew-635brm_v1.0.zip`，sha256 `5e24ec70f7e859aa232e662a7e3826768d0275b80fdb93ea81b8d6185e5212c8` |
| 镜像文件 | `TEW-635BRM-101C.img`，3,399,680 B，sha256 `e1f99574b3c6650f7b9dc3dd5d5bc9036d06cfce7bbf8a973975ff90f06ad9b1` |
| 二进制 | `/usr/sbin/upnpd`，59,140 B，sha256 `29c98eef1d61c994fecc57fca7c66fc2e1175da0ae4b6ba6b3f69162266cec9c` |
| 架构 | MIPS32 **big endian**，uClibc + linuxthreads，GCC 3.3.2，stripped，无 PIE |
| 镜像 | `yixuan/tew-635brm:1.00.1C`（292 MB，`dist/yixuan-tew-635brm-1.00.1C.tar`） |
| 结论 | **PASS** |

---

## 0. 结论

未经认证的 SOAP 请求 `AddPortMapping` / `DeletePortMapping` 可让设备上的
`upnpd`（root）执行任意命令。三条可注入参数 `NewInternalClient`、`NewProtocol`、
`NewRemoteHost` 均实测成立；`AddPortMapping`（`addPortForward`）与
`DeletePortMapping`（`delPortForward`）两条路径均实测成立。

判定依据不是 HTTP 200：PoC 让注入命令把随机 128-bit nonce 写入 upnpd 自己的
web 根目录 `/usr/upnp/proof-<nonce>.txt`，再从同一 TCP 49152 端口把文件读回
比对；良性对照请求返回 404、不产生该文件。

---

## 1. 为什么环境必须是「真内核 + 固件原二进制」

### 1.1 qemu-user 走不通

`upnpd` 使用 uClibc linuxthreads。`UpnpInit()` 里 `pthread_create` 发出的是
不带 `CLONE_THREAD` 的 `clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_SYSVSEM)`，
qemu-user 对 `CLONE_VM` 且无 `CLONE_THREAD_FLAGS` 的组合返回 `EINVAL`
（qemu 10.0.13 `linux-user/syscall.c:6835`）。结果是 `UpnpInit -- -117`，
upnpd 从未监听 49152，注入不可观察。

### 1.2 主线 malta 默认内核也走不通（本次新发现）

换成 QEMU malta 板 + 主线 6.1.194 big-endian 内核后，固件的**所有动态二进制**
（busybox、upnpd）在 `execve()` 阶段就死掉，控制台只有 `SIGSEGV`：

```
LOAD 0x000000 0x00400000 ... R E 0x1000
LOAD 0x03f000 0x10000000 ... RW  0x1000     ; busybox
```

`malta_defconfig` 默认 `CONFIG_PAGE_SIZE_16KB`。第二段 PT_LOAD 的
`p_offset 0x3f000 ≡ 0x10000000 (mod 4K)`，但 `0x3f000 % 16K = 0x3000 ≠ 0x10000000 % 16K = 0`。
用 gdbstub 跟踪 `load_elf_binary → elf_map → vm_mmap → do_mmap` 确认：

```
elf_map 返回 v0=ffffffea (-EINVAL)  a1=10000000
```

这一失败发生在 `begin_new_exec()` 之后（不可回退点），`bprm_execve()` 在
`0x802584b0` 调 `force_fatal_sig(SIGSEGV)`，进程在 `main` 之前被内核杀死。
`work/proto/` 下的诊断脚本与 `console.*.log` 保留了这段排查记录。

修复：主线 6.1.194 `malta_defconfig` + `CONFIG_CPU_BIG_ENDIAN=y` +
`CONFIG_PAGE_SIZE_4KB=y` + `CONFIG_DEVTMPFS=y` + `CONFIG_SYSVIPC=y`，
交叉编译 `gcc-mips-linux-gnu`。脚本 `docker/build-malta-kernel.sh`，
产物 `docker/kernel-out/vmlinux`（11,930,280 B，sha256 `6a5e6ab6…`）。
4KB 页下固件自己的 `/bin/busybox`（v1.1.0）、`/bin/sh`、`/usr/sbin/upnpd`
直接运行，无任何替换。

### 1.3 镜像结构

```
docker/Dockerfile        debian:bookworm + qemu-system-mips；COPY 内核/initrd/原始 zip
docker/initrd.cpio.gz    固件 SquashFS 树原样 + /proc /sys /dev /tmp + /init shim
docker/init.sh           mount proc/sys/devtmpfs/tmp；ifconfig eth0 10.0.2.15；
                         /usr/sbin/upnpd eth0 eth0 30 4 &
docker/entrypoint.sh     qemu-system-mips -M malta -m 256M -nic user,model=pcnet,
                         hostfwd=tcp:0.0.0.0:8000-:49152；串口日志同步到 docker logs
```

固件原 rootfs 解包：`unsquashfs 4.7.5` 对大端 SquashFS 2.0 失败（gzip -3），
`7z` 生成 0 字节文件；`sasquatch` 可正常解出（374 文件 / 36 目录 / 82 链接）。
脚本 `work/fetch-extract.sh`。

`/init` 不跑固件 `/etc/rcS`：rcS 依赖 Broadcom 交换/WLAN（`wl.ko`、
`bcm_enet.ko`）和 mtd/NVRAM 分区，malta 上没有，rcS 会阻塞。shim 只起 CVE
所在的 `upnpd`。设备上的启动参数 `upnpd nas0 br0 30 4` 中两个接口名在 malta
上映射为 `eth0 eth0`（`argv[2]` 只用于 `ioctl(SIOCGIFADDR)`，必须存在）。

---

## 2. 漏洞本体（静态确认）

`addPortForward` 0x00406f18 把三个 SOAP 字符串直接做 `sprintf`，随后 `system()`：

```
/usr/sbin/iptables -t nat -I PREROUTING -d %s -p %s --dport %d -j DNAT --to %s:%d
/usr/sbin/iptables -I FORWARD -d %s -p %s --dport %d -j ACCEPT
/usr/sbin/iptables -I FORWARD -d %s -p %s --dport %d -s %s -j ACCEPT   ; 仅 NewRemoteHost 非空
```

| 参数 | 落入 | 模板序号 |
|---|---|---|
| `NewProtocol` | `-p %s` | 1, 2, 3 |
| `NewInternalClient` | `--to %s` | 1 |
| `NewRemoteHost` | `-s %s` | 3 |
| `NewExternalPort` / `NewInternalPort` | `%d`（数值化，不可注入） | 1–3 |
| `extIP` | `-d %s` | 来自 argv[2] 接口 IP |

`delPortForward` 0x004070b0 对 `-D` 模板重复同样模式。
所有 `%s` 都未加引号；`;` 即可闭合 iptables 命令，`/bin/sh -c` 执行其后内容。

认证门：`IGDDeviceHandleActionRequest` 0x404fe8 只检查 nvram `upnp_enable_conf`
首字符是否为 `'1'`；固件 `/usr/etc/default` 中该键默认值为 `1`（`/etc/default`
指向它；`/tmp/nvram` 缺失时 `libnvram.so` 回退读 `/etc/default`）。
SOAP 端口 49152 无任何认证。

详细地址与反汇编见 `analysis/CVE-2026-151118-analysis.md`。

---

## 3. 复现步骤

```sh
docker load -i dist/yixuan-tew-635brm-1.00.1C.tar
./run.sh                       # 起容器 18083:8000 + dumpcap + repro-verify
# 或手动：
docker run -d --name tew635brm -p 127.0.0.1:18083:8000 yixuan/tew-635brm:1.00.1C
timeout 60 sh -c 'until curl -s --noproxy "*" http://127.0.0.1:18083/gateway.xml | grep -q InternetGatewayDevice; do sleep 1; done'
python3 poc/poc.py --target http://127.0.0.1:18083
```

`poc/poc.py` 的判定项（全部为 YES 才 PASS，`runs/repro-verify.log`）：

| 类别 | 判定 |
|---|---|
| setup | `GET /gateway.xml` 返回 200 且含 `InternetGatewayDevice`（4375 B） |
| control | 随机 nonce 的 proof 文件在利用前返回 404 |
| control | 不带注入的 `AddPortMapping` 返回 200 + `AddPortMappingResponse`，且 proof 仍 404 |
| vector1 | `AddPortMapping` / `NewInternalClient`：HTTP 200，随后 `GET /proof-<nonce>.txt` 读回 **同一 nonce** |
| vector2 | `AddPortMapping` / `NewProtocol`：同上 |
| vector3 | `AddPortMapping` / `NewRemoteHost`：同上 |
| vector4 | `DeletePortMapping` / `NewProtocol`（先带同样注入协议 Add 一条映射，再 Delete 命中匹配表）→ `delPortForward` 执行，读回 nonce |
| after | 全部注入后 `GET /gateway.xml` 仍 200（upnpd 未崩溃） |

每个向量用独立随机 nonce 和独立随机外部端口（upnpd 会在内存映射表里拒绝
重复的 proto/端口/client 组合，返回 HTTP 500）。注入 payload 形如：

```
192.168.10.100;/bin/echo <nonce> >/usr/upnp/proof-<nonce>.txt;
```

运行结果（摘自 `runs/repro-verify.log`）：

```
vector1  NewInternalClient injection: proof nonce read back over HTTP   HTTP 200 '3ad53f55cc540c6e'   YES
vector2  NewProtocol injection: proof nonce read back over HTTP         HTTP 200 '8f6f456bb7b25fb2'   YES
vector3  NewRemoteHost injection: proof nonce read back over HTTP       HTTP 200 '8a881f83ced6724d'   YES
vector4  DeletePortMapping NewProtocol injection: proof nonce read back HTTP 200 '1afe71e49bc334d8'   YES
REPRO_VERDICT: PASS ...
```

`repro-verify.sh` 三态结论：**PASS**，退出码 0。

抓包（`evidence/CVE-2026-151118.pcap`，dumpcap，lo 网卡，filter `tcp port 18083`）：
186 包，覆盖 6 个 POST `/upnp/control/WANIPConn1`（5 个 Add + 1 个 Delete）
与每次 `GET /proof-<nonce>.txt` 的 200 响应（响应体即 nonce 明文，pcap 中可见）。
sha256 `df357b0ef1dfe84e4f763d18d37a426cad97b4ba462c14008a09586192f17d79`
（`cd evidence && sha256sum -c CVE-2026-151118.pcap.sha256`）。

---

## 4. 镜像验证

- `verify-image.sh yixuan/tew-635brm:1.00.1C --port 8000 --path /gateway.xml --expect-title InternetGatewayDevice` → 通过（HTTP 200, 4375 B）。
- `./run.sh` 实际起容器、跑 PoC、抓包 → PASS。
- `dist/yixuan-tew-635brm-1.00.1C.tar` sha256 校验通过，`docker load` 回环验证通过。
- 容器串口日志（`docker logs`）可见固件 upnpd 自身输出
  `UPnP Initialized ... port=49152`、`Advertisements Sent`，以及每次
  `system()` 调 `iptables` 的真实报错。

---

## 5. 与公告的对照

| 公告 | 实测 |
|---|---|
| `NewInternalClient` 注入，HTTP 200 并写 `/tmp/upnpwn` | **一致**，已证（nonce 文件 + HTTP 读回） |
| `NewProtocol` 注入 | **一致**，已证（AddPortMapping 与 DeletePortMapping 两条路径） |
| `NewRemoteHost` 可注入 | **一致**，已证（第三条 FORWARD 模板，仅当该字段非空） |
| `DeletePortMapping` / `delPortForward` 同模式 | **一致**，已证（需映射表里有匹配项，先 Add 同参数再 Delete） |
| 预认证、出厂配置默认脆弱 | **一致**（`upnp_enable_conf=1` 默认值） |
| 设备启动参数 `upnpd nas0 br0 30 4` | 镜像里改用 `eth0 eth0`（malta 无 nas0/br0）；不影响被验证的代码路径 |

---

## 6. 不声称 / 没测的部分

- **不是真机**：QEMU malta（TCG）模拟，CPU 为 MIPS 24Kf，不是 Broadcom BCM6345
  的 MIPS32 核；依赖专用硬件的路径（WLAN、交换机、ADSL、mtd/NVRAM）不存在或未建模。
- **内核不是厂商内核**：主线 6.1.194（4KB 页），不是设备的 Linux 2.6。
  ASLR 行为、指针/栈布局与真机不同。因此公告的配套**栈溢出**（CWE-121，同一
  `sprintf`）在本镜像上能复现崩溃（实测 600 字节 `NewInternalClient` →
  `SIGSEGV`，`epc=ra=0x41414141`，upnpd 所有线程死亡；见 analysis 第 4 节），
  但那是同公告的另一个问题，**不是 CVE-2026-151118 本身**，未纳入本 CVE 的
  PASS 判据，也未做利用偏移标定。
- **iptables 在 malta 上不可用**：内核没有 netfilter 表，`/usr/sbin/iptables`
  每次 `system()` 都报 `can't initialize iptables table 'nat'` 并退出非 0。
  `system()` 仍由 `/bin/sh` 解析整条命令行，注入命令照常执行；但「iptables 规则
  真的被添加/删除」**未验证**（真机上 NAT 行为未测）。
- **接口名不同**：设备上是 `nas0 br0`，镜像里是 `eth0 eth0`；`extIP` 为
  QEMU slirp 的 10.0.2.15，不是真机的 WAN IP。
- **仅测了 URL `/upnp/control/WANIPConn1` 与 SOAP 头/体如 PoC 所示**；未测
  LAN 侧其他服务（setup.cgi、mini_httpd 等）及其他相关 CVE（151115/151116/151117 等）。
- **未对照修复版本**：公告称影响至 20261115，本包 1.00.1C 即受影响版本；没有
  更新的固件可做「修复后应失败」的对照。
- 设备端 `/tmp/upnpwn` 文件本身未从 guest 文件系统直接读取（guest rootfs 在
  initrd/内存中，宿主无法直接访问）；证据改为经同一个 upnpd HTTP 服务读回的
  web root 下 nonce 文件，作用域相同（注入 shell 的写权限）。
