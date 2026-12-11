# InRouter3XX V3.5.118 — 固件仿真环境

InHand Networks InRouter3XX 系列，固件 `InRouter3XX-V3.5.118.bin`。
镜像里跑的是固件自己的 `/usr/sbin/httpd` 和它从 SquashFS 里带出来的整套
JSP/CGI 用户态，**不是重写的模拟器**。

```
镜像   yixuan/inrouter3xx:3.5.118
容器内 QEMU malta 小端 MIPS，guest httpd 监听 :80
容器外 127.0.0.1:<映射端口> → 容器 :8000 → guest :80
```

## 起容器

```sh
docker run -itd -P --name inrouter3xx yixuan/inrouter3xx:3.5.118
docker port inrouter3xx            # 现查宿主机端口，每次重建都会变
```

访问时**必须加 `--noproxy '*'`**，否则请求会走宿主代理，表现是 curl 卡几十秒后超时：

```sh
PORT=$(docker port inrouter3xx 8000/tcp | sed 's/.*://')
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.jsp"
```

开机到 httpd 可用需要十几秒（QEMU TCG 跑整个内核）。等就绪用带超时的探测，
不要盲等：

```sh
timeout 180 bash -c "until curl -sf --noproxy '*' -o /dev/null \
  \"http://127.0.0.1:$PORT/login.jsp\"; do sleep 2; done"
```

## 默认凭据

固件 nvram 里是出厂值 `adm_user=adm`、`adm_passwd=123456`。这台机器的 web 认证走
PAM（`/etc/pam.conf` → `pam_unix.so`），读的是 `/etc/shadow`；SquashFS 里的
`/usr/etc/passwd` 是 0 字节（真文件在可写的 flash 分区上），所以镜像里给它补了
`adm` 账号，口令哈希是 `123456` 的 sha512-crypt。

**这是补的不是原厂的**：原厂那份 passwd 在 jffs2 分区里，固件包里没有。文件位置
和内容在 `docker/init.sh` 里写明了。

## 固件里跑着什么

| 项 | 值 |
|---|---|
| 内核 | 主线 Linux 5.10.199，MIPS malta，**小端**，TCG（不需要 KVM） |
| 用户态 | 固件原包，`ELF 32-bit LSB MIPS32 rel2`，uClibc 0.9.33.2 |
| web 服务 | `/usr/sbin/httpd`，`chdir("/www")`，JSP 由内嵌解释器解析 |
| 监听 | `http_enable=1`、`http_port=80`（nvram） |
| 认证 | PAM + `web_session` cookie |
| 出厂 IP | `lan0_ip=192.168.2.1`（仿真里不配这个地址，走 QEMU 用户网络） |

固件包里的东西：`0x30000` 处 Linux 3.10.14 uImage（MT7628），`0x230000` 处
SquashFS 4.0（xz，10.4 MB → 40 MB）。

## 为什么不用厂商内核

厂商内核是给 **MT7628**（MediaTek）板子编的 3.10.14。主线和 QEMU 都没有这块板子的
machine model——没有 devicetree、没有 board file，`qemu-system-mipsel -M help` 里
也没有任何 MT7628 目标。那个 zImage 只能在真硬件上启动。

能复现的是 SoC 以上的部分：用户态是 `ELF 32-bit LSB MIPS32 rel2`，正是 malta
小端内核能跑的。所以换主线内核，固件用户态原样。**没建模**：MT7628 的交换/WLAN
硬件、jffs2 flash 分区（`/nvram`、`/app`）、看门狗。web 栈不碰这些。

## 为什么不用 qemu-user

先试了 `qemu-mipsel-static` + chroot，走不通，有实测输出：

```
ipc(23,...) = 0                      shmget 成功
ipc(21,...) = -1 errno=13 (EACCES)   shmat 被模拟器拒绝
--- SIGSEGV si_addr=0xffffffff ---   libnvram 没检查返回值
```

`libnvram.so` 导入 `shmget/shmat/shmdt/shmctl/sem_new/sem_op`，整个 nvram 配置放在
SysV 共享内存段里。qemu-user 的 IPC 模拟是限制所在；容器里 SysV IPC 本身是好的
（`ipcmk -M` 成功），换成真内核就没有这个问题。这和 DIR-816L 上遇到的
uClibc linuxthreads `clone()` 被拒是同一类问题——**模拟器的限制，不是固件的缺陷**。

## 踩坑记录

通用方法论见全局 `~/.claude/references/firmware-emulation-lab.md`（路线选择、
SquashFS 符号链接、就绪探测、guest 网络、syslog、检查清单）。
**本项目特有**的结论在 **[`LESSONS.md`](LESSONS.md)**。
其中两条是**自我纠错**——我曾写错并已用实测推翻，读之前先知道：

- `cp -a /usr/etc /var/` **不会**造出 `/var/etc/etc`（固件 busybox v1.36.1 实测）
- `libcrypt.so.1` 指向 libxcrypt，**支持** `$6$`，所以换 hash 前缀对登录失败无用

```sh
./tools/check_assumptions.sh      # 15 项逐条复核，含上面两条
```

## 目录

| 文件 | 用途 |
|---|---|
| `InRouter3XX-V3.5.118.bin` | 原厂固件包 |
| `extract/rootfs.squashfs` | 从 `0x230000` 切出来的根文件系统 |
| `extract/kernel.uImage` | 从 `0x30000` 切出来的厂商内核（不能启动，留作对照） |
| `extract/vmlinux` | 上者解压后的 3.10.14 内核（MT7628，同上） |
| `docker/Dockerfile` | 镜像定义 |
| `docker/build-malta-kernel-le.sh` | 编主线小端 MIPS 内核 |
| `docker/mkrootfs.sh` | 组装 initrd |
| `docker/init.sh` | guest 的 PID 1（不跑 rcS，见文件内注释） |
| `docker/entrypoint.sh` | 容器入口，起 QEMU |
| `ANALYSIS.md` | 固件分解，含两个 CRC 实算 |
| `LESSONS.md` | 本项目特有结论（通用方法论在全局 references） |
| `DELIVERY.md` | 交付清单与已知限制 |
| `tools/check_assumptions.sh` | 复核文档里的所有论断 |
| `dist/` | 交付 tar + sha256 |

## 重建

```sh
# 1. 切固件
binwalk InRouter3XX-V3.5.118.bin
dd if=InRouter3XX-V3.5.118.bin of=extract/rootfs.squashfs bs=1 skip=$((0x230000)) count=10459862
unsquashfs -d extract/rootfs extract/rootfs.squashfs

# 2. 内核（约 10 分钟，需要 4 核）
sh docker/build-malta-kernel-le.sh      # 在装好 gcc-mipsel-linux-gnu 的容器里跑

# 3. initrd
sh docker/mkrootfs.sh extract/rootfs docker/initrd docker/initrd.cpio.gz

# 4. 镜像
docker build -f docker/Dockerfile -t yixuan/inrouter3xx:3.5.118 .
```
