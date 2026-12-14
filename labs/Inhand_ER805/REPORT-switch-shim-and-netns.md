# 环境改造：交换机桩 + 独立 netns

这份文档记录为了让 uplink 类 CVE 能复现，对仿真环境做的两处改造，
以及**改造到什么程度、还差什么**。

改造的是环境，不是被测漏洞代码。凡在改造后得到的结论，都必须带上
"依赖交换机桩"这个前提。

---

## 一、为什么要改

固件的 `interface` 服务通过 `libdsdt.so` 的 `swlib_*` 读 IPQ4029 交换芯片。
qemu-user 里没有这颗芯片：

```
ih_if [DB] add l2 vlan 4010 of wan1 failed
ih_if [ER] swlib_connect failed          ← 每 5 秒一次
```

后果：`wan1` 进不了 VIF 表，凡是按 uplink 接口走的 CVE（142357 ddns、
142361 lqm）都拿不到接口，全部判为"不可复现"。

---

## 二、交换机桩

### 2.1 为什么 LD_PRELOAD 不够

第一版只做了 `LD_PRELOAD` 覆盖 `swlib_connect` 等符号，**无效**。
原因：`interface` 只导入一个符号：

```
$ readelf --dyn-syms /usr/bin/interface | grep switch_
  355: UND switch_dump
```

`swlib_connect` 是 `libdsdt.so` **内部**调用的，同库调用不走 PLT，
LD_PRELOAD 拦不到。

### 2.2 实际做法

两层：

1. **`libswitchshim.so`**（LD_PRELOAD）：覆盖 22 个 `switch_*` /
   `swlib_*` 入口，全部返回 0。
   - 源码 `tools/switch-shim/shim.c`
   - 必须用 `arm-linux-gnueabi`（**soft-float**），用 `-hf` 链接器会拒绝：
     `Flags: 0x5000200, Version5 EABI, soft-float ABI`
   - 故意 freestanding（`-nostdlib`），日志用裸 syscall 写，
     因为交叉工具链没有 ARM libc

2. **`libdsdt.so` 入口补丁**：`swlib_connect` 起始处写
   `mov r0,#0; bx lr`（`e3a00000 e12fff1e`），直接返回成功。
   - 原库备份在 `libdsdt.so.orig`
   - **这是修改被测库**，报告里必须声明

### 2.3 工具链的坑

Debian 的 `arm-linux-gnueabi` binutils 依赖 `libbfd-2.44-armel.so`，
后者需要带 `LIBSFRAME_1.0` 版本标签的 `libsframe.so.1`。宿主只有 `.so.3`，
**版本标签不同，软链无效**（试过，报 `version 'LIBSFRAME_1.0' not found`）。

解法：下对应版本的包解出来：

```sh
curl -O https://deb.debian.org/debian/pool/main/b/binutils/libsframe1_2.44-3_amd64.deb
dpkg-deb -x libsframe1_2.44-3_amd64.deb /tmp/sframe
cp -a /tmp/sframe/usr/lib/x86_64-linux-gnu/libsframe.so.1* tools/switch-shim/lib/
```

### 2.4 效果

```
$ grep -c 'swlib_connect failed' /var/log/ih_if104.log
0                                    ← 之前每 5 秒刷一次
```

`wan1` 进入 VIF 表：

```
ih_if [DB] Update VIF(type 10, slot 0, port 4010, sid 0), state 1(create), iface wan1
ih_if [DB] Update VIF(type 10, slot 0, port 4010, sid 0), state 2(down),   iface wan1, alias WAN1
```

lqm 也开始认它：

```
lqm [DB] ==>iface:wan1, enabled: 1, type:10, 0/4010/0, state:2
lqm [DB] wan1 enable = [TRUE]
lqm [DB] lqm_detect_ifaces_init(1947):vif wan1 ipv4 address is null.   ← 还差这一条
```

---

## 三、独立 netns

### 3.1 为什么必须隔离

`interface` 只有在地址落到**真实内核网卡**上时才把 VIF 标为 up。
之前用 `--net=host`，`ip link add vlan1` 就是在**宿主机**上建网卡——
实测发生过 veth 抢 `eth0` 名字，把操作者网络打断。

### 3.2 做法

`--network=none` 让容器有自己的 netns，然后**在容器内**建设备：

```sh
docker exec -u 0 er805 sh -c 'ip link add eth0 type dummy; ip link set eth0 up;
                               ip addr add 10.9.9.2/24 dev eth0'
```

所有网卡操作走 `docker exec`，**不用 host 侧 `ip netns`**——
普通用户读不了 `/proc/<pid>/ns/net`（`Permission denied`）。

### 3.3 TIPC bearer 的坑

`media udp` 的 bearer 需要 `localip` 且从它推导节点地址；在隔离 netns 里
这个地址没有路由，**所有发送都 No route to host**。

改用 `media eth`（绑定设备，不需要可路由地址）：

```sh
tipc bearer enable media eth device eth0          # 主选
tipc bearer enable media udp name eth0 localip ... # 兜底
```

验证：`tipc node get address` 非 `00000000`，且 `tipc link list` 里
`broadcast-link: up`。

### 3.4 代价

设备的 :80 不再能从宿主直连。**PoC 请求和抓包都要在 netns 里做**：

```sh
docker exec er805 sh -c 'curl -s http://127.0.0.1/api/v1/basic'   # 容器内有 curl
docker cp poc.py er805:/tmp/ && docker exec er805 python3 /tmp/poc.py
```

固件 rootfs 里没有 python3，PoC 要用容器的 python3 跑（两者同 netns）。

### 3.5 抓包要进 netns（`tools/lab-capture.sh`）

宿主 `dumpcap -i lo` 在隔离 netns 下**什么都抓不到**——抓的是宿主自己的 lo，
而固件的 :80 只在容器 netns 里存在。容器镜像本身也没装抓包工具：

```sh
docker exec er805 sh -c 'command -v dumpcap tcpdump tshark'   # 全空
```

做法：另起一个 sidecar 容器，用 `--network container:er805` 加入同一个 netns，
把宿主的 `dumpcap` 和 `/usr/lib/x86_64-linux-gnu` 挂进去，用**宿主自己的 ld.so** 启动：

```sh
docker run -d --name er805-capture --privileged --network container:er805 \
    -v /usr/bin/dumpcap:/opt/cap/dumpcap:ro \
    -v /usr/lib/x86_64-linux-gnu:/opt/cap/lib:ro \
    -v "$PWD/evidence:/out" er805-sandbox \
    /opt/cap/lib/ld-linux-x86-64.so.2 --library-path /opt/cap/lib \
    /opt/cap/dumpcap -i lo -f 'tcp port 80' -w /out/x.pcap -q
```

为什么要挂宿主库：sandbox 镜像是 Debian 12，宿主 glibc 更新，直接 `-v` 二进制进去
会缺符号；连库一起挂 + 指定 ld.so 就不用管版本。

三个必须注意的点：

1. **`-i lo`**。netns 里 `eth0` 是 dummy，固件的 API 走 `127.0.0.1`，
   流量全在 lo 上。抓 eth0 是空的。
2. **先起抓包，等它的 `Capturing on` 出现再发请求**，
   否则第一个请求（最关键的 PUT）会漏掉。
3. **停抓包要用 `docker stop`（SIGTERM）**，不能 `kill -9`。
   dumpcap 的尾巴还在用户态缓冲里，硬杀会丢最后几个包——
   而那几个包正是证据要展示的请求。

`tools/lab-capture.sh start|stop|status` 封装了这三点。

### 3.6 PoC 要真的放进容器里

`er805` 容器每次由 `lab-up-netns.sh` 重建，容器自己的 `/tmp` 是空的。
`docker cp ... er805:/tmp/p.py` 之后如果又重启过容器，那个文件就没了，
表现是 `python3: can't open file '/tmp/p.py'`。重跑前确认一下，或者把
`poc/` 挂进容器（launcher 已经把 `poc/` 挂到 `/poc:ro`，可以直接
`docker exec er805 python3 /poc/cve_2026_142360.py`）。

### 3.7 PoC 的验尸路径必须是 chroot 后的

踩过：改成容器内运行后 PoC 报 `FAIL the mkdir sink was reached but no root
command ran`，而实际上 `mkdir` 那条**已经执行成功**（`run/root/tmp/P360` 内容
是 `uid=0(root)`，mtime 与 trace 里 `tcpdump interface[0]:vlan1(alias[a';id>/tmp/P360;'])`
那一行对得上）。

原因：注入的命令写的是 `/tmp/P360`，那是**固件视角**的路径；在容器里直接
`cat /tmp/P360` 读的是**容器自己的** `/tmp`，固件的在 `/fw/tmp`。

所以两个 venue 都要 chroot 之后再执行：

```python
if os.path.isdir("/fw/etc"):                    # 在容器内
    argv = ["chroot", "/fw", "/bin/sh", "-c", cmd]
else:                                            # 在宿主
    argv = ["docker", "exec", "er805", "chroot", "/fw", "/bin/sh", "-c", cmd]
```

这条对任何"证据落在设备文件系统里"的 PoC 都成立。

### 3.8 syswatcher 必须继承 LD_PRELOAD

```sh
docker exec -d er805 chroot /fw /bin/sh -c \
    'export LD_PRELOAD=/usr/lib/libswitchshim.so; exec /sbin/syswatcher'
```

**要 export，不能只写在 interface 命令行上**——syswatcher 自己会拉起
`interface`。手工另起一个 interface 会和它抢同一个 pidfile 和日志，
表现成"补丁没生效"（实测踩过，日志里错误消息来自未重载的旧进程）。

---

## 四、还差什么（诚实结论）

`wan1` 现在是 `state 2(down)`，IP 是 `0.0.0.0`，所以：

- lqm 卡在 `vif wan1 ipv4 address is null`（142361）
- agent 的 ddns 客户端仍不启动（142357）

### 4.1 根因不是"缺交换芯片"

一开始以为是缺 IPQ4029，**这个判断不准确**。日志里真正的断点是：

```
ih_if [IN] ih_adaptor_vlan_create--3371, vid:4010, vlan_info_idx=2, rv=0
ih_if [ER] ipc_publish error(113:No route to host)
ih_if [ER] ### publish VLAN 4010 info failed, error -1
...
ih_if [ER] SVI (VLAN 4010) does not exist
ih_if [IN] Interface vlan 0/4010, changed state to down
```

`rv=0` —— VLAN 创建本身成功了。失败的是紧接着的 **`ipc_publish`**，
TIPC 返回 `ENETUNREACH(113)`。于是这个 SVI 在后续查找里"不存在"，
wan1 只能 down。

`vlan1` 不受影响，因为它走 `eth0.1` 且 `l3_vlan` 路径不依赖那次 publish
（`Interface eth0.1, changed state` 之后直接 `state 3(up)`）。

### 4.2 这是一场启动竞态，而且两个方向都失败

那 6 次 `No route to host` 全部集中在启动后第一秒到第七秒，
之后 TIPC 完全健康（`broadcast-link: up`）。所以看起来"等链路就绪再起
syswatcher"就能解决。**试了，反而更糟。**

| syswatcher 启动时机 | 结果 |
|---|---|
| 链路就绪**前**（当前默认） | `vlan1` UP、`wan1` down（VLAN 4010 publish 失败，无重试） |
| 链路就绪**后**（+2 秒） | **`vlan1` 也没了**，VIF 表里只剩 `lo` |

第二种是因为 `interface` 读配置存储过早，只发布了 `lo`；
之后再重启 `interface` 也不会重新发布 vlan1/wan1。

**第二种严格更差**：它会打坏 142360（依赖 vlan1）。所以
`lab-up-netns.sh` 里保留的是**不加延迟**的顺序，并在注释里写明原因；
同时加了一条 VIF 自检，vlan1 缺失时直接告警，免得 PoC 在第三步
报一个莫名其妙的 "alias did not persist"。

### 4.3 其余几条路为什么不走

- VLAN 号不是配置项：`svi_if_info port[4010]` 来自 `if_slot_portmap_init()`
  的静态映射，`PUT` 把 `wan.vlan` 改成 1 写回读仍是 4010
- 想在 netns 里手工建 `eth0.4010` 也没用：固件从来不查内核设备，
  它卡在自己的 VLAN 表里（`ip -o link` 里连 `eth0.1` 都不存在，
  但 vlan1 照样 UP）——所以"造一个内核设备"解决不了
- 剩下的只有改被测二进制（改 `if_slot_portmap_init` 或补一个重发布路径）

**没有继续往下的原因**：前两条已经排除，第三条属于"改被测代码"。
漏洞本身的注入点（142357/142361 的 sink）已静态确认，
按判定标准这两条仍是**未达成**，如实记录。

---

## 五、怎么用

```sh
./tools/switch-shim/build.sh              # 构建 shim（需要 lib/libsframe.so.1）
./tools/lab-up-netns.sh                   # 起隔离环境（含 shim + TIPC eth bearer）

# 跑 PoC 并抓包（抓包侧车必须在 netns 里，见 §3.5）
./tools/lab-capture.sh start evidence/CVE-2026-142360.pcap
docker cp poc/cve_2026_142360.py er805:/tmp/p.py
docker exec er805 python3 /tmp/p.py
./tools/lab-capture.sh stop
```

`lab-up-netns.sh` 不碰宿主网络。回滚交换芯片补丁：

```sh
cp run/root/usr/lib/libdsdt.so.orig run/root/usr/lib/libdsdt.so
```
