# D-Link DCS-6501LH V3.03.02 —— CVE-2026-160176 及 5 个扩展候选复现交付（qemu-user 服务级仿真）

本目录是交付根目录：D-Link DCS-6501LH（DCS6501LHCx，REVC1）固件 V3.03.02 的 6 条 CVE 复现：
种子 `CVE-2026-160176`（`aoni_ipc` `mydlink_set_hostname` 存储型 OS 命令注入，CWE-77/78）以及由
NVD / CVE.org 关键词 `dcs-6501lh` 扩展得到的 5 个候选（CVE-2026-151308、CVE-2026-151306、
CVE-2026-145893、CVE-2026-145894、CVE-2026-160175）。
镜像为 `role=repro` 的**服务级最小复现环境**（qemu-user + 厂商原版 `aoni_ipc` /
`socket_system_server` / `/mydlink/rec`），**不是完整固件镜像**（原厂 SquashFS rootfs 未从公开渠道
取得，见下）。

## 交付内容

- 复现镜像：`dlink_dcs6501lh:3.03.02-w002`（role=repro，62,870,873 B ≈ 60 MB）—— 见 `MANIFEST.json`
  的 digest / tar 校验和。
- PoC：`poc/cve-2026-160176.py`、`poc/cve-2026-151308.py`、`poc/cve-2026-151306.py`、
  `poc/cve-2026-145893.py`、`poc/cve-2026-145894.py`、`poc/cve-2026-160175.py`
- 报告：`REPORT-CVE-2026-160176.md`、`REPORT-CVE-2026-151308.md`、`REPORT-CVE-2026-151306.md`、
  `REPORT-CVE-2026-145893.md`、`REPORT-CVE-2026-145894.md`、`REPORT-CVE-2026-160175.md`
- 证据：`evidence/CVE-2026-*.pcap`（6 个）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选检索：`docs/CVE-2026-160176-nvd-candidates.md`（NVD API + CVE.org；通道 `api+cveorg`；
  `degraded=1`，网页搜索不可用降级 NVD API keywordSearch；找 11、候选 10、已选 5、全部复现）
- 每条候选的 `MANIFEST.json` 条目带 `discovered_from: "CVE-2026-160176"`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160176 | PASS | 39 | evidence/CVE-2026-160176.pcap | poc/cve-2026-160176.py | REPORT-CVE-2026-160176.md | cmd145 stored '$(id>/tmp/x)' in /mnt/conf/dev_model; after power-cycle aoni_ipc started with Dev model : $(id>/tmp/x) and socket_system_server ran `hostname $(id>/tmp/x)-<MAC>` -> /tmp/x='uid=0(root) gid=0(root) groups=0(root)'; control: normal mode has no 8090 listener and write alone creates no marker |
| CVE-2026-151308 | PASS | 72 | evidence/CVE-2026-151308.pcap | poc/cve-2026-151308.py | REPORT-CVE-2026-151308.md | 无凭据 TCP 8090 六条只读命令 6/6 应答且校验和正确；cmd19 泄露 'rtsp://admin:174250@/live/profile.0'，cmd24 返回 version=V3.03.02；对照：Enable=0 且无 SD 标志时 8090 不监听、无有效应答 |
| CVE-2026-151306 | PASS | 44 | evidence/CVE-2026-151306.pcap | poc/cve-2026-151306.py | REPORT-CVE-2026-151306.md | oob_switch=1（RTSP server ip filter : 0）后，无凭据 + User-Agent 'Rtp Rtsp Client' 的 PLAY/PAUSE/TEARDOWN -> [200, 200, 200]（200 OK）；同请求普通 User-Agent -> [401, 401]（401）；对照 oob_switch=0 时 magic UA -> 454 |
| CVE-2026-145893 | PASS | 16 | evidence/CVE-2026-145893.pcap | poc/cve-2026-145893.py | REPORT-CVE-2026-145893.md | control(Content-Length 64, 16B body) 后服务存活、TCP 7000 仍在监听；overflow(Content-Length 4000, 1500B 'A') 后连接 closed 且 TCP 7000 监听消失（3.2s 内），aoni_ipc 被溢出请求打崩退出（saved $ra 被 0x41414141 覆盖） |
| CVE-2026-145894 | PASS | 16 | evidence/CVE-2026-145894.pcap | poc/cve-2026-145894.py | REPORT-CVE-2026-145894.md | control(Content-Length 8 字符) 后服务存活、TCP 7000 仍在监听；overflow(Content-Length 行 200 个 'A') 后连接 closed 且 TCP 7000 监听消失（0.6s 内），aoni_ipc 被 GetContentlen 栈溢出打崩退出（saved $ra 被 0x41414141 覆盖） |
| CVE-2026-160175 | PASS | 56 | evidence/CVE-2026-160175.pcap | poc/cve-2026-160175.py | REPORT-CVE-2026-160175.md | register_st=1 启动 rec 后，无凭据请求得 401 Digest 挑战；空口令 Digest 得 HTTP 200 并返回 /tmp/init.mp4 内容 b'LAB-INIT-MP4-RV-a5e90e21cb1f5249a3587ba0'；对照：无凭据 401、错误口令 401，未下发 nonce 也 200；register_st=0 时 8088 不监听且无 HTTP 应答 |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像获取与导入

镜像 tar **不在交付目录内**（由交付人放在外部 tar 目录，默认 sibling `*_artifacts` 或
`/home/wsl/chat/docker_tar`）。校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准
（不依赖 `.tar.sha256` 伴生文件）：

```bash
docker load -i <这里的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'dlink_dcs6501lh:3.03.02-w002' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
```

## 启动与一键验证

```bash
# 全部只绑 127.0.0.1；容器内监听 554/6000/7000（RTSP/媒体 StreamProxy）；
# 8090（生产测试）与 8088（mydlink rec）默认不监听（前置状态见各报告）
docker run -d --name dcs6501lh-w002 \
    -p 127.0.0.1:18090:8090 -p 127.0.0.1:18554:554 \
    -p 127.0.0.1:17000:7000 -p 127.0.0.1:18088:8088 "$IMG"
docker logs dcs6501lh-w002
#   应见 listening TCP sockets: 00000000:1770 (6000) / 00000000:1B58 (7000) /
#   ...:022A (554)；默认正常模式没有 8090 (1F9A) 也没有 8088 (1F98)
docker exec dcs6501lh-w002 sh -c 'grep -a "Dev model" /var/log/aoni_ipc.log'
#   -> Dev model : DCS-6501LH
```

- 端口映射固定示例如上；若用 `-P`，**每次启动端口都会重新分配**，用
  `docker port dcs6501lh-w002` 现查。
- 每条 CVE 的标准复现（验证器自动生成 nonce + 抓包 + 跑 PoC + 归档 + 回写 `MANIFEST.json`）：

```bash
# 种子 CVE-2026-160176（8090 生产测试命令 145 注入 → 下次启动 hostname 执行；SD 卡标志前置）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160176.py --target 127.0.0.1:18090 \
    --cve CVE-2026-160176 --capture-port 18090 --update-manifest --project .
# CVE-2026-151308（8090 生产测试服务缺失认证；SD 卡标志前置）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-151308.py --target 127.0.0.1:18090 \
    --cve CVE-2026-151308 --capture-port 18090 --update-manifest --project .
# CVE-2026-151306（RTSP 554 User-Agent: Rtp Rtsp Client 绕过；oob_switch=1 前置）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-151306.py --target 127.0.0.1:18554 \
    --cve CVE-2026-151306 --capture-port 18554 --update-manifest --project .
# CVE-2026-145893 / CVE-2026-145894（StreamProxy 7000 栈溢出，无需配置改动）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-145893.py --target 127.0.0.1:17000 \
    --cve CVE-2026-145893 --capture-port 17000 --update-manifest --project .
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-145894.py --target 127.0.0.1:17000 \
    --cve CVE-2026-145894 --capture-port 17000 --update-manifest --project .
# CVE-2026-160175（mydlink rec 8088 空口令 Digest；register_st=1 + 设备证书前置）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160175.py --target 127.0.0.1:18088 \
    --cve CVE-2026-160175 --capture-port 18088 --update-manifest --project .
```

- 也可单独跑 PoC（`python3 poc/cve-2026-XXXX.py --target 127.0.0.1:<端口>`）；PoC 会通过本机
  `docker` CLI 自动改配置/重启容器/清理，并输出 `REPRO_VERDICT: PASS|FAIL ...`。
  各 PoC 会恢复自己改动的配置（`Enable=0`、`oob_switch=0`、`register_st=0`、删 SD 标志）。
  注意 145893 / 145894 会打崩 `aoni_ipc`（容器仍在，PoC 结束时 `docker restart` 恢复）。
- 容器内 `/var/log/aoni_ipc.log`、`/var/log/socket_system_server.log`、`/var/log/mydlink_rec.log`
  为当前这次启动的日志（每次启动清空）。

## 这个镜像是什么（以及不是什么）

- `FROM scratch` + x86_64 静态 busybox 底座；`/fw` 是 MIPS32r2 LE 用户态：
  Debian bookworm mipsel glibc 2.36 库 + buster `libssl1.1`（libcrypto/libssl 1.1.1n）+
  Debian mipsel `busybox`（用户态命令 `sh/id/hostname/...`）+ 固件自带
  `liblvaudioproc.so` + `qemu-mipsel-static` 7.2.22；另含为 CVE-2026-160175 加入的
  `/mydlink/rec` 运行库闭包（libcurl4 7.88 / libjson-c2 0.11 / libssl3 / libgnutls30 等，约 17 MB）。
- 厂商原版 `aoni_ipc`（sha256 `8f010ddcdf27853e3048971e770611d5261b8caa5f53ce8e6b96393b54a2c559`，
  与公告一致）、`socket_system_server`（`0e53b190...`，与公告一致）与 `/mydlink/rec`
  （`ac62d684...`，与公告一致）来自官方 OTA 包 `DCS6501LH_REVC_FIRMWARE_303B02.zip`
  （sha256 `d30c1451...`）解密的 `mtd.bin` / `mydlink.bin`（JFFS2 userdata/userdata2）。
- **改动（如实）**：
  1. `aoni_ipc` 4 字节 lab patch：`main()` 0x44b084 的 `bltz $v0, 0x44b120`（Ingenic T31
     HAL/ISP 初始化失败 → `System Hal init error, reboot`）改为 NOP；qemu-user 下无
     `/dev/isp-m0` 等设备与内核模块，该 HAL 初始化必然失败。原版留在
     `/fw-original/aoni_ipc.vendor`。
  2. 用 Debian mipsel 用户态库替代缺失的**原厂 SquashFS rootfs**（SD 全量镜像未公开可得）。
  3. 无 binfmt_misc：`/fw/bin/qemu-shim`（x86_64 静态）充当用户态 exec 转发，被执行的
     shell/命令仍是 MIPS busybox；`/usr/bin/mdb` 是同类 x86_64 shim（转发到 `/mnt/mtd/mdb`），
     供 rec 的 `popen("mdb get ...")` 使用。
  4. 入口脚本每次启动清空 `/fw/tmp`（模拟设备 RAM 临时目录）、`/fw/dev` 节点用 `mknod` 创建。
  5. 为 CVE-2026-160175：`/fw/mnt/conf/cert/client.crt.pem` + `client.crt.key` 是**lab 自签证书**
     （真机由配网流程下发，固件不含）；`/fw/mnt/conf/config/device.cfg` 从 `/mydlink/device.cfg` 复制；
     入口脚本在 `[Mydlink] register_st = 1` 时启动 `/mydlink/rec`（真机由 `mydlink_watchdog.sh`
     启动，但本 chroot 的 `mdb get` 不可用，见 `REPORT-CVE-2026-160175.md` §3）。
- 固件 `SystemConfig.ini` 等配置为固件自身首次启动生成的默认值（`[Production] Enable=0`、
  `[Mydlink] register_st=0`、`oob_switch=0`），MAC 为固件默认 `12:32:45:78:45:22`。

### 已知现象（不是镜像坏了）

- 日志大量 `[pf_ptz_driver_get_run_status:366] ioctl error`、`ble_hci_dev_init() ERROR`、
  `failed to open ISP` 等：Ingenic T31 硬件/驱动/蓝牙在 qemu-user 下不存在。
- `sh: can't create /proc/sys/vm/drop_caches: nonexistent directory`：chroot 内 `/proc` 为空
  （容器内不能 mount）。
- `hostname: sethostname: Operation not permitted` / `hostname: invalid option -- '0'`：
  容器默认无 `CAP_SYS_ADMIN`，`sethostname()` 被拒；漏洞路径里命令替换输出为空后
  `hostname` 收到 `-12:32:45:78:45:22`。命令替换 `$(id>/tmp/x)` 已作为 root 执行。
- `ifconfig: SIOCGIFFLAGS: No such device`、`killall: mdnsd: no process killed`：未启动的守护
  进程/网卡在仿真里不存在，不影响 8090 与 hostname 漏洞路径。
- `mdb get ...` 相关报错（`unknown error` 或 `libmdb.so: cannot open shared object file`）：
  本 chroot 里没有配置数据库守护进程（`mdb` 走 unix socket），`mydlink_watchdog.sh` 的 mdb 轮询
  因此不生效；rec 改由入口脚本按 `register_st = 1` 启动（见 `REPORT-CVE-2026-160175.md` §3）。
- 默认只有 `aoni_ipc` + `socket_system_server` 在跑；`register_st=1` 时多一个 `/mydlink/rec`（8088）。
  `aoni_ipc` 在有设备证书时会尝试拉起 `/mydlink/mydlink_watchdog.sh`（反复启动 `da_adaptor` 等，
  在仿真里很快退出），不进入漏洞路径。
- `/var/log/mydlink_rec.log` 反复出现 `Event error ... for peer[127.0.0.1:16888]`：rec 依赖的本地
  配置服务（16888）未在仿真里运行，不影响 8088 HTTP 服务。

## 安全声明

- 该环境**默认无认证**（RTSP、StreamProxy；生产模式下 8090 亦无认证），`hostname` 命令还以 root
  执行；CVE-2026-160175 复现时 `rec`（8088）的 Digest 校验对空口令放行。
  仅在隔离主机使用，**严禁暴露到公网或不可信网络**；示例命令只用 `-p 127.0.0.1:...` 绑定本机回环。
  `-P` 会把端口发布到宿主所有接口，**不要**在不可信网络使用。
- 镜像内运行的厂商二进制是不可信代码：不要给它真实凭据、光口或外网访问。

## 这个环境不展示什么（边界）

- 不是完整固件：没有原厂 SquashFS rootfs / 内核 / Ingenic 驱动 / ISP / PTZ / WiFi；
  没有 `/proc`；不是真机验证。
- 未测其它固件版本/机型；多条 CVE 有前置状态（`[Production] Enable=1` 或 SD 卡标志 → 8090；
  `oob_switch=1` → RTSP LAN 可达；`register_st=1` + 设备证书 → rec 8088）——默认配置下不暴露，
  前置状态由 PoC 通过容器 CLI 设置（模拟设备配置/重启），网络请求本身无法创建这些状态。
- 种子 CVE-2026-160176 只能在「上一次启动处于生产模式」的窗口里写入，写入后还需一次重启
  （断电重启）才执行——这是漏洞前置条件，不是复现环境限制。
- 5 个扩展候选的细节与边界见各自报告 `REPORT-CVE-2026-151308.md`、`REPORT-CVE-2026-151306.md`、
  `REPORT-CVE-2026-145893.md`、`REPORT-CVE-2026-145894.md`、`REPORT-CVE-2026-160175.md` 第 7 节；
  种子见 `REPORT-CVE-2026-160176.md` 第 7 节。
- 扩展检索降级如实说明：`docs/CVE-2026-160176-nvd-candidates.md` 记录 `degraded=1`（网页搜索
  不可用，回退 NVD API keywordSearch）；候选 10 条中 5 条超限跳过（`over-limit`），未尝试的候选
  只在候选文档正文出现。
