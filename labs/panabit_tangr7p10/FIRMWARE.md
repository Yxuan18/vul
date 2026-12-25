# 固件拟真镜像说明

> 本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `firmware` / `emulation` 字段一致。
> 镜像内容与校验以 `MANIFEST.json` 为准（tar 校验和不在本文件重复维护）。

## 固件来源与校验

- 厂商 / 产品 / 版本：Beijing Panabit Software Co., Ltd.（派网 Panabit） / Panabit Smart Application Gateway — PanabitFREE TANGr7 Linux x86-64 / **TANGr7p5**（`etc/version`：`BUILDREL="TANG(七)r7p5"`、`BUILDDATE="2025-08-27 17:29:31"`、`PAVER=free`、`MACHINE=amd64`）
- 原厂固件文件名：`PanabitFREE_TANGr7p5_20250827_Linux.iso`（48,234,496 字节，md5 `3d01f889923cc2a2c1a44d6ead3fdf6e`）
- 固件 sha256：`d3094c11ba8fcae768f1ae948359a35189632ba0283dab1d6aa7706fec0e3247`
- 原始 rootfs sha256：`21ff28fb56a3a7592546f75c7751203e8e57d42769f401021e7ce83e69eb3aac`（ISO 内 `/IMAGES/INITRD.IMG`，40,527,060 字节，xz 压缩 cpio newc；解压后 `8607050f0493cfbe57777a6ca430ce3b31b38a42893c47f979cbb4491babdb31`，339,434,496 字节）
- 获取来源与授权：Panabit 官方公开下载中心 `https://download.panabit.com:9443/install.php`（安装包页条目 `PanabitFREE_TANGr7p5_20250827_Linux.iso`），下载接口 `https://download.panabit.com:9443/json/index.php?r=package&action=download_package&file_md5=3d01f889923cc2a2c1a44d6ead3fdf6e`，2026-12-23 取得；md5 与页面列表一致。厂商公开分发的免费版固件，未修改授权/许可信息。
- 版本回退：**requested_version = TANGr7p10，fallback = true**。公告（CVE-2026-158145）与公开分析对应 `PanabitFREE_TANGr7p10_20260817_Linux3`。2026-12-23 在官方下载中心（升级包首页 `/`、安装包页 `/install.php`）只找到 TANGr8（`PanabitFREE_TANGr8_20261204_Linux3.tar.gz` 等）与 TANGr7p5（20250827）安装 ISO；`?vertype=beta/all`、`?product=*`、`?release=all` 均不列 TANGr7p10；升级包下载接口只接受 `file_md5`（`action=list/search/get_list` 均 `UNKNOW_ACTION`），已下架文件取不到。故回退到**同分支 TANGr7** 最新可得的安装 ISO TANGr7p5：其 `admin/cgi-bin/system/ajax_terminal` 与公开分析中 TANGr7p10 的代码**逐行一致**（同样 ``deny="`;&$()"``、同样 13 项白名单 `ps top floweye cut grep wc sort netstat ipcs dmesg zpool ikectl ntmeye`、同样前缀比较与 `eval ${eval_cmd}`）。另下载最新 `PanabitFREE_TANGr8_20261204_Linux3.tar.gz`（sha256 `3755ae33a4931135294bdd9bc5491a7e9c1826e5345a4442528d5b1624169b1e`）做源码对照：该 CGI 仍在且仍可注入（白名单数组缺 `cut`/`grep` 且序号跳号，`length(hold_cmd)` 把空槽算入 → 任何 token 都通过）。TANGr8 未构建镜像、未运行验证。

## 提取与 rootfs

- 解包工具与方式：自写 Python ISO9660 解析（按 PVD/目录记录切出 `/IMAGES/INITRD.IMG`）→ Python `lzma` 解压 → 自写 cpio newc 解包器（拒绝绝对路径与 `..` 逃逸、跳过 232 MB 的 `var/log/wtmp`）；initrd 内 `/root/panabit.tgz`（sha256 `32653f79720ffac12cfacb193331b466f7d2048fa6a24f2eb1c65b0cf58d8f35`）即原厂 payload `PanabitFREE_TANGr7p5_20250827_Linux3`，用 `tar` 解包；按原厂 `ipeinstall` 脚本的安装布局手工复刻（`/usr/panabit`、`/usr/panaetc`、`/etc/PG.conf`）。全程在项目内解包，未在宿主执行任何固件脚本。
- rootfs 组成：原厂 live rootfs（Linux From Scratch 9.1，`/etc/lsb-release`：DISTRIB_ID="Linux From Scratch"、DISTRIB_CODENAME="Panabit"，含 Panabit 自带 dropbear/htop/i2c-tools/dmidecode 等，约 100 MB）+ 原厂 Panabit payload（约 17 MB）。
- 关键原厂文件 sha256（可复核）：
  - `admin/cgi-bin/system/ajax_terminal`（CVE 所在 CGI）：`4dd575c5502f09347bffcb9693fe38a611ab7a46442dd418c7124e1611b17e94`
  - `admin/cgi-bin/common/ajax_common`：`2ef99b7ad0bb0574a0d91d7059c9bfcd230f938dac0f5ab53c23f2bbb9e157b1`
  - `bin/ipe_httpd`（原厂 Web 管理服务）：`ee032e4ec3a1ec9665c1d240cb8bd4c76a633da7416677324df37e1c27aecd71`
  - `etc/webuser/590b62dd4a42161f3bcfa16e2baf6b33`（出厂 `admin` 用户）：`a51cbcc34cfc7b4de17a81b585365c165d0c29d9be2e736d4ab6517bd46808d0`
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  1. 未删改原厂 rootfs / payload 文件内容，未裁包瘦身；按 `ipeinstall` 布局放入 `/usr/panabit`（payload 全量，按 ipeinstall 自身行为删掉 `/usr/panabit/ipeinstall`）、`/usr/panaetc`（payload `etc/*`）、生成 `/etc/PG.conf`（`PGPATH=/usr/panabit UPDATE_INTERNAL=360 DATAPATH=/usr/panalog PGETC=/usr/panaetc ADMIN_PORT=eth0 ADMIN_IP=192.168.0.200 ADMIN_MASK=255.255.255.0 GATEWAY=192.168.0.1`）。
  2. 真机上由 `ipectrl` 运行时生成的文件改为预置：`/usr/ramdisk` = 指向 `/usr/panabit` 的符号链接（真机是 tmpfs 拷贝自 `/usr/panabit`）；`/usr/panabit/PG.conf` = `/etc/PG.conf` 副本（对应 `ipectrl` 的 `cp -f /etc/PG.conf ${RAMDISK}/`）；`/usr/panaetc/httpd.conf` 按 `ipectrl` 的原样模板生成（`ssl=1 user=root max_age=1 maxchld=200 charset=gb2312 dir=/usr/ramdisk/admin certfile=/usr/ramdisk/admin/admin.pem`），仅把 `port` 由原厂默认 443 改为 18443。
  3. 新增 `/usr/panaetc/httpd-plain.conf`（同一原厂 `ipe_httpd` 的第二个实例，`ssl=0 port=18080`），仅用于验收探针（`firmware-verify` 只发明文 `http://` 探针）。
  4. 把原厂 `/usr/panabit/app/webui/lib/admin.pem` 复制为 `/usr/panabit/admin/admin.pem`（`httpd.conf` 的 `certfile`，真机由 ipectrl/appctrl 侧放置）。
  5. 新增 `/entrypoint.sh`（PID1）：创建 `ipectrl` 在真机会创建的运行目录（`/usr/panalog/{config,tmp,webtmp/web_download}`、`/usr/panaetc/{log,web}`、`/usr/panabit/{weblogin,tmp/weblogin,var}`）、初始化 `/usr/panaetc/ifadmin.conf`，启动原厂 `ipe_httpd` 两个实例并守护（每 10 s 统计 `/proc/*/comm` 中 `ipe_httpd` 数量，<2 即重启）。
  6. 未运行原厂 `ipectrl`/`panaos`（见下）；未装入任何 qemu/busybox 等替代二进制（原厂二进制本身是 x86-64 原生）。

## 仿真方式与保真等级

- fidelity：**rootfs-userspace**
- emulation.mode / arch：**native** / **x86_64 (amd64)** —— Panabit TANG Linux 平台的原始架构，原厂 `ipe_httpd` / `esctool` / `urlencode` 等均是原生 x86-64 ELF，容器内直接原生执行；**不使用 qemu、不注册宿主 binfmt、不申请 `--privileged`/`--cap-add`/`--device`/`--network host`**。
- 启动方式（entrypoint / PID1）：`/entrypoint.sh` 准备运行目录后用原厂 `/usr/panabit/bin/ipe_httpd -C /usr/panaetc/httpd.conf`（TLS，18443）与 `-C /usr/panaetc/httpd-plain.conf -i /usr/panaetc/httpd-plain.pid`（明文，18080）各起一个实例并守护。原厂 `ipe_httpd` 会自行 daemonize。
- 容器内路径/端口：`18443` TLS 管理口（原厂默认配置，仅端口改为 18443）；`18080` 验收用明文实例；`/usr/ramdisk` → `/usr/panabit`；`/usr/panalog` 与 `/usr/panaetc` 为容器内普通目录。

## 已知偏差与无法仿真部分

（逐条对应 `MANIFEST.json` 的 `emulation.limitations`）

1. **不是整机/内核级仿真**：未加载 Panabit `panaos` 数据面内核模块（`kernel/joskm*.ko`）、无数据面网卡/流控引擎、无 license。本镜像只运行原厂用户态管理面 `ipe_httpd` 及其 CGI —— 正是 CVE-2026-158145 所在组件。
2. **未运行原厂 `ipectrl` 启动流程**（hugepages 预留、`panaos` 加载、网卡/路由配置、`floweye` 初始化、sysctl 等）；依赖 `floweye` 的功能（登录 cookie 随机盐 `floweye key getcookie2`、流量统计/图表、license 等）会失败或回退，启动日志可见流控命令不可用的提示（无害）。
3. 真机 `/usr/ramdisk` 是 100 MB tmpfs 并从 `/usr/panabit` 同步；本镜像为符号链接（内容一致，无 tmpfs 容量与易失语义）。`/usr/panalog` 为容器可写层目录（真机为磁盘数据目录）。
4. 原厂 live rootfs **没有 `/etc/shadow`**，口令哈希内联在 `/etc/passwd`（`root:$6$...`）；公开分析示例里“读 `/etc/shadow`”在本固件上对应读 `/etc/passwd`。
5. 内核/硬件相关功能不可用（网卡 MTU/交换机、i2c 传感器、看门狗、硬件加密卡、sysctl）；未启动 sshd/dropbear（rootfs 内带 dropbear 但未启用）。
6. 默认用 `docker run -P/-p` 会把管理口发布到宿主接口，而该 Web 界面出厂口令弱（见下）：**仅用于本地隔离实验，严禁暴露公网或不可信网络**。
7. 原厂 `ipe_httpd` 只支持 TLS 管理口（`ssl=1`），而验收工具只发明文 `http://` 探针，因此额外起了一个 `ssl=0/18080` 的明文实例（同二进制、同 CGI、同会话目录）；原厂 `ssl=1` 配置与 18443 端口未改。
8. 实测行为差异：原厂 `ipe_httpd` 在 TLS 下若请求头与请求体分成两个 TLS 记录到达（Python `http.client` 的行为）会直接断连（curl/单次 `sendall` 正常）；PoC 已改用单次写入的原始 socket HTTP 客户端。
9. 固件版本为 **TANGr7p5**（2025-08-27 安装 ISO），不是公告所指的 **TANGr7p10**（下架，见“版本回退”）。

## 设备身份与默认凭据

- 主机名/序列号/MAC：沿用原厂 live rootfs 的 `/etc/hostname`、`/etc/passwd`、`/etc/group` 与 `etc/panabit.inf`（`OEM=pa PAVER=free MACHINE=amd64`）等原厂内容；未合成 MAC/序列号（容器内无数据面网卡）。
- 默认凭据：原厂出厂 **admin / panabit**。Web 登录 `POST /login/user.cgi`（`action=local_login&palang=ch`），表单字段为 `esctool` 编码值：`username=590b62dd4a42161f3bcfa16e2baf6b33`（= `esctool -e admin`，也等于 `etc/webuser/<文件名>`）、`password=ee5c4080bbe094ffb47a84b32b8cabd8`（= 该文件里的 `password=` 值）。`/usr/panabit/admin/.htpasswd` 为 `admin:panabit`。仅限受控本地实验环境。
- 重置与持久化：容器内 `/usr/panabit`、`/usr/panaetc`、`/usr/panalog` 均为容器可写层（无卷）；**删除容器即回到出厂状态**（登录会话写在 `/usr/ramdisk/weblogin`、`/usr/panabit/weblogin`，随容器删除消失）。镜像内的 `/root`、`/etc` 等同样随容器删除而重置。

## 验证方式与结果

- 固件验收命令：`bash <kit>/scripts/firmware-verify.sh panabit_tangr7p5_full:r7p5 --project . --wait 60 --update-manifest` → 实测 `FIRMWARE_VERIFY: PASS checks=3`
- checks（3 条，覆盖 Web 明文页面 / CGI 会话门 / TLS 端口，并在 `firmware.restart=true` 下重启后复测通过）：
  1. `web-login-page`：GET `http://127.0.0.1:<18080 映射>/login/login.cgi` → 200，正文含 `paui-login`（原厂登录页）
  2. `ajax-terminal-session-gate`：POST `http://127.0.0.1:<18080 映射>/cgi-bin/system/ajax_terminal`（`action=runcmd&cmd=grep+-a+root+%2Fetc%2Fpasswd`，无 Cookie）→ 302（会话门生效）
  3. `mgmt-https-port`：TCP 连接 `18443` 成功
- 重启验证：`firmware.restart=true`，`firmware-verify.sh` 重启容器后三段探针全部通过（`restart_ok: true`）。
- 快速验证（也可手工）：

```bash
docker run -d --name pb-cve-158145 -p 127.0.0.1:18443:18443 -p 127.0.0.1:28080:18080 panabit_tangr7p5_full:r7p5
sleep 3
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28080/login/login.cgi   # 200
curl -skS --noproxy '*' -o /dev/null -w '%{http_code}\n' https://127.0.0.1:18443/login/login.cgi # 200（TLS）
```

- 漏洞复现：`REPORT-CVE-2026-158145.md`（`repro-verify.sh` 结论 `REPRO_VERIFY: PASS`，证据 `evidence/CVE-2026-158145.pcap`）。
- 交付物 tar：项目根顶层 `*.tar`，sha256/字节数以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准（导出自 `panabit_tangr7p5_full:r7p5`，digest 见 `MANIFEST.json`）。
