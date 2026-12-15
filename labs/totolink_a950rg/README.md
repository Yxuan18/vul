# CVE-2026-150795 — TOTOLINK A950RG V4.1.2cu.5268 仿真环境

固件：`fw/rootfs`（从 `TOTOLINK_A950RG_V4.1.2cu.5268_B20221104.web` 解出的 SquashFS）
目标：复现 `/bin/cste_sub` 的栈溢出（未认证 MQTT PUBLISH → root 后端崩溃）
参考：<https://github.com/nenghun/IoT/blob/main/TOTOLINK%20A950RG/TOTOLINK%20A950RG_DOS.md>
镜像：`topsec/totolink-a950rg:4.1.2cu.5268`

## 结论

| 项 | 状态 |
|---|---|
| 固件解开、rootfs 拿到 | ✅ `fw/rootfs`（`bin/cste_sub` md5 `4811a236…`，`etc/mosquitto.conf` `77ed1993…`） |
| 固件自带的 broker + 订阅者跑起来 | ✅ `cs_broker`（mosquitto 1.4.8）+ `cste_sub`（qemu-user） |
| 匿名连接 1883 | ✅ `CONNACK rc=0`，无需凭据 |
| **未认证 DoS** | ✅ **PASS**，一条 300 字节 topic 段 → SIGSEGV，`mon.sh` 复活后可反复打 |
| 返回地址可控（PC control） | ✅ marker 放 offset 84 → `PC = 0x42424242` |
| RCE | ❌ 未做（只到 PC 控制，和公告一致） |

三件套：`REPORT-CVE-2026-150795.md` + `poc/cve_2026_150795.py` +
`evidence/CVE-2026-150795.pcap`。

## 快速复现

```sh
./tools/run-repro.sh
```

脚本会：起容器（`127.0.0.1:11883→1883`）→ 等 `cste_sub started` → 起 `dumpcap` →
跑 PoC（含 marker）→ 停抓包 → 打印 pcap 校验和。

手工：

```sh
docker run -d --name a950rg -p 127.0.0.1:11883:1883 \
    -v "$PWD/evidence/cores:/fw/core" topsec/totolink-a950rg:4.1.2cu.5268
python3 poc/cve_2026_150795.py --target 127.0.0.1 --port 11883 \
    --container a950rg --core-dir evidence/cores --marker
```

## 环境怎么搭的

```sh
# rootfs 已经在 fw/rootfs / fw/rootfs.sqsh；要从原始 zip 重来一遍：
unzip -o /home/kali/ai/TOTOLINK_A950RG_V4.1.2cu.5268_B20221104.zip -d /tmp/a950
# 0x20E83A 处是 SquashFS 4.0 (xz)，binwalk 可复算
unsquashfs -o 2156602 -d fw/rootfs /tmp/a950/TOTOLINK_A950RG_V4.1.2cu.5268_B20221104.web
docker build --network host -t topsec/totolink-a950rg:4.1.2cu.5268 -f docker/Dockerfile .
```

- 基础镜像 `debian:trixie` + `qemu-user-static` + `gcc`（编译一个小工具
  `docker/run-in-dumps.c`，用来把 qemu 的 core 文件落到挂载卷里）
- **固件二进制一行没改**：`cs_broker`、`cste_sub`、`etc/mosquitto.conf` 全是原件
- 启动命令就是固件自己的那两行（`bin/initcste` / `bin/cs_repair.sh`）：
  `cs_broker -c /etc/mosquitto.conf -p 1883`、`cste_sub -h 127.0.0.1 -t 'totolink/router/#'`
- entrypoint 复刻 `bin/mon.sh`：`cste_sub` 死了就重启，所以 DoS 可反复触发
- 容器端口 `-p 127.0.0.1:11883:1883`，不占宿主 1883；抓包抓宿主 `lo` 上的 11883

## 为什么不占宿主 1883

宿主 1883 有人在用（也可能被别的实验占用）。固定用 `11883`，抓包过滤也是
`tcp port 11883`。MQTT 明文，`dumpcap -i lo` 直接能解。

## core 文件

qemu-user 的 `core_pattern` 是相对 cwd 的 `core`，GNU `chroot(1)` 会 chdir 到 `/`，
所以用 `docker/run-in-dumps.c`（`chdir(dumpdir); chroot(rootfs); execv(...)`）让
core 落到 `/fw/core`——也就是宿主挂的 `evidence/cores/`。

## 目录

```
docker/Dockerfile            镜像定义（trixie + qemu-user-static）
docker/entrypoint.sh         起 broker + 订阅者，复刻 mon.sh 的复活
docker/run-in-dumps.c        让 core 落到挂载目录的小工具
fw/rootfs/                   固件 SquashFS 解出来的原样 rootfs
poc/cve_2026_150795.py       POC，自校验，末行 REPRO_VERDICT
analysis/dis_402cc4.py       溢出点的反汇编复算
tools/run-repro.sh           一键：容器 + dumpcap + PoC + 校验和
REPORT-CVE-2026-150795.md    三件套里的报告
evidence/CVE-2026-150795.pcap
evidence/cores/              崩溃时的 qemu core
```

## 一个容易踩的细节

`cste_sub` 收消息后先 `cJSON_Parse` payload，但**解析失败不会崩**（只是打日志）；
真正触发溢出的是 **topic 的最后一段**，跟 payload 内容无关。所以 PoC 发的
`{"topicurl":"setting/loginAuth"}` 只是照公告里的真实消息格式写的，不是关键因素。

## 校验和

```
evidence/CVE-2026-150795.pcap  23 帧  sha256 d6c296f3…7068a4
```

每次重跑 `tools/run-repro.sh` 抓包字节数可能不同（端口号/时间戳），校验和以
`evidence/CVE-2026-150795.pcap.sha256` 为准；帧数、关键帧（CONNACK 帧、两条
PUBLISH）应一致。

## 全部 CVE 复现结果（2026-12-15 汇总）

逐条判定、帧数与 pcap 见 `evidence/by-cve/INDEX.md`；校验和 `evidence/by-cve/SHA256SUMS`。

| CVE | 判定 | 报告 / POC |
|---|---|---|
| CVE-2026-150795 | PASS | `REPORT-CVE-2026-150795.md` / `poc/cve_2026_150795.py` |
| CVE-2026-116504 | PASS | `REPORT-CVE-2026-116504.md` / `poc/cve_2026_116504.py` |
| CVE-2026-116505 | 未成功（CVE 本体）；附带发现 PASS | `REPORT-CVE-2026-116505.md` / `tools/probe-116505-hostname.py` |
| CVE-2026-116506 | PASS | `REPORT-CVE-2026-116506.md` / `poc/cve_2026_116506.py` |
| CVE-2026-116507 | PASS | `REPORT-CVE-2026-116507.md` / `poc/cve_2026_116507.py` |
| CVE-2026-116508 | PASS | `REPORT-CVE-2026-116508.md` / `poc/cve_2026_116508.py` |
| CVE-2026-121597 | PASS | `REPORT-CVE-2026-121597.md` / `poc/cve_2026_121597.py` |
| CVE-2026-121598 | PASS | `REPORT-CVE-2026-121598.md` / `poc/cve_2026_121598.py` |
| CVE-2026-121599 | PASS | `REPORT-CVE-2026-121599.md` / `poc/cve_2026_121599.py` |
| CVE-2026-121600 | PASS | `REPORT-CVE-2026-121600.md` / `poc/cve_2026_121600.py` |
