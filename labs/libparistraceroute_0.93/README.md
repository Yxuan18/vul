# libparistraceroute 0.93 —— 复现镜像 + 两条栈缓冲区溢出复现交付

本目录是交付根目录。包含一个基于 **GitHub 真实源码 tag `v0.93`** 构建的最小可复现环境（`role=repro`，
同一镜像内还构建了 `v0.94` 修复版做对照）与两条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-157932`（CWE-121，CVSS 7.5）：`whois_callback_find_server()`（`whois.c:43-51`）用
  `strcpy()` 把 `whois.iana.org` 应答里的 WHOIS server 名拷进 `whois()` 的 `char whois_server[50]`
  栈数组。伪造 `whois.iana.org:43` 应答返回超长 server name → 写穿栈帧，`SIGABRT`
  `*** stack smashing detected ***`。修复：0.94 改成 `strncpy(..., 49)` + NUL
  （commit `fcd2e617a9c4ab5654d58ae749e770260fb365e3`）。
- `CVE-2020-37294`（CWE-121，CVSS 7.5）：`whois_query()`（`whois.c:69-189`）用 1000 字节栈缓冲
  `char buffer[1000]` 收应答，`recv(sockfd, buffer + offset, BUFFER_SIZE, 0)` 在上一轮没读到 `\n`
  时（`offset=1000`）仍从 `buffer+offset` 起再收最多 1000 字节 → 越界写。应答 `paris-traceroute -A`
  （`whois_get_asn()` → `whois()` → `whois_query()`）发出的 TCP 43 查询时返回**不带换行的超长行**即可
  触发（默认 fortify 构建 `SIGABRT *** buffer overflow detected ***`；关闭 fortify 的同一源码构建
  越界写真实落地，进程失控）。0.94 修复：recv 剩余长度改为 `BUFFER_SIZE-1-offset`、`memmove`。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-157932.md`、`REPORT-CVE-2020-37294.md`
- PoC：`poc/cve-2026-157932.py`、`poc/cve-2020-37294.py`
- 证据：`evidence/CVE-2026-157932.pcap`、`evidence/CVE-2020-37294.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 镜像 tar：`libparistraceroute_0.93.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）
- 扩展复现：本轮为**多 CVE 种子**（用户一次给了两条），按规则不做 NVD/CVE.org 扩展
  （`expand 0 selected (multi-CVE seed)`），故无 `docs/*-candidates.md`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157932 | PASS | 140 | evidence/CVE-2026-157932.pcap | poc/cve-2026-157932.py | REPORT-CVE-2026-157932.md | libparistraceroute 0.93 whois()/whois_callback_find_server 在伪造 whois.iana.org 应答返回超长 server name 时 strcpy 写穿 50B whois_server[] 栈数组，harness 以 SIGABRT/stack smashing 崩溃；对照(合法短 whois.iana.org 应答)正常完成两跳 whois 且不崩溃；0.94 修复版同恶意应答不崩溃 |
| CVE-2020-37294 | PASS | 148 | evidence/CVE-2020-37294.pcap | poc/cve-2020-37294.py | REPORT-CVE-2020-37294.md | libparistraceroute 0.93 whois_query() 收到 3000+ 字节无换行应答时在第 2 次 recv 处越界写 buffer+1000（默认 fortify 构建 SIGABRT 'buffer overflow detected'；关闭 fortify 的同一源码构建 里该越界写真正落地，覆盖 canary 与栈上局部变量，进程失控不返回、被 5s 超时终止）；对照(短行带换行应答)正常返回 exit 0 并打印全部行；0.94 修复版同恶意应答不崩溃 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

（由 `status.sh . --write-readme` 渲染。）

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum libparistraceroute_0.93.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i libparistraceroute_0.93.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'libparistraceroute:0.93$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `libparistraceroute:0.93` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `docker.1ms.run/library/ubuntu:24.04`；装 `build-essential autoconf automake libtool
  pkg-config python3`（构建后删掉构建目录，镜像约 418MB）。
- 从 GitHub 真实源码构建（未改一行源码）：
  - `libparistraceroute` tag **v0.93**（commit `5f278b5`，`whois.c` sha256
    `822a271d...b6ea3`）→ `/opt/vuln/bin/harness-0.93`、`paris-traceroute-0.93.bin`
  - 同一 v0.93 源码，仅编译期 `-D_FORTIFY_SOURCE=0` → `/opt/vuln/bin/harness-0.93nf`
  - `libparistraceroute` tag **v0.94**（修复版）→ `/opt/vuln/bin/harness-0.94`、`paris-traceroute-0.94.bin`
  - 构建说明：`configure.ac` 强制 `-Wall -Werror`，而 0.93 的 `whois.c:88 buffer[BUFFER_SIZE]='\0'`
    在 gcc 13 下触发 `-Wstringop-overflow` 令 `-Werror` 失败，因此 make 命令行覆盖
    `CFLAGS="-g -O2 -Wall"`（只去掉 -Werror；Ubuntu gcc 默认的 `-fstack-protector-strong` 与
    `_FORTIFY_SOURCE` 仍在）。镜像内 `/opt/vuln/BUILD-INFO-*.txt` 记录编译器、whois.c sha256、
    stack_chk/fortify 符号引用数。
- `/opt/vuln/src/whois-0.93.c`、`whois-0.94.c`：源码对照（含修复 diff 的实际差异）。
- `harness-0.93/0.94/0.93nf`：薄驱动（`docker/harness.c`），只解析参数后调用真实导出的
  `whois_query()` / `whois()` / `whois_get_asn()`，不碰网络栈与脆弱代码；静态链接真实库
  `libparistraceroute-0.9.a`。
- `/opt/vuln/control_server.py`：控制服务（`0.0.0.0:8080`，镜像默认 `CTRL_PORT=8080`，无认证）：
  - `GET /health` → 服务信息 + 已装 harness（0.93 / 0.94 / 0.93nf）
  - `GET /net` → 容器默认网关（= 宿主机 docker0 地址）与自身 IP
  - `POST /run` → `{"version":"0.93"|"0.94"|"0.93nf","mode":"whois_query"|"whois"|"whois_get_asn",
    "server_ip":"172.17.0.1","queried_ip":"8.8.8.8","timeout":15}`：把 `whois.iana.org` 写进容器
    `/etc/hosts` 指向 `server_ip`（模拟攻击者控制的 DNS 应答），再跑 harness，返回
    `exit_code`/`signal`/`signal_name`/`crashed`/`stack_smashing`/`timed_out`/`stdout`/`stderr`。
- 构建材料（`Dockerfile`、`harness.c`、`control_server.py`、两份源码）不在交付目录，已归档到兄弟目录
  `libparistraceroute_0.93_build/docker/`（可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量（用默认 bridge 网络，PoC 从容器 `/proc/net/route` 读网关地址）：

```bash
docker run -d --name lp093-target -p 127.0.0.1:18333:8080 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18333/health
curl --noproxy '*' -sS http://127.0.0.1:18333/net
```

（`-p 127.0.0.1:<宿主端口>:8080` 只绑本机回环，比 `-P` 更收敛；端口可自选空闲端口。）

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST；PoC 会在宿主机 docker0 网关的 43 端口起假 WHOIS
服务器并自动清理）：

```bash
cd <交付目录>
KIT=<kit 目录>
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-157932.py --target http://127.0.0.1:18333 \
    --cve CVE-2026-157932 --capture-filter "tcp port 43 or tcp port 18333" --iface any \
    --project "$PWD" --update-manifest --force     # 末行应为 REPRO_VERIFY: PASS
bash "$KIT/scripts/repro-verify.sh" poc/cve-2020-37294.py --target http://127.0.0.1:18333 \
    --cve CVE-2020-37294 --capture-filter "tcp port 43 or tcp port 18333" --iface any \
    --project "$PWD" --update-manifest --force     # 末行应为 REPRO_VERIFY: PASS（约 8-10s）
```

手工最小复现：

```bash
REPRO_NONCE=manual-nonce-157932 python3 poc/cve-2026-157932.py --target http://127.0.0.1:18333
REPRO_NONCE=manual-nonce-37294  python3 poc/cve-2020-37294.py  --target http://127.0.0.1:18333
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

## 默认凭据

**无认证** —— `control_server.py` 只是复现靶（容器内可任意 `POST /run`），不是产品接口；请只在
本机回环发布端口，不要暴露到不可信网络。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **0.93 默认构建的 `whois_query` 触发崩溃信息是 `*** buffer overflow detected ***` 而不是
   `stack smashing`**：Ubuntu gcc 默认 `_FORTIFY_SOURCE=3`，第 2 次 `recv(sockfd, buffer+1000, 1000)`
   在写入前被 `__recv_chk` 拦下并 `__chk_fail`（SIGABRT）。镜像同时提供 `0.93nf`（同一份 0.93 源码仅
   `-D_FORTIFY_SOURCE=0`）展示越界写真实落地：覆盖 canary 与 `whois_query()` 栈上局部变量后进程失控
   （recv 循环不再终止，5 秒后被控制服务超时杀掉，`timed_out=true`）。两者均非正常返回，0.94 修复版
   对同一输入正常返回（exit 0）。
2. **`whois` 模式下 0.94 修复版 `exit 1`**：0.94 把超长 server name 截断到 49 字节
   （`whois./AAAA...`），随后 `getaddrinfo` 立刻失败（名字含 `/`），`whois()` 返回 false —— 不崩溃即
   修复生效的证据。0.93 在同一应答下是 `SIGABRT *** stack smashing detected ***`。
3. **0.93 在 gcc 13 下不能带 `-Werror` 编译**：`configure.ac` 强制追加 `-Wall -Werror`，而 0.93 的
   `buffer[BUFFER_SIZE]='\0'`（off-by-one）本身触发 `-Wstringop-overflow`；构建用
   `make CFLAGS="-g -O2 -Wall"` 覆盖，未改源码（详见 `libparistraceroute_0.93_build/docker/Dockerfile`）。
4. **宿主机需可非特权绑定 TCP 43**：whois 端口 43 由源码硬编码（`htons(43)`），PoC 在宿主机
   docker0 网关 IP 的 43 端口起假 WHOIS 服务器。本机 `net.ipv4.ip_unprivileged_port_start=0`，
   所以无需 root；若宿主机为 1024，需要 root 才能绑 43（PoC 会报「绑定失败」并 FAIL）。
5. **容器用默认 bridge 网络**：PoC 通过控制服务 `/net` 读取容器默认网关（`172.17.0.1`）后在宿主机
   对应地址起假服务器；若用 user-defined 网络，网关地址同样从 `/proc/net/route` 读出，但宿主机需能
   路由到容器（默认 bridge 最简）。容器内 DNS 在本机环境是 wildcard（未知域名解析到 `198.18.2.65`），
   触发载荷故意用 `whois./...` 让 `getaddrinfo` 立即失败，不依赖外部网络。
6. **PoC 退出前 sleep 2s**：给宿主机 `dumpcap` 留时间把最后一批包落盘；否则
   `repro-verify.sh` 紧接着 stop 时高负载下可能漏抓最后一段流量（实测踩过）。
7. `GET /health`、`GET /net`、`POST /run` 以外路径 404。

## 安全声明与边界

- 镜像与 PoC 不需要 `--privileged` / `--cap-add` / `--device` / `--network host`；未改宿主机网络、
  未注册 binfmt、未用 sudo。假 WHOIS 服务器只绑定到宿主机 docker0 网关地址的 43 端口、随 PoC 退出关闭。
- 未做真实 `paris-traceroute -A <target>` 在线 traceroute（需要 raw socket 探测目标与 sniffer 路径）；
  动态复现调用的是 `-A` 最终进入的同一个 `whois()` / `whois_query()` 函数。镜像内有真实
  `paris-traceroute-0.93.bin`/`-0.94.bin`（`-h` 可运行）证明源码真实可构建。详见两份报告 §7。
- 未使用 ASAN（WSL2 环境不可用），以 Ubuntu 默认 stack-protector + fortify 构建的进程信号/退出码与
  stderr 原文判定崩溃。
- 本轮为多 CVE 种子，未做 NVD/CVE.org 扩展（`expand 0 selected (multi-CVE seed)`）。
