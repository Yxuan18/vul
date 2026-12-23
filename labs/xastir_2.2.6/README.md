# Xastir 2.2.6 —— CVE-2026-156927 / CVE-2026-156928 复现交付

本目录是交付根目录。包含一个基于官方源码 `Xastir/Xastir` tag `Release-2.2.6` 的复现镜像
（`role=repro`，单镜像内同时装有 **受害 2.2.6** 与 **2.2.6 + 修复 commit `5fa3edf`** 两个二进制，
可用 `XASTIR_BIN` 切换）和两条漏洞的复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156927`（种子，CVSS 7.5 HIGH，CWE-121）：Xastir 2.2.6 的 “Enable Server Ports”
  TCP 监听（`src/x_spider.c` `TCP_Server` → `pipe_check` → `checkHash` → `src/util.c` `doHash()`）
  对客户端登录行里的 callsign 无长度限制地拷入 `char rootCall[10]`，超过 9 字符的 callsign
  在 passcode 校验前就写穿栈缓冲区；解析该行的 TCP 监听进程中止，端口 2023 不再服务
- `CVE-2026-156928`（同产品，CVSS 7.5 HIGH，CWE-476）：`src/x_spider.c` `UDP_Server()` 在
  passcode 校验通过后 `message = strchr(buf, '\n'); message++;` 没有 NULL 检查；发一条不含换行
  的合法 passcode 数据报（`N0CALL,13023`）即令 UDP 监听进程在 `message[0]` 读地址 1 崩溃
- 修复：commit `5fa3edf3e20bade0eda4b46369084845fd897ecc`（2.2.7 或之后）同时修了上述两处；
  镜像内 `/opt/xastir-fixed` 就是用该 commit 打的补丁版对照
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156927.md`、`REPORT-CVE-2026-156928.md`
- PoC：`poc/cve-2026-156927.py`、`poc/cve-2026-156928.py`
- 证据：`evidence/CVE-2026-156927.pcap`、`evidence/CVE-2026-156928.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156927-nvd-candidates.md`（NVD API + CVE.org 检索，无新增可选候选，见报告 §1/§7）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156927 | PASS | 43 | evidence/CVE-2026-156927.pcap | poc/cve-2026-156927.py | REPORT-CVE-2026-156927.md | Xastir 2.2.6 TCP Server Port 12023: 对照短 callsign(N0CALL,5 字符) 登录后 x_spider banner 仍可读、监听存活；发送 32 字符 callsign 的 'user <overlong> pass 1 ... RV-5b2a10c9b61f9b73a70f66f4' 登录行后 TCP 监听进程崩溃（栈保护中止；新连接无 x_spider banner/被拒: b'<connection closed without banner>'） |
| CVE-2026-156928 | PASS | 8 | evidence/CVE-2026-156928.pcap | poc/cve-2026-156928.py | REPORT-CVE-2026-156928.md | Xastir 2.2.6 UDP Server Port 12023: 合法 passcode 数据报得到 N0CALL 应答、错 passcode 得到 NACK；发送无换行数据报 'N0CALL,13023,RV-f6713bcb0c5493445446f510' 后 UDP 服务进程崩溃，后续 -identify 数据报无应答（timeout (no reply)） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':xastir' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`xastir:2.2.6` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

容器内是 Xastir（X11 程序）跑在 Xvfb 无头显示上，entrypoint 负责起 `Xvfb :99` 并
`exec <bin>/xastir -p`。Server Ports（TCP+UDP 2023）由预置的 `~/.xastir/config/xastir.cnf`
（`ENABLE_SERVER_PORT: 1`、`STATION_CALLSIGN: N0CALL`）在启动时自动开启；不需要交互式操作菜单。

```bash
docker rm -f xastir-vuln 2>/dev/null || true
docker run -d --name xastir-vuln \
    -p 127.0.0.1:12023:2023/tcp -p 127.0.0.1:12023:2023/udp \
    "$IMG"
sleep 3
docker logs xastir-vuln 2>&1 | tail -n 20   # 看到 Xastir 启动完成、没有错误即就绪
docker exec xastir-vuln ps -ef              # PID 1 xastir / x-spider TCP daemon / x-spider UDP daemon
```

固定宿主端口 12023 同时映射 TCP 与 UDP 到容器 2023（抓包过滤器 `tcp port 12023` /
`udp port 12023`）。也可用 `run-app.sh`（`-itdP` 随机端口，用 `docker port` 现查）。

| 宿主端口 | 容器端口 | 角色 |
|---|---|---|
| 127.0.0.1:12023/tcp | 2023/tcp | 受害 Xastir 2.2.6 x_spider TCP Server Port（`CVE-2026-156927`） |
| 127.0.0.1:12023/udp | 2023/udp | 受害 Xastir 2.2.6 x_spider UDP Server Port（`CVE-2026-156928`） |

修复版对照（同一镜像，`XASTIR_BIN=/opt/xastir-fixed`，换宿主端口 12024）：

```bash
docker rm -f xastir-fixed 2>/dev/null || true
docker run -d --name xastir-fixed \
    -p 127.0.0.1:12024:2023/tcp -p 127.0.0.1:12024:2023/udp \
    -e XASTIR_BIN=/opt/xastir-fixed "$IMG"
sleep 3
```

- **无默认凭据**：Server Port 的认证是 APRS “passcode”（由 callsign 公开算法算出，
  `callpass N0CALL` = `13023`），本质上不是秘密。任何能访问 2023 端口的客户端都可发数据。
- 容器以非 root 用户 `xastir`（uid 1000）运行；`Xvfb` 监听 unix socket（未 `-listen tcp`）。

## 一键验证

```bash
# 正常协议交互（对照）：TCP banner + 短 callsign 登录；UDP -identify 得到 N0CALL 应答
python3 - <<'EOF'
import socket
s=socket.create_connection(("127.0.0.1",12023),3); s.settimeout(1)
print(s.recv(200)); s.sendall(b"user N0CALL pass 13023 vers XASTIR 1.3.3 test\n"); s.close()
u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); u.settimeout(1.5)
u.sendto(b"N0CALL,13023,-identify test\n",("127.0.0.1",12023)); print(u.recvfrom(100))
EOF

# 跑 PoC（建议经 repro-verify 绑定 nonce + 抓包；见报告 §4）
python3 poc/cve-2026-156927.py --target 127.0.0.1:12023
python3 poc/cve-2026-156928.py --target 127.0.0.1:12023
# 末行应为 REPRO_VERDICT: PASS ... （触发成功后对应监听进程即崩溃，重跑前需重启容器）
```

直接跑 PoC（不经 repro-verify）时 `REPRO_NONCE` 未设置，PoC 用占位 nonce（`MANUAL-RUN`），
仍能验证漏洞行为；正式证据以 `repro-verify.sh --capture-port/--capture-filter` 运行为准
（见各报告 §4 与 `evidence/`）。

## 已知现象（不是镜像坏了）

- **一次性**：两个 PoC 触发成功后，对应的监听进程（TCP 或 UDP 的 x-spider daemon）就**死了**，
  Xastir 主进程不会自动重启它。重跑 PoC 前执行 `docker restart xastir-vuln` 或重新 `docker run`；
  否则 PoC 会打印 T0 前置失败并 FAIL（这是“漏洞确实生效”的副作用，不是 PoC 坏了）。
  TCP 与 UDP 是两个独立的 fork 子进程：只触发 TCP 崩溃后 UDP 仍在服务，反之亦然。
- **触发后新 TCP 连接的现象**：宿主端口经 docker 用户态代理转发，监听进程死后新连接是
  “TCP 握手完成（代理接起）随后立即 FIN、收不到 x_spider banner”，而不是 `ECONNREFUSED`；
  PoC 以“是否收到 x_spider banner”判定监听存活。
- **栈保护输出**：镜像用 `-fstack-protector-strong`（Debian/Ubuntu 默认级别），
  `CVE-2026-156927` 的触发在日志里是 `*** stack smashing detected ***: terminated`（SIGABRT），
  不是普通 SIGSEGV。
- **Xvfb 下仍有少量 `Couldn't get font -adobe-helvetica-…` 日志**：Motif 的默认 X 核心字体在
  Xvfb 最小字体集里没有，只是界面文本字体警告，不影响 Server Port 与漏洞行为（已装 `xfonts-base`）。
- PoC 开头等 1.5s、结尾等 1.5s（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包
  留出排空 socket 缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- 启动后约 2-3 秒监听端口才就绪（Xastir 要初始化 X11 界面、索引地图）；期间连接可能被拒。

## 安全声明

- 容器内 Server Port **无有效认证**（passcode 是公开算法），且 `docker run -P`/`-p 0.0.0.0:...`
  会把端口发布到宿主所有接口。**严禁暴露到公网或不可信网络**；演示只绑定 `127.0.0.1`。
- 镜像内同时带**漏洞版与修复版**两个二进制（`/opt/xastir-vuln`、`/opt/xastir-fixed`）；
  默认跑漏洞版。做完实验请 `docker rm -f xastir-vuln xastir-fixed`。

## 这个环境不展示什么（边界）

- 只验证了公告提到的两个入口（CVE-2026-156927 用 TCP 登录行、CVE-2026-156928 用 UDP 无换行数据报）；
  同一 `doHash()` 的 UDP 入口、其它边界输入未逐一验证（详见各报告 §7）。
- 未做 ASan/gdb 级栈布局与故障地址观测；崩溃结论基于进程状态（defunct）、端口行为与源码分析。
- 未验证通过界面重新勾选 “Enable Server Ports” 开关来恢复端口的行为（需要 X11 交互）。
- 完整边界与对照表见 `REPORT-CVE-2026-156927.md` §2/§6/§7 与 `REPORT-CVE-2026-156928.md` §2/§6/§7。
