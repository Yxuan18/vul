# uFTP 4.1.0 —— 漏洞复现环境（repro 镜像）

本目录是 **uFTP 4.1.0**（上游 commit `465d815`，v4.2.0 安全修复 `3cceb67` 的父提交）的最小复现镜像交付包，
复现以下 11 个 CVE（全部 PASS，详见各 `REPORT-CVE-<id>.md` 与 `MANIFEST.json`）：

- `CVE-2026-163723`（种子）—— FTP 家目录约束失效（`getSafePath`/`is_prefix`/`my_realpath`）→ 认证用户越权访问家目录外文件
- `CVE-2026-163732` —— RETR 重启偏移未清零，失败 RETR 后下一次 RETR 静默丢前导字节
- `CVE-2026-163729` —— 主动模式 `PORT`/`EPRT` 未校验目标地址/端口（任意地址回连，RFC 2577）
- `CVE-2026-163728` —— 中断 LIST 触发目录列表分配泄漏（认证 OOM DoS）
- `CVE-2026-163730` —— 数据 worker teardown 无条件 `close()` 为 0 的 fd（`resetWorkerData` 初值 0 而非 -1）→ `close(0)` 释放/复用 fd 0，未认证连接劫持受害者已认证 FTP 会话并访问其家目录
- `CVE-2026-163724` —— `socketPrintf()` 以未截断长度拷贝 `%s` → 长路径回显（`PWD`/`MKD` 错误）越过 2048 字节栈缓冲区，把服务器栈内存发回客户端
- `CVE-2026-163727` —— 失败登录记录 `ipAddress` 16 字节被 `::ffff:127.0.0.1` 写满无 NUL → `strcmp` 越过字段，按秒拆开失败可绕过每 IP 暴力破解封禁
- `CVE-2026-163721` —— `parseCommandSite()`/`setPermissions()` 未调用 `getSafePath()` 规范化路径 → 已认证 FTP 用户经 `SITE CHMOD` 用 `..` 穿越家目录 chmod 家目录外任意文件（CWE-22）
- `CVE-2026-163725` —— `FILE_GetDirectoryInodeList()` 定长栈缓冲区 `thePathToCheck[PATH_MAX]` 无界 `strcpy`/`strcat` → 4095 字节目录路径 + 目录项越界写栈帧，`STAT` 触发服务子进程崩溃（CWE-121）
- `CVE-2026-163719` —— 控制通道空闲超时仅在全局 `select()` 无活动时检查（`controlChannel.c:70-75`）→ `maxClients-1` 条空闲连接 + 1 条周期保活连接占满全部槽位，新客户端被 `10068` 拒绝（未认证 DoS，CWE-770）
- `CVE-2026-163720` —— `handleThreadReuse()`（`library/serverHelpers.c`）的 `threadHasBeenCreated` 异步置位竞态：单段流水线 `PASV`/`EPSV` 命令生成同一 client slot 的并发 data-channel worker → 控制线程 `pthread_join` 死锁（全部客户端 DoS），约 60 s 后 watchdog `exit(98)` 由 PID 1 父进程重生子进程（CWE-362；本镜像未编译 `OPENSSL_ENABLED`，公告的 SSL 对象 double-free 路径不在本构建内，边界见 `REPORT-CVE-2026-163720.md` §2/§7）

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、tar sha256/bytes、瘦身审计、每条 CVE 的 verdict/nonce/pcap 等）
- `poc/cve-<id>.py` —— 每条 CVE 的单文件 PoC（仅标准库，可直接 `python3` 运行）
- `evidence/CVE-<id>.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据与溯源
- `REPORT-CVE-<id>.md` —— 每条 CVE 的复现报告
- `docs/CVE-2026-163723-nvd-candidates.md` —— 关键词扩展候选与结果
- `docs/CVE-2026-163730-nvd-candidates.md` —— 关键词扩展候选与结果（种子 CVE-2026-163730）
- `docs/CVE-2026-163721-nvd-candidates.md` —— 关键词扩展候选与结果（种子 CVE-2026-163721；候选全部跳过）
- `docs/CVE-2026-163725-nvd-candidates.md` —— 关键词扩展候选与结果（种子 CVE-2026-163725；候选全部跳过）
- `docs/CVE-2026-163719-nvd-candidates.md` —— 关键词扩展候选与结果（种子 CVE-2026-163719；候选全部跳过）
- `docs/CVE-2026-163720-nvd-candidates.md` —— 关键词扩展候选与结果（种子 CVE-2026-163720；候选全部跳过）

## 镜像导入（tar 在交付目录之外）

镜像 tar 不在本交付目录内，由交付方放在约定的外部 tar 目录（例如 `docker_tar/`）。导入与校验：

```bash
# 在外部 tar 目录执行（自发现，不依赖固定文件名）
ls *.tar
sha256sum *.tar        # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i <对应 sha256 的 tar 文件>
docker images          # 找到 uftp:4.1.0（或按 image.tag 查找）
```

镜像：`uftp:4.1.0`，digest 见 `MANIFEST.json` 的 `image.digest`。

## 启动

```bash
docker run -itd --name uftp-repro \
  -p 127.0.0.1:21210:2121 \
  -p 127.0.0.1:40000-40020:40000-40020 \
  uftp:4.1.0
docker port uftp-repro 2121        # 查看控制端口映射
```

- 控制端口：容器内 `2121/tcp`；容器内被动数据端口范围 `40000-40020`（配置 `RANDOM_PORT_START/END`）。
- 用 `docker run -itdP`（`-P` 随机端口、发布所有 EXPOSE 端口）也可以启动控制端口，`docker port` 每次都会重新分配端口；
  但 `-P` 只发布 `EXPOSE 2121`，**不会**发布被动数据端口 40000-40020，此时依赖 PASV 的 `LIST/RETR/STOR` 会连不上数据端口
  （主动模式 `PORT/EPRT` 与纯控制命令不受影响）。要跑依赖 PASV 的 PoC，请像上面一样显式 `-p` 发布 40000-40020，
  或直接用 `-p 127.0.0.1:21210:2121 -p 127.0.0.1:40000-40020:40000-40020` 启动。
- 镜像内配置文件：`/opt/uftp/uftpd.cfg`（`WORKDIR /opt/uftp`，入口 `/opt/uftp/entrypoint.sh` 启动 `./uFTP`）。

## 默认凭据

| 账号 | 口令 | HOME | 说明 |
|---|---|---|---|
| `alice` | `alicepass` | `/srv/home`（**无尾斜杠**） | 唯一的配置用户；无匿名登录 |

- `HOME_0 = /srv/home` 故意不带尾斜杠，用于触发 `CVE-2026-163723` 的缺 `/` 分隔符缺陷。
- `CVE-2026-163730` 的复现建议在运行时追加第二个账号作为「受害者」身份（`USER_1 = bob` / `PASSWORD_1 = bobpass` /
  `HOME_1 = /srv/home2`，复制镜像内 `uftpd.cfg` 追加后只读挂载；见 `REPORT-CVE-2026-163730.md` §3）；
  不追加时该 PoC 自动回退为 `alice` 受害者，同样 PASS。
- 夹具目录：`/srv/home`（`alice_note.txt`、符号链接 `link -> /srv/outside`）、`/srv/home2`（`secret.txt`、`other.txt`）、
  `/srv/outside`（`flag.txt`）、`/srv/other`（`flag.txt`，不共享前缀的对照目录）。

## 一键验证

```bash
# 方式一：直接跑 PoC（需先按上面启动容器，连 127.0.0.1:21210）
REPRO_NONCE=manual python3 poc/cve-2026-163723.py --target 127.0.0.1:21210
# 末行应为 REPRO_VERDICT: PASS ...

# 方式二：用验证器抓包并校验（会更新 MANIFEST.json，复现需在有工具的环境）
repro-verify.sh poc/cve-2026-163723.py --target 127.0.0.1:21210 \
    --cve CVE-2026-163723 \
    --capture-filter "tcp port 21210 or (tcp portrange 40000-40020)" \
    --update-manifest
```

其它各条 CVE 用各自 `poc/cve-<id>.py` 同理（`CVE-2026-163729` 的抓包过滤需加上 `39611-39612`；
`CVE-2026-163728` 需 `--timeout 120`，因为它要先用 `MKD` 建 12000 个目录项，约 10–15 秒；
`CVE-2026-163730` 建议用上面追加了 `bob` 账号的配置启动容器，抓包过滤同基准命令、`--timeout 90`；每次重跑前应重启容器恢复初始状态；
`CVE-2026-163724` / `CVE-2026-163727` 用 `--capture-port 21210 --timeout 90`，`CVE-2026-163727` 有状态、重跑前重启容器。
`CVE-2026-163721` 用 `--capture-port 21210 --timeout 120`；它需要在启动容器时把宿主夹具目录 **rw 挂载**
到容器 `/srv/target`（内含 `traverse_probe.txt`，PoC 会自动创建/复位为 `0644`），以便宿主观测 `chmod` 效果：
`docker run -itd --name uftp-repro-721 -p 127.0.0.1:21210:2121 -v "$PWD/r55_target:/srv/target:rw" uftp:4.1.0`
（脚本默认在 `../uftp_4.1.0_work/r55_target/traverse_probe.txt` 找夹具，也可用 `--observe <宿主路径>` 或
环境变量 `UFTP_OBSERVE_FILE` 指定；没有该挂载时 PoC 会如实返回 `UNVERIFIED`）。
`CVE-2026-163719` 用 `--capture-port 21210 --timeout 150`，并需以只读挂载的配置副本把
`MAXIMUM_ALLOWED_FTP_CONNECTION` 调为 10、`IDLE_MAX_TIMEOUT` 调为 8（其余参数默认；原因见 `REPORT-CVE-2026-163719.md` §2）：
`docker run -itd --name uftp-repro-719 -p 127.0.0.1:21210:2121 -v "$PWD/work/uftpd.cfg:/opt/uftp/uftpd.cfg:ro" uftp:4.1.0`
`CVE-2026-163720` 用 `--capture-filter "tcp port 21240 or (tcp portrange 40000-40020)" --timeout 300`（约 80–160 s：迭代触发挂死 + 等 watchdog 约 60 s；PoC 需 `docker exec` 读取容器内子进程 PID/线程 wchan，无 docker CLI 时返回 `UNVERIFIED`；重跑前请重启容器）。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`；before `267922690` bytes → after `75167593` bytes（缩小约 72%）
- methods：`multi-stage-build`、`slim-base`（debian:bookworm-slim）、`drop-build-toolchain-and-source-tree`、`drop-apt-lists-and-cache`
- 详见 `MANIFEST.json` 的 `image.slimming`。

## 已知现象与注意事项

- **`SERVER_IP = 127,0,0,1`**：配置文件把 PASV 应答中的地址固定为 `127.0.0.1`，方便宿主机客户端经发布的端口连接数据通道。
- **watchdog/respawn**：uFTP v4.1.0 自带进程 respawn 循环（容器内 PID 1 为父进程，实际服务为其子进程）；空闲看门狗到期或
  子进程退出后会自动重生，属上游行为。
- **LIST 非法路径回退**：`LIST` 传入被拒的路径时，服务端不会报错，而是回退列出“当前目录”（家目录）；这是 `parseCommandList()`
  的逻辑，不是绕过（`CVE-2026-163723` 报告中已写明）。
- **主动模式传输后控制连接关闭**：`PORT/EPRT` 主动模式一次传输完成后控制连接会被服务端关闭（workerCleanup fd 处理），
  因此 `CVE-2026-163729` 的 PoC 每个 active 测试使用独立会话。
- **fd 0 复用（`CVE-2026-163730`）**：`resetWorkerData()` 把 `socketConnection`/`passiveListeningSocket` 初始化为 0 而非 -1，
  失败的 active 数据 worker teardown 会执行 `close(0)`（容器内 fd 0 为 stdin `/dev/null`）。两次失败 `PORT` 即可让
  未认证连接接管另一个已登录的 client slot；该缺陷会改变服务端的 fd 分配，**重跑 `CVE-2026-163730` 前请重启容器**。
- **`CVE-2026-163728` 的资源占用**：触发需要较大的目录列表，PoC 会在 HOME 下用 `MKD` 新建 12000 个长名子目录（容器内残留可忽略；
  重跑前重启容器可恢复初始状态），抓包文件也较大（约 50 MB）；同时该 PoC 通过宿主 `/proc` 读取 `uFTP` 进程 `VmRSS` 来观测泄漏，
  需在运行容器的同一宿主上执行。
- **`CVE-2026-163725` 的夹具**：其 PoC 需要 `HOME` 下存在 4095 字节（`PATH_MAX-1`）目录且其中有一个目录项；该类目录项无法经 FTP 层创建（`getSafePath()` 自身按 `PATH_MAX-1` 截断），PoC 会在容器内用 `docker exec` 相对路径放置深目录树与 255 字节名条目夹具，并在触发时让服务子进程崩溃一次（PID 1 父进程自动重生）；无 docker CLI 时 PoC 返回 `UNVERIFIED`。重跑前请重启容器。
- **`CVE-2026-163724` 的残留**：PoC 会在 HOME 下用 `MKD`+`CWD` 连建 10 层深目录（每级 218 字节名），用于构造 >2048 字节的路径回显；
  重跑可继续（`MKD` 返回 550 也能走完），重启容器可清理。
- **`CVE-2026-163727` 有状态**：失败登录记录（`loginFailsVector`）按 IP 保存、60 s 窗口；PoC 先做同秒 burst 再拆秒绕过，
  同一次容器内重复运行会因残留记录导致对照组不再触发封禁，**重跑前请重启容器**。
- **`SITE CHMOD` 的 550 回包（`CVE-2026-163721`）**：默认配置未设 `USER_NAME_OWNER_x`/`GROUP_NAME_OWNER_x`，
  `setPermissions()` 的 `ownerShip.ownerShipSet == 0` 使 `returnCodeSetOwnership != 1` 恒成立，所以即使 `chmod()`
  已经成功执行，服务端仍回 `550 Some errors occurred while changing file permissions.`（不存在的目标回
  `550 chmod no such file` 可区分）；判定以宿主观测到的文件权限变化为准，详见 `REPORT-CVE-2026-163721.md` §7。
- 容器内服务以 root 运行，`USER_0` 未配置 `USER_NAME_OWNER`/`GROUP_NAME_OWNER`（uid/gid 0 → 权限检查对认证用户全放行），
  这是为了稳定复现路径类缺陷，不代表真实部署的文件系统权限。
- **`CVE-2026-163719` 需调小运行配置参数**：镜像默认 `MAXIMUM_ALLOWED_FTP_CONNECTION=50`、
  `MAX_CONNECTION_NUMBER_PER_IP=10`、`IDLE_MAX_TIMEOUT=330`；Docker 发布端口经 NAT 使宿主机所有连接在 uFTP 看来同源
  （实测 `::ffff:172.17.0.1`），单机受每 IP 10 条限制，只能占 10/50 槽位。故该 PoC 用只读挂载配置副本设
  `MAXIMUM_ALLOWED_FTP_CONNECTION=10`（代码缺省值）与 `IDLE_MAX_TIMEOUT=8`（缩短等待），镜像与 digest 未改；
  重跑前建议重启容器。

- **`CVE-2026-163720` 的线程复用竞态（需 docker CLI）**：PoC 在会话内单段流水线发送 `PASV\r\nPASV\r\n` 并用 `LIST` 驱动并发 worker，随后观测到控制线程 `pthread_join` 死锁（新连接收不到 `220`），约 60 s 后 watchdog `exit(98)` 且 PID 1 父进程重生新子进程（子进程 PID 变化）。本镜像未启用 `OPENSSL_ENABLED`（`AUTH TLS` 502），公告所述 SSL 对象 double-free 崩溃路径不在本构建内；实测危害为死锁 DoS + watchdog 杀死并重生服务子进程（另有 worker 线程/passive 监听端口泄漏）。触发对时延敏感、迭代上限 60 轮，重跑前请重启容器。

## 安全声明

- 镜像内使用**弱默认口令**（`alice` / `alicepass`），仅供本地隔离实验使用；
  **严禁**把容器或发布的端口暴露到公网或不可信网络（默认 `-P` 会发布到宿主所有接口；切勿这样在不可信环境使用）。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163723 | PASS | 332 | evidence/CVE-2026-163723.pcap | poc/cve-2026-163723.py | REPORT-CVE-2026-163723.md | auth alice@HOME=/srv/home; controls denied (550): ../../srv/other, ../outside, ../../srv/outside, RETR ../../srv/outside/flag.txt; CWD /2 -> pwd=/2 lists+RETR /srv/home2/secret.txt; STOR/RETR/DELE /srv/home2/leak-RV-ad7e1bddecc3eb22fbb66215.txt ok; CWD link -> pwd=/link lists+RETR /srv/outside/flag.txt |
| CVE-2026-163732 | PASS | 139 | evidence/CVE-2026-163732.pcap | poc/cve-2026-163732.py | REPORT-CVE-2026-163732.md | authenticated alice session: REST 5 -> 350; RETR without PASV -> 425 Use PORT or PASV first; next RETR alice_note.txt returned b'me alice\n' (silently omitted first 5 bytes of b'welcome alice\n') with 226 success; following RETR returned full content again; fresh-session control returned b'welcome alice\n' |
| CVE-2026-163729 | PASS | 107 | evidence/CVE-2026-163729.pcap | poc/cve-2026-163729.py | REPORT-CVE-2026-163729.md | authenticated alice session: LIST without data setup -> 425; PORT and EPRT to arbitrary non-peer target 172.18.233.174:39611/39612 -> 200 connection accepted; uFTP server (container) connected outbound to the PoC listener and pushed the LIST payload (alice_note.txt listing) to the attacker-chosen host/port |
| CVE-2026-163728 | PASS | 209789 | evidence/CVE-2026-163728.pcap | poc/cve-2026-163728.py | REPORT-CVE-2026-163728.md | authenticated alice session; 12000 long-named subdirs created via MKD; control completed LIST x2 delta=0 kB (freed/reused); 4 aborted-LIST cycles (PASV + LIST never read + disconnect) grew server RSS 9920 -> 17436 kB (+7516 kB, per-cycle [152, 1752, 2976, 2636] kB); directory-list allocations are never freed on worker cancellation |
| CVE-2026-163730 | PASS | 248 | evidence/CVE-2026-163730.pcap | poc/cve-2026-163730.py | REPORT-CVE-2026-163730.md | 2 failed active PORT data-worker teardowns close(0) (resetWorkerData zeros fds instead of -1); victim=bob session V on slot0/fd0 had its TCP socket closed by the 2nd close(0) but stayed authenticated; hijack sessions C/D never sent USER/PASS and got NOOP 200, PWD 257, SYST 215, PASV+LIST victim home (secret.txt listed), PASV+RETR secret.txt -> b'TOP-SECRET sibling-home file outside alice home\n'; unauthenticated control -> 530 |
| CVE-2026-163724 | PASS | 93 | evidence/CVE-2026-163724.pcap | poc/cve-2026-163724.py | REPORT-CVE-2026-163724.md | authenticated alice session: short PWD reply exact (34 bytes); 10-level 2190-byte path; PWD reply 2223 bytes equals expected length but first differs at offset 2052 with stack bytes b'aaaa\x00\x00\x95J\xe4\xfc\x7f\x00\x00\xc8\xcd\xa4\xd42c\x00\x00 \xc0\xe9M\x02s\x00' (snprintf(theBuffer,2048) truncation + copy loop to untruncated return length); MKD existing long path reply 2226 bytes first differs at 2082 |
| CVE-2026-163727 | PASS | 227 | evidence/CVE-2026-163727.pcap | poc/cve-2026-163727.py | REPORT-CVE-2026-163727.md | same-second burst: 11 failed PASS -> 11th returned lockout ('430 Too many login failure detected...', burst in 0.004s); then 12 failed logins each in a different wall-clock second (12 > MAX_CONNECTION_TRY_PER_IP=10) all returned '430 Invalid username or password', no lockout (failTimeStamp differs so strcmp on the non-NUL-terminated 16-byte ::ffff:127.0.0.1 ipAddress never matches) |
| CVE-2026-163721 | PASS | 47 | evidence/CVE-2026-163721.pcap | poc/cve-2026-163721.py | REPORT-CVE-2026-163721.md | auth alice@HOME=/srv/home; controls refused: unauth SITE CHMOD 530, SIZE ../target/traverse_probe.txt 550, CWD ../target 550, SITE CHMOD ../target/nope-RV-7bea902c8a74c4748253dfdc.txt '550 chmod no such file'; SITE CHMOD 777 ../target/traverse_probe.txt -> server reply '550 Some errors occurred while changing file permissions.' BUT host file mode 0o644 -> 0o777; SITE CHMOD 751 ../../srv/target/traverse_probe.txt -> host mode 0o644 -> 0o751 (setPermissions() concatenates HOME + raw arg, no getSafePath()) |
| CVE-2026-163725 | PASS | 59 | evidence/CVE-2026-163725.pcap | poc/cve-2026-163725.py | REPORT-CVE-2026-163725.md | authenticated alice session on /srv/home: home STAT . ok; control STAT -a on 4095-byte (PATH_MAX-1) empty dir answered 2 matches (3-byte overflow, no crash); control 255-byte name in shallow dir listed normally; planted 255-byte entry inside the 4095-byte dir (input path of the overflow = 4095+1+255=4351 bytes, 256 bytes past thePathToCheck[4096] on the stack); single command 'STAT d00aaaaaaaaaaaaaaaaaaaaa...' (len 4090) -> reply stopped after '213-Status follow:' and connection EOF, uFTP child pid [7]->[98] (crash + PID-1 parent respawn), server accepts new 220 afterwards |
| CVE-2026-163719 | PASS | 297 | evidence/CVE-2026-163719.pcap | poc/cve-2026-163719.py | REPORT-CVE-2026-163719.md | control: 2 idle logged-in sessions closed by server timeout after 9.9s when no keepalive traffic (selectWait()==0 -> checkClientConnectionTimeout); trigger: 9 idle + 1 keepalive (NOOP every 2.5s) filled all 10 slots, after 13.0s (> IDLE_MAX_TIMEOUT=8s) all 9 idle sessions still open; DoS: 11th client refused with '10068 Server reached the maximum number of connection, please try later.'; recovery: after keepalive stopped, idle sessions closed after 10.0s and new client accepted (220/230/257) |
| CVE-2026-163720 | PASS | 309 | evidence/CVE-2026-163720.pcap | poc/cve-2026-163720.py | REPORT-CVE-2026-163720.md | uFTP 4.1.0 (no OPENSSL_ENABLED) plaintext FTP: pipelining 'PASV\r\nPASV\r\n' in one TCP segment and LIST drove the duplicated workers (2x226 in 0/1 rounds); after the trigger, a fresh pipelined PASV/PASV segment again produced >=2 concurrent data-channel workers on the SAME client slot (attempt0: 227x2 accept_workers 0->2 tasks=4 tids=774,775) = handleThreadReuse async threadHasBeenCreated race; control: single/sequential PASV only 1 worker, 3 control sessions kept server responsive; at iteration 0 the control thread deadlocked (fresh connection accepted but no 220 banner; all clients DoS); ~60 s later watchdog exit(98) killed the uFTP child and the PID-1 parent respawned it: child pid [7]->[739]; new child serves 220/230/257 again. NOTE: this build lacks OPENSSL_ENABLED so the CVE's SSL SSL_free double-free/UAF itself is compiled out; the race and a shared-slot deadlock/respawn impact are reproduced without TLS. |
| CVE-2026-163731 | PASS | 147742 | evidence/CVE-2026-163731.pcap | poc/cve-2026-163731.py | REPORT-CVE-2026-163731.md | authenticated alice; fixture /srv/home/uaf731 with 12000 entries; control LIST=12000/12000 and LIST+NOOP@50ms=12000/12000 full; trigger LIST uaf731 then 'LIST .' after 50 ms -> data channel wrote only 6715/12000 entries while control claimed [12000] matches total = parseCommandList freed/reallocated listPath while the listing worker still used the raw listPath.text pointer (heap UAF; remaining entries built from freed/reallocated content and dropped); server stayed up |

总计 12 条：PASS=12 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
