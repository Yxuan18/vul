# Kamailio 6.1.6 —— CVE-2026-159624（种子）与 CVE-2026-159625（扩展候选）复现环境

最小复现镜像（`role=repro`）：上游 Kamailio 6.1.6 源码（未打补丁）+ 一个最小 SIP 配置，覆盖两条
同产品漏洞（同一镜像、同一 digest）：

1. **CVE-2026-159624（种子）**：启用 `auth` 模块 SHA-512 digest（RFC 8760）认证与 `add_authinfo_hdr=1`。
   攻击者向 SIP UDP 5060 发 REGISTER，携带 `Authorization: Digest ... response="<128 个十六进制字符>"`
   的 SHA-512 响应：`hash_hex_len` 变成 128，而 `auth_check_response()` / `post_auth()` 的栈上缓冲仍是
   65 字节的 `HASHHEX_SHA256`；`calc_response_sha512()` 写入 129 字节 → 栈缓冲区溢出，命中栈金丝雀
   （`-fstack-protector-strong`）→ SIP worker `SIGABRT`，Kamailio 主进程 `terminating due to SIGCHLD`
   退出，容器入口脚本 0.3s 后重新拉起。
2. **CVE-2026-159625（扩展候选，`discovered_from: CVE-2026-159624`）**：启用 `imc` 模块（`db_mode=0`，
   纯内存）并把 `MESSAGE` 交给 `imc_manager()`。攻击者用 `#create <超长房间名>` 创建房间
   （800 字符 → 房间 URI 819 字节），再 `#invite <target> <同一房间名>`，被邀请请求以非 2xx 结束
   （本配置回环到自身并回 `404 Not Found`）→ `imc_inv_callback()` 把 819 字节 `room->uri`
   `strncpy` 进 256 字节的 `from_uri_buf[256]` → 栈金丝雀命中 → SIP worker `SIGABRT` → 主进程退出 →
   入口脚本重新拉起。

## 镜像与 tar

- 镜像：`kamailio:6.1.6`（digest `sha256:56fd3ee75c206c2bf246e0bf1d5f1e526f4a00f679e7cc542cd98021f0d6a03e`）
- 外部 tar：交付目录之外（`/home/wsl/chat/docker_tar/`；`tar_sha256`/`tar_bytes` 以 `MANIFEST.json` 为准）
- 导入与校验：

```bash
sha256sum /home/wsl/chat/docker_tar/*.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i /home/wsl/chat/docker_tar/<交付的 tar 文件>
docker images | grep kamailio               # 应见 kamailio:6.1.6
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：617521286（单阶段构建：debian:bookworm-slim + build-essential/bison/flex/libssl-dev
  工具链 + 13MB 源码包 + 编译产物）
- after_bytes：121766786（多阶段构建：运行阶段只留 `kamailio` 二进制 + 模块目录（含 `imc.so`）+
  配置/入口脚本 + `libssl3`）
- methods：`multi-stage-build`、`slim-base`、`drop-build-toolchain-and-source`、`apt-no-install-recommends`、
  `single-layer-apt-cleanup`、`drop-doc-man-info`、`drop-dpkg-md5sums`
- 瘦身后已在最终镜像（同一 digest）上重跑 `verify-image.sh` 与 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest

## 启动

```bash
# P 与 P+1 取两个相邻的空闲宿主端口（只绑 127.0.0.1）
docker run -d --name kamailio-cve-159624 \
  -p 127.0.0.1:18760:5060/udp -p 127.0.0.1:18761:2049/tcp kamailio:6.1.6
docker port kamailio-cve-159624
```

- 容器内 5060/udp = SIP 监听（`listen=udp:0.0.0.0:5060`，`children=1`，`disable_tcp=yes`）；
  `request_route` 先 `force_rport()`，REGISTER 走 `pv_www_authenticate("$td", "repropass", "0")`，
  失败则 `www_challenge("$td", "1")`（qop=auth，algorithm=SHA-512）
- `MESSAGE` 请求交给 `imc_manager()`：返回真（命令受理）回 `200 OK`，否则回 `404 Not Found`
  （`#invite` 的被邀请者 URI 用 `sip:target@127.0.0.1:5060`，回环到本机后正好拿到 404，进入
  `imc_inv_callback()` 的错误分支）；`#` 是 imc 默认命令前缀，`db_mode=0` 无需数据库
- 容器内 2049/tcp = Kamailio JSON-RPC over TCP（`jsonrpcs` `transport=8`），只给宿主侧 PoC 调只读的
  `core.ps` / `core.uptime` 观察进程集变化。
  **该端口是本地管理接口，启动时必须只绑 127.0.0.1；严禁暴露公网或不可信网络。**
- 容器入口 `/usr/local/bin/entrypoint.sh` 循环执行
  `/usr/local/sbin/kamailio -DD -E -f /usr/local/etc/kamailio/kamailio.cfg`（前台、日志到 stderr）。
  worker 崩溃 → 主进程退出 → 入口 0.3s 后重新拉起（便于复跑和观察 PID 变化）
- 无 root/特权需求，无 `--privileged`/`--cap-add`/`--device`/`--network host`
- 镜像内固定测试账号：username `1001`，realm `kamailio.local`（= To 域），口令 `repropass`
  （PoC 用它按 RFC 7616 计算合法 SHA-512 digest）。**该口令是复现用的弱测试凭据，仅限本机隔离复现**

## 一键验证

```bash
cd /home/wsl/chat/kamailio_6.1.6
KIT=/home/wsl/yixuan_skills/vul/kit
P=18760    # 与启动时一致（P+1 为 2049 的宿主端口；PoC 默认 rpc_port = SIP 端口 + 1）

# 直接跑 PoC（不抓包）
REPRO_NONCE=RV-localcheck python3 poc/cve-2026-159624.py --target 127.0.0.1:$P
# 末行应为：REPRO_VERDICT: PASS ...

# 扩展候选 CVE-2026-159625（imc 模块 #create/#invite 栈溢出）
REPRO_NONCE=RV-localcheck python3 poc/cve-2026-159625.py --target 127.0.0.1:$P

# 完整抓包验证（自动起停 dumpcap、校验 PCAP 含本次 nonce、回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159624.py \
  --target 127.0.0.1:$P --cve CVE-2026-159624 \
  --capture-filter "udp port $P or tcp port $((P+1))" \
  --project . --update-manifest --force

bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159625.py \
  --target 127.0.0.1:$P --cve CVE-2026-159625 \
  --capture-filter "udp port $P or tcp port $((P+1))" \
  --project . --update-manifest --force
```

PoC 行为：`core.ps`/`core.uptime` 取基线 → 对照 A（无条件 REGISTER → 401，挑战通告
`algorithm=SHA-512`）→ 对照 B（32 字符 response → 401，进程集不变）→ 对照 C（128 字符但摘要错误 →
401，进程集不变）→ 触发（新挑战 + 合法 128 字符 SHA-512 digest response → 无响应；进程集整体更换、
uptime 归零）→ 再发无条件 REGISTER 确认新实例仍 401。nonce 写进每个 SIP 请求的 Call-ID 与 cnonce，
PCAP 原始字节可检索。

CVE-2026-159625 PoC 行为：`core.ps`/`core.uptime` 取基线 → 对照 A（短房间名 `#create` + `#invite`，
进程集不变）→ 对照 B（`#members` 200 OK）→ 触发（800 字符房间名 `#create` + `#invite` → 两条命令
200 OK，随后 uac 回环收到 404 → 回调溢出 → 进程集整体更换、uptime 归零）→ 新实例 `#create` 确认恢复。

## 已知现象（不是坏了）

- **触发请求没有响应是正常的**：worker 在 `post_auth()` 里栈金丝雀命中后 SIGABRT，来不及回 401
- **`docker logs` 会出现 `*** stack smashing detected ***: terminated` 与
  `child process N exited by a signal 6` / `terminating due to SIGCHLD`，随后 `[entrypoint] kamailio
  exited with status 1, restarting in 0.3s`** —— 这就是崩溃-重启的原始证据
- **PoC 默认 rpc 端口 = target 端口 + 1**：`docker run -p 127.0.0.1:P:5060/udp -p 127.0.0.1:$((P+1)):2049/tcp`
  时必须用相邻端口；不满足时加 `--rpc-port <宿主2049端口>`
- **必须用合法 digest 才崩**：128 字符但摘要错误的 response 只会 401（`auth_check_response()` 的越界写
  在本镜像的 -O3 布局下只覆写函数内局部变量 `hent`，不命中金丝雀）；崩溃来自认证通过后的
  `post_auth()` 的 `rspauth[65]` 越界写（需要 `add_authinfo_hdr=1`）
- **`-fstack-protector-strong` 是构建前提**：它是 Debian/Ubuntu/RHEL 发行包的标准加固编译选项。
  未加该选项的默认 `make` 构建在本机实测不崩溃（越界写只破坏 callee-saved 寄存器），详见报告 §7
- 每次触发后容器内 Kamailio 会重启（约 0.3s），后续请求仍可用；`core.ps` 的 pid 会变
- 启动日志里 `auth: mod_init(): qop set, but nonce-count (nonce_count) support disabled` 是提示，
  不影响复现
- **imc 房间名要够长才崩**：本镜像编译布局下 `imc_inv_callback()` 的 `from_uri_buf`(rbp-0x340) 到
  金丝雀(rbp-0x38) 距离 776 字节；300 字符房间名（URI 319 B）实测只覆写相邻 `to_uri_buf`、不崩溃，
  800 字符（URI 819 B）稳定崩溃
- **`#invite` 的 target 用 `sip:target@127.0.0.1:5060` 回环到 Kamailio 自身**并得到配置的 `404`，
  因此日志里会出现 `failed to handle 'message'`（非命令 MESSAGE 走 imc_handle_message 找不到房间）；
  这是复现配置的正常现象
- imc `#create` 成功后会尝试向攻击者 From URI（`@kamailio.local`）发通知 MESSAGE，日志里会有
  `could not resolve hostname: "kamailio.local"` / `t_uac_prepare(): no socket found`，不影响复现
- **配置里 `imc_manager()` 必须用布尔判断**（`if (imc_manager())`）：Kamailio 配置表达式默认把函数
  返回值归一为 0/1，写 `imc_manager() < 0` 永远为假（会变成永远回 200 OK、不触发 404 路径）

## 边界（这个环境不展示什么）

- 只覆盖 UDP SIP；未覆盖 TCP/TLS、`auth_db`/`auth_radius`、`auth-int` qop、imc 的 `db_mode=2`
- 只验证 6.1.6（两条公告受影响区间的最后一个版本），未逐一构建 6.1.0–6.1.5
- 未验证官方修复版本（上游无 6.1.7 tag；master 已重构 RFC8760 代码）
- 只证明 worker 崩溃（DoS），未做代码执行利用
- 配置是复现用最小场景（单 worker、固定口令、无数据库），不代表默认发行配置；
  默认 `add_authinfo_hdr=0` 时 `post_auth()` 不计算 `rspauth`，不会从该路径崩溃；
  `imc` 模块默认不加载、`MESSAGE` 默认不进 `imc_manager()`
- CVE-2026-159625 的触发需要失败的被邀请事务（本环境用回环 404）；未测其它 4xx/5xx/408 路径，
  也未测房间名长度的精确阈值（只测 300 不崩 / 800 崩）
- 候选来自 NVD/CVE.org 关键词扩展（同产品 Kamailio、AV:N、版本匹配），详见
  `docs/CVE-2026-159624-nvd-candidates.md`；其余未选中候选未尝试

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159624 | PASS | 59 | evidence/CVE-2026-159624.pcap | poc/cve-2026-159624.py | REPORT-CVE-2026-159624.md | SHA-512 digest auth (128-char response) -> post_auth() calc_response_sha512() wrote 129 bytes into 65-byte HASHHEX_SHA256 rspauth -> stack canary abort; Kamailio process set rebuilt: pids [21, 22, 23, 24, 25, 26] -> [28, 29, 30, 31, 32, 33] (uptime 19 -> 2, down_seen=False); controls: 32-char response 401 + unchanged pids, wrong 128-char digest 401 + unchanged pids; nonce=RV-80c1037d7b1ed9930ebcdf26 |
| CVE-2026-159625 | PASS | 62 | evidence/CVE-2026-159625.pcap | poc/cve-2026-159625.py | REPORT-CVE-2026-159625.md | imc #create with 800-char room name (room uri len 819) + failed #invite (self-looped target answered 404) -> imc_inv_callback() strncpy() copied 819 bytes into 256-byte from_uri_buf -> stack canary abort; Kamailio process set rebuilt: pids [28, 29, 30, 31, 32, 33] -> [35, 36, 37, 38, 39, 40] (uptime 5 -> 1, down_seen=True); control short room name (uri len < 256) stayed 200 OK with unchanged pids; nonce=RV-73ec5d41da35ed6e886532f9 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
