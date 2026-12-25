# DStarGateway 1.0 —— 复现镜像 + CVE-2026-158299 复现交付

本目录是交付根目录。包含一个基于上游 `F4FXL/DStarGateway` **git tag `v1.0`** 真实源码
（`make DStarGateway/dstargateway`，Ubuntu 22.04 / g++ 11，boost header + libcurl）构建的
最小复现环境（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158299`（CWE-248，CVSS 3.1 **7.5 HIGH**）：DStarGateway 0.5 至 1.0 的
  `CStringUtils::stringToPort()`（`BaseCommon/StringUtils.cpp` L40-52）对全数字字符串直接
  `boost::lexical_cast<unsigned int>()`。端口 `4294967296` 及以上超出 `unsigned int`，抛
  `boost::bad_lexical_cast`；调用点 `DStarGatewayThread::processIrcDDB()`
  （`DStarGatewayThread.cpp` L814-840，DExtra / DPlus 的 NAT traversal 分支）没有捕获该异常，
  异常逃出网关线程触发 `std::terminate()` → `CDStarGatewayApp::terminateHandler()` 打印
  `Unhandled ex bad lexical cast: ...` 并 `exit(2)`，网关进程终止。
  触发条件是**任意未认证的 ircDDB IRC 用户**向网关昵称发一条私信：
  `PRIVMSG <gatewayNick> :NATTRAVERSAL_DEXTRA4294967296`（DPLUS 同理）。
  - 受影响：0.5 – 1.0；修复：上游 master commit `55e493e`（"Limit NAT traversal ports to five
    digits"，`stringToPort()` 增加 `ls.length() <= 5U` 判断，随 v1.1 发布）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-158299.md`
- PoC：`poc/cve-2026-158299.py`
- 证据：`evidence/CVE-2026-158299.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-158299-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 2 / 候选 1 / 已选 0；
  NVD 网页搜索不可用降级 NVD API，CVE.org 补全种子 CPE，通道 `api+cveorg`）
- 镜像 tar：`dstargateway_1.0.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158299 | PASS | 26 | evidence/CVE-2026-158299.pcap | poc/cve-2026-158299.py | REPORT-CVE-2026-158299.md | IRC user uRV-20d7af6f2b822e0c15441184 sent PRIVMSG dgwuser-4 :NATTRAVERSAL_DEXTRA4294967296 over the published ircDDB port; gateway process exited rc=2 with uncaught boost::bad_lexical_cast ("Unhandled exception occured bad lexical cast: source type value could not be interpreted as target \|\| Unhandled ex bad lexical cast: source type value could not be interpreted as target"); benign control NATTRAVERSAL_DEXTRA44444 kept gateway alive |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum dstargateway_1.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i dstargateway_1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'dstargateway:1.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `dstargateway:1.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `ubuntu:22.04`（经本机加速器 `docker.1ms.run` 拉取），multi-stage 构建。
  builder 阶段 `COPY` 上游 **git tag `v1.0`** 源码（commit `b04b636`）并
  `make DStarGateway/dstargateway`；runtime 阶段只留 `/usr/local/bin/dstargateway`、
  `Data/`（音色/主机文件，520K）、配置与 harness。
- `/etc/dstargateway/dstargateway.cfg`：最小配置 —— callsign `N0CALL`，`[ircddb_1]`
  `hostname=127.0.0.1`（ircDDB 端口 9007 是 `DStarGatewayApp.cpp` L318 硬编码的），
  `username=DGWUSER`；`Repeater_1` type=`hb`（网关要求至少一个 repeater 才能启动，
  HB 监听 127.0.0.1:20010）；DExtra / DPlus / DCS / XLX 启用但 `hostfileUrl=` 为空（离线）；
  `displayLevel=info`、`logIRCDDBTraffic=true`。**没有改动任何上游源码逻辑。**
- `/opt/harness/ircddb_sim.py`：容器内 **ircDDB IRC 网络模拟器 + 网关进程监管**（镜像自带，
  原来这一侧是公网 ircDDB IRC 服务器）：
  - `127.0.0.1:9007`：给 DStarGateway 的 ircDDB 客户端连接（IRC server 侧，处理 PASS/NICK/USER、
    001/004、JOIN #dstar、WHO、PING/PONG）；
  - `0.0.0.0:6667`（`EXPOSE 6667`，发布到宿主）：给“ircDDB IRC 用户”的连接，即攻击面；
  - 把一个 IRC 用户发给网关昵称的 PRIVMSG **原样**转发给网关连接
    （`:<nick>!<user>@<host> PRIVMSG <gatewayNick> :<text>`）；
  - 网关子进程退出时向所有 IRC 用户发 server NOTICE
    `:ircd.test NOTICE <nick> :GATEWAY_PROCESS_EXITED rc=<rc> detail=<异常行>`；
    连接断开时发 `GATEWAY_IRC_LINK_CLOSED nick=<gwNick>`。**harness 不会杀网关**，只做观察与上报；
  - 网关退出后 harness（PID 1）保持运行，所以发布端口仍可查询崩溃结果；要复位请
    `docker restart <容器名>`。
- 镜像约 111MB，tar 约 114MB。

## 启动与访问

```bash
# 推荐：只绑定宿主机 127.0.0.1（安全，PoC 走 loopback 抓包）
docker run -d --name dstargw-cve158299 -p 127.0.0.1:16667:6667 "$IMG"
docker port dstargw-cve158299          # 6667/tcp -> 127.0.0.1:16667（端口自定）
docker logs -f dstargw-cve158299       # 可见 IRC 模拟器与网关日志
```

> 也可以用 kit 的 `run-app.sh`（内部 `-itdP` 随机端口），但 `-P` 会把端口发布到宿主所有接口
> ——见下方安全声明。端口每次 `docker run` 都可能不同，用 `docker port <容器名>` 现查。

网关约 7–10 秒完成启动并连上模拟的 ircDDB 网络，日志出现
`IRCDDBApp::setCurrentNick dgwuser-N`、`JOIN :#dstar` 即就绪（PoC 自己会轮询 WHO 等它出现）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST；需要 kit 的 `repro-verify.sh`）：

```bash
cd <交付目录>
PORT=16667   # 与上面 -p 的宿主端口一致
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158299.py \
    --target 127.0.0.1:$PORT --cve CVE-2026-158299 \
    --capture-port $PORT --iface lo \
    --project "$PWD" --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（无需抓包；每跑一次崩溃后要 `docker restart dstargw-cve158299`）：

```bash
REPRO_NONCE=RV-manual0001 python3 poc/cve-2026-158299.py --target 127.0.0.1:$PORT
# 末行应为 REPRO_VERDICT: PASS ... ；对修复版则应为 FAIL "...gateway stayed alive..."
```

## 默认凭据

**无认证** —— ircDDB IRC 用户不需要密码即可连接模拟 IRC 网络并给网关发私信（这正是攻击面）；
镜像内进程为 root。配置里的 `[ircddb_1] password=repro` 是网关自己 PASS 给 IRC 服务器的字符串，
模拟器不校验它。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **网关日志会刷 `IRCDDBApp: state=2 choose new 's-'-user`**：模拟 IRC 网络里没有真实 ircDDB
   数据库服务器（`s-` 用户），网关在等数据库初始化，与漏洞触发路径无关；正常现象。
2. **`Unhandled ex ...` 的异常文本里没有 "boost::bad_lexical_cast" 字样**：这台 Boost 版本
   `boost::bad_lexical_cast::what()` 是 `bad lexical cast: source type value could not be
   interpreted as target`。它确实是 `boost::bad_lexical_cast`：`stringToPort()` 里唯一的可能抛异常
   调用就是 `boost::lexical_cast<unsigned int>(ls)`，且网关 FATAL 日志
   `Exception raised in the DStar Gateway thread - "bad lexical cast..."` +
   `terminateHandler` 的 `Unhandled exception occured ...`/`Unhandled ex ...` + `exit(2)` 与
   源码路径完全一致。PoC 匹配 `bad lexical cast` / `bad_lexical_cast` 两种写法。
3. **网关进程退出后容器仍然是 Up**：这是 harness 故意保留（便于读取
   `GATEWAY_PROCESS_EXITED` 与日志）；此时再跑 PoC 会看到没有网关昵称而 UNVERIFIED，请
   `docker restart dstargw-cve158299` 复位。
4. **`docker logs` 里网关异常行带 `[sim] gw:` 前缀**：harness 把网关 stdout/stderr 原样转印并打前缀，
   不是网关输出被改写。
5. **PoC 的 IRC 昵称里嵌了 nonce**（如 `uRV-20d7af6f...`）：实测 nonce 通道；模拟器不强制 IRC 昵称长度。
6. **`/var/log/dstargateway/` 写日志**（`dstargateway.log`、`Links.log`），容器内可写。

## 安全声明（必读）

该镜像在容器内模拟了一个**无认证的 ircDDB IRC 网络**：任何能连到发布的 6667 端口的客户端都可以
冒充 IRC 用户给网关发私信并使网关崩溃。`docker run -P` 会把端口发布到宿主机所有接口。
**仅在隔离的本地实验网络使用，严禁暴露公网、办公网或任何不可信网络。** 建议始终
`-p 127.0.0.1:<端口>:6667`。用完及时 `docker rm -f dstargw-cve158299`。

## 这个交付不展示什么（边界）

- **ircDDB 网络是镜像内模拟器**，不是真实公网 IRC 网络：它接受任意 IRC 用户注册、不校验密码/昵称
  长度，并按标准 IRC 语义把 `PRIVMSG <gatewayNick> :<text>` 原样转给网关。真实世界里攻击者是同一个
  ircDDB IRC 网络上的普通用户，触发路径（网关 IRCDDB 客户端收到私信 → `msgQuery()` →
  `processIrcDDB()` → `stringToPort()`）与这里逐跳一致。
- **只实测了 CVE 描述的 DEXTRA 分支**（`NATTRAVERSAL_DEXTRA<port>`）；DPLUS
  （`NATTRAVERSAL_DPLUS<port>`）在源码里是相邻的同一调用模式（`DStarGatewayThread.cpp` L828-840），
  共享同一个 `stringToPort()`，但未单独抓包。DEXTRA / DPLUS 在配置里都启用，触发不依赖它们是否启用
  （`stringToPort()` 在 `m_dextraEnabled` 判断之前调用）。
- 只动态验证了 **1.0**；0.5–0.9 未构建/未实测（源码同一函数；公告覆盖 0.5–1.0）。
- 修复对照用的是上游 **master HEAD `ad34bba`（VERSION 1.1，含修复 commit `55e493e`）** 构建的
  非交付镜像（见兄弟目录 `dstargateway_1.0_build/docker/Dockerfile.fixed`）；对照结果：同一 PoC 对修复版报 FAIL
  "gateway stayed alive ... not vulnerable / fixed build"，网关日志显示
  `remote port 4294967296, but DExtra is Disabled`（`stringToPort()` 返回 0 而非抛异常）。
- 不覆盖：通过 NAT 打洞成功后的媒体面；DCS/G2/XLX/APRS/Remote 等其它子系统；
  IRC 层的 TLS/认证（ircDDB 用明文 TCP）；多 ircDDB 网络情形。
- 抓包在宿主 `lo` 上（连接 127.0.0.1 的发布端口），不含容器内 `127.0.0.1:9007` 的 ircDDB 链路。
- 扩展检索（NVD/CVE.org，见 `docs/CVE-2026-158299-nvd-candidates.md`）：命中 2、候选 1
  （CVE-2026-122992，被判 other-product 且 AV:N 但版本不匹配）→ **已选 0**，无扩展复现。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-158299.md` —— 漏洞复现报告（结论/环境/步骤/证据/对照/边界）
- `poc/cve-2026-158299.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-158299.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158299-nvd-candidates.md` —— 扩展检索候选文档
- `dstargateway_1.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

构建材料（上游源码 `src/`（v1.0）与 `src-fixed/`（v1.1）、`Dockerfile`、`Dockerfile.fixed`、
`build.sh`、`config/`、`harness/`、构建日志、修复对照输出、扩展检索 JSON）不在交付根目录，已归档到
兄弟目录 `dstargateway_1.0_build/`（`docker/`、`work/` 等，不删除）。
重新构建：`bash ../dstargateway_1.0_build/docker/build.sh`（会按 kit 配置的 image_prefix 给镜像打标签）。
