# jssip 3.14.0 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159428 | PASS | 153 | evidence/CVE-2026-159428.pcap | poc/cve-2026-159428.py | REPORT-CVE-2026-159428.md | JsSIP 3.14.0 UA host: 普通 in-dialog BYE/NOTIFY → 481 且存活；call_id/from_tag/to_tag 拼接为 'constructor' 的 in-dialog BYE 命中 _findDialog → TypeError: dialog.receiveRequest is not a function；拼接为 'constructor' 的 in-dialog NOTIFY 命中 _findSession → TypeError: session.receiveRequest is not a function；两个 node 进程均 exit code=1，3.14.2 对照同报文 481 不崩；非空断言 7/7；nonce=RV-876458b9afd6f7ad3f8b389b |
| CVE-2026-158285 | PASS | 114 | evidence/CVE-2026-158285.pcap | poc/cve-2026-158285.py | REPORT-CVE-2026-158285.md | JsSIP 3.14.0 RTCSession._receiveNotify crash: 建立已确认会话后发送缺 Event 头的对话内 NOTIFY，UA 回 400 后抛未捕获 TypeError 'Cannot read properties of undefined (reading 'event')' → node 进程 exit code=1；对照：带 Event: dialog 的 NOTIFY → 489 且存活；3.14.2 同报文 → 400 Missing Event Header 且存活；非空断言 7/7；nonce=RV-d4db00b39ab86c707e87c313 |
| CVE-2026-155653 | PASS | 102 | evidence/CVE-2026-155653.pcap | poc/cve-2026-155653.py | REPORT-CVE-2026-155653.md | JsSIP 3.14.0 REFER Replaces CRLF injection: 已确认会话上的 REFER 的 Refer-To 携带百分号编码的 CRLF，接受转接后转出 INVITE 中出现注入头行 'X-Injected-Header: INJECTED-<nonce>'（Replaces: x@127.0.0.1 被截断并追加新头）；对照：合法 replaces → Replaces: abc@127.0.0.1 无注入；3.14.2 同报文 → 400 Invalid Replaces in Refer-To 且无转出 INVITE；非空断言 7/7；nonce=RV-d6e1169c550b3f8e0492959b |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付内容

- 镜像：`jssip:3.14.0`（role=repro），digest `sha256:a2eee82f636a7cbce5e2012fa6514b5c2377ddf9945a6fed69ffdd0f94b32fac`，
  最终体积 158,929,303 字节。
- 镜像 tar：在**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件名 `jssip_3.14.0.tar`，不含镜像前缀）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不要依赖 `.tar.sha256`）：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/*.tar   # 与 MANIFEST 的 tar_sha256 比对
  docker load -i /home/wsl/chat/docker_tar/jssip_3.14.0.tar
  docker images --format '{{.Repository}}:{{.Tag}}' | grep 'jssip:3.14.0'
  ```
- 瘦身审计（`slimming.profile=repro-rebuild`）：before 267,188,971 字节 → after 158,929,303 字节；
  手段：多阶段构建、scratch 运行时底座（只带 node 二进制与其共享库）、离线 npm tarball 组装依赖、
  删除 node_modules 里的 map/doc/test、去掉 npm/corepack/node 头文件、拷贝不回放多余层。
- 漏洞条目（详见各 `REPORT-*.md`）：
  - 种子 `CVE-2026-159428`（`_findDialog`/`_findSession` 原型链查找 → Node 进程崩溃）
  - 扩展候选 `CVE-2026-158285`（`_receiveNotify` 缺 Event 头 → 未捕获 TypeError）
  - 扩展候选 `CVE-2026-155653`（REFER 的 Replaces 百分号解码 CRLF 头注入）
  - 候选文档：`docs/CVE-2026-159428-nvd-candidates.md`

## 镜像里是什么

- 一个 Node.js 22 容器，`8000/tcp` 上同时提供：
  - HTTP 状态面：`GET /healthz`、`GET /state`（JSON）
  - SIP-over-WebSocket 中继：`ws://<host>:<port>/<victim>/sip`（远端/攻击者入口）、
    `ws://127.0.0.1:8000/<victim>/ua`（容器内 UA 连接）
- 三个由 `hub.js` 启动的 victim 子进程（每个是一个内嵌 JsSIP UA 的 Node 进程，无 `uncaughtException` 兜底）：
  - `vuln_dialog`：JsSIP **3.14.0**（受影响）
  - `vuln_session`：JsSIP **3.14.0**（受影响）
  - `fixed`：JsSIP **3.14.2**（修复版对照）
  - UA 使用 `@roamhq/wrtc` 提供 WebRTC `RTCPeerConnection`；来话自动 `answer()`（无媒体），
    收到 REFER 自动 `accept()`（呼叫转移）。
- 依赖：`jssip@3.14.0`、`jssip_fixed`（npm 别名 `jssip@3.14.2`）、`ws@8.23.4`、`@roamhq/wrtc@0.10.0`。

## 启动

```bash
docker run -itdP --name jssip-159428 jssip:3.14.0      # 或 bash "$KIT/scripts/run-app.sh" jssip:3.14.0 jssip-159428
PORT=$(docker port jssip-159428 8000/tcp | head -1 | sed 's/.*://')
curl -s --noproxy '*' "http://127.0.0.1:$PORT/healthz"
```

- **`-P` 每次重建都会分配新的宿主机端口**，用 `docker port` 现查；访问本地端口要加 `--noproxy '*'`（宿主有全局代理时）。
- 默认凭据：**无**（UA `register: false`，状态面与中继均无认证）。

## 一键验证（应看到什么）

`GET /healthz` 返回 200 JSON，例如：

```json
{"status":"ok","nonce":"","victims":{"vuln_dialog":{"jssip_version":"3.14.0","alive":true,"ua_connected":true}, ...},
 "all_alive":true,"service":"jssip-ua-host","runtime":"node+wrtc","server_time":"..."}
```

- 正常启动后三个 victim 都 `alive=true`、`ua_connected=true`。
- `GET /state` 额外带每个 victim 的 stderr 尾部与最近收发的 SIP 帧（取证用）。
- 漏洞 PoC 在 `poc/`，用 `repro-verify.sh` 跑（见各报告 §4）。PoC 会向 `/<victim>/sip` 发 SIP 帧；
  触发崩溃型漏洞后对应子进程退出（`alive=false`、`exit.code=1`），**容器本身仍在**（hub 与 `fixed` 存活）。
- 一次容器运行只能崩溃一次：再验证其他条目请 `docker rm -f` 后重新 `run-app.sh` 起新容器（端口会变）。

## 已知现象（不是坏的）

- 崩溃后 `vuln_dialog` / `vuln_session` 不会自动重启（无 supervisor），`/healthz` 仍返回 200（hub 存活），
  `all_alive` 变 `false`、`crash_count` 变 1。这是刻意的取证设计。
- `CVE-2026-158285`（缺 Event 的 NOTIFY）与 `CVE-2026-155653`（REFER CRLF）**需要先建立一条 CONFIRMED 会话**
  （PoC 会自己发 INVITE → 200 → ACK）。直接发对话内 NOTIFY/REFER 只会得到 481/403，属正常。
- 日志里能看到 JsSIP 的 `window.RTCPeerConnection` 兼容设置（Node 里没有 `window`，victim 把 `window` 与
  RTCPeerConnection 接到 `@roamhq/wrtc`）。
- 媒体：只做信令，不采集音视频（`mediaConstraints` 全 false；`offerToReceiveVideo` 只是为了让 offer 有 m 行）。

## 安全声明

- 实验环境：**没有任何认证**，`8000/tcp` 上的状态面与 SIP 中继对任何能访问端口的人开放。
- 默认 `-P` 会把端口发布到宿主所有接口，**严禁暴露到公网/不可信网络**；只在隔离实验网使用。
- 容器以 uid 1000 运行，scratch rootfs，无 shell；不要给它加 `--privileged`/`--cap-add`/`--device` 或挂 docker.sock。

## 这个环境不展示什么（边界）

- 不是完整固件/整机仿真：只是一个最小的 Node.js JsSIP 宿主 + SIP-over-WS 中继，无真实 SIP 服务器/代理。
- 真实部署里 SIP 服务器在远端；这里"远端中继 + 状态面"在同一容器同一端口（简化实现）。
- 只用信令、无媒体（不验证 ICE/媒体面）；WebRTC 用 `@roamhq/wrtc` 而非真实浏览器。
- 不覆盖初始 INVITE/WebRTC 媒体路径、`Event: refer` 的 NOTIFY 分支、事务表（`_transactions.*`）原型键路径。
- 过固定对照用的是 JsSIP **3.14.2**（镜像内 `fixed` victim），不是 3.14.1。
- 不评 CVSS，不证明下游对注入头的处理后果。
