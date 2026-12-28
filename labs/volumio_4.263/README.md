# Volumio (volumio3-backend) 4.263 —— CVE-2026-160415 复现镜像 / 交付包

本目录是交付根目录：一个 Volumio 后端 **volumio3-backend@bfc5bc2**（漏洞修复前，对应 NVD 报告的
「Volumio < 4.264」，按受影响区间标注 `4.263`）的最小复现镜像（`role=repro`），以及种子
**CVE-2026-160415** 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160415.md`
- PoC：`poc/cve-2026-160415.py`；证据：`evidence/CVE-2026-160415.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160415-nvd-candidates.md`（`selected=0`，见下）

## 漏洞一句话

Volumio 后端（port 3000）的 Socket.IO `callMethod` 事件处理器（`app/plugins/user_interface/websocket/index.js`
L329-344）**未做任何认证**就调用 `commandRouter.executeOnPlugin(category, name, dataJson.method, dataJson.data)`；
`system_controller/system` 插件的 `setTimezone()`（L1696-1726）把 `data` 直接拼进
`execSync('/usr/bin/sudo /bin/ln -s /usr/share/zoneinfo/' + data + ' /etc/localtime')` 等 shell 命令，
`setHostname()`（L486-539）把 `hostname` 拼进 `exec('/usr/bin/sudo /bin/hostname ' + newhostname)`。
未认证攻击者发送特制 `callMethod` 即可在目标上执行 shell 命令（以 uid 1000 `volumio` 身份，可配合无口令 sudo）。
上游修复提交 `96d25e92be38`（2026-12-10，"fix(security): no shell for client-controlled values in exec calls"）。

## 镜像

- 交付镜像 tag：`volumio:4.263-w001`（无前缀，沿用既有项目镜像命名惯例；配置的 image_prefix 前缀约定不适用于本镜像，
  `export-image.sh` 因此给出过前缀警告，属于预期）
- digest：`sha256:5556b4e36314794d3fa0fcceabb82a2830c23366b48e52624700a50cc356a652`
- 大小：216,407,366 字节（瘦身前 baseline 254,192,026 → 最终 216,407,366；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`debian-bookworm-slim-runtime-base`、
  `node-runtime-binary-only-copy`、`drop-npm-cli-and-npm-cache`、`apt-no-install-recommends`、
  `same-layer-cleanup`、`copy-chown-no-chown-layer`）
- 来源/构成：多阶段构建——builder 用 `node:22-bookworm-slim` 安装 `express` + `socket.io@2.5.1`；
  runtime 用 `debian:bookworm-slim` + `sudo` + `libstdc++6` + 从 builder 拷贝的 `/usr/local/bin/node`
  与 `/opt/volumio-app/node_modules`（不带 npm CLI / npm 缓存）。
- **漏洞代码逐字拷贝（verbatim）** 自 `volumio/volumio3-backend@bfc5bc242ecdc0e4bdda1dd5eadf831638dd0a94`
  （2026-11-26，pre-fix）：
  - `app/plugins/user_interface/websocket/index.js` L25-33 / L329-344（socket.io 初始化 + `callMethod` 处理器）
  - `app/index.js` L1090-1102（`executeOnPlugin`）
  - `app/plugins/system_controller/system/index.js` L29-35 / L486-539 / L1696-1726（构造函数 / `setHostname` / `setTimezone`）
  其余（express HTTP 服务、插件注册表、logger/config 内存 stub、`uncaughtException` 处理器）是最小脚手架。
  构建材料归档在兄弟目录 `../volumio_4.263_build/`。

### 容器内服务

| 项 | 值 |
|---|---|
| 端口 | 3000/tcp（HTTP + Socket.IO，socket.io v2 / engine.io v3） |
| 启动命令 | `/usr/local/bin/node /opt/volumio-app/app.js` |
| 运行用户 | `node` 以 root 运行；子进程以 `volumio`（uid 1000，`NOPASSWD` sudo）执行（与上游一致） |
| 认证 | **无**（Socket.IO 监听器未做认证；这是被复现的漏洞前提） |
| UI 落点 | `GET /` 返回 `/volumio/http/www/index.html`（属 `volumio:volumio`，PoC 注入命令以此为写入落点） |
| 环境变量 | `VOLUMIO_ACTIVE_UI_PATH=/volumio/http/www`（`GET /?*` 的 UI 目录） |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum *.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':4\.263-w001$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name volumio-w001 -p 127.0.0.1::3000 volumio:4.263-w001
PORT=$(docker port volumio-w001 3000/tcp | head -1 | sed 's/.*://')
sleep 1
curl -s --noproxy '*' "http://127.0.0.1:$PORT/"   # 应返回 VOLUMIO-LAB-UI-ORIGINAL 的 UI 占位页
```

> `-P` 也会每次重新分配端口，且默认发布到宿主所有接口；**请显式用 `-p 127.0.0.1::3000`**。

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/volumio_4.263
PORT=$(docker port volumio-w001 3000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-160415.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
# 或带抓包与 MANIFEST 回写（注意：PoC 以「原始 UI 页」为对照组，需新容器；重复验证前先重建容器）：
docker rm -f volumio-w001; docker run -d --name volumio-w001 -p 127.0.0.1::3000 volumio:4.263-w001
PORT=$(docker port volumio-w001 3000/tcp | head -1 | sed 's/.*://')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160415.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-160415 \
    --capture-port "$PORT" --update-manifest --force
```

预期：5 条断言全部 `[PASS]`，最后一行
`REPRO_VERDICT: PASS 未认证 socket.io callMethod -> system_controller/system 命令注入: ...`。
验证完 `docker rm -f volumio-w001`。

## 已知现象 / 非直觉的坑

- **必须是新容器**：PoC 的对照 0/1 断言「触发前 `GET /` 是原始 UI 页」，注入成功后
  `/volumio/http/www/index.html` 被改写，旧容器上重跑会因对照组不成立而 FAIL。重复验证前请重建容器。
- **`timedatectl: command not found`**：镜像内无 systemd，`setTimezone` 的 `timedatectl` 分支报错；
  1 秒后重试的 `setTimeout` 抛出的未捕获异常会被 `uncaughtException` 处理器记录（日志有
  `WARNING: uncaughtException (process kept running ...)`），**不影响功能与复现**。
- **`setHostname` 改不了容器内核 hostname**：容器无 `CAP_SYS_ADMIN`，`/usr/bin/sudo /bin/hostname <x>`
  会打印 "you must be root to change the host name"，但 `;` 之后的注入命令照常执行。
- **异步写入时序**：`setHostname` 走 `exec` 回调链，触发后第一次 `GET /` 可能仍是上一次内容，
  0.2 秒后再取即看到注入结果（PCAP 里能看到 81→83 是旧内容、91→93 是新内容）。
- **`id` 输出 `uid=1000(volumio)`**：即上游 `execSync(..., {uid:1000, gid:1000})` 的降权 uid。
- 容器首次启动约 1 秒内可能拒绝连接，稍等再请求。

## 安全声明

**本镜像的 UI/文件/数据都是合成测试夹具，且该服务故意不带任何认证、带无口令 sudo。不要把镜像发布到
公网或不可信网络，只在本机 `127.0.0.1` 验证；验证完 `docker rm -f volumio-w001`。**

## 这个环境不展示什么（边界）

- 这是**最小复现 harness**：逐字拷贝了上游 `callMethod`→`executeOnPlugin`→`setTimezone`/`setHostname`
  的漏洞代码并用真实 socket.io v2 挂载，但**不含完整 Volumio OS**（插件管理器、MPD/ALSA、`/data`、
  systemd、完整插件生态）。真实设备上的可利用性应更接近（同一代码路径）。
- 只测了报告点名的 `setTimezone()` 与 `setHostname()` 两个方法（均 PASS）；其它插件方法未测。
- 只用了 engine.io v3 **polling** 传输（未测 websocket 传输）；socket.io v2 的 `callMethod` 监听与传输无关。
- 未构建/未验证修复版本（`96d25e9` 之后）；按上游 diff，修复版会对 `setTimezone` 加时区白名单并改用
  `execFileSync`，对 `setHostname` 过滤控制字符并改用 `execFile`。
- 版本号 `4.263` 是按报告「Volumio < 4.264」取的标签（仓库 `package.json` 版本为 `2.0.0`，源码取自
  remediation 指向的 pre-fix 提交 `bfc5bc2`）；未核实 4.264 的具体打包版本号。
- 扩展检索：`nvd-search.sh --seed CVE-2026-160415` 返回
  `NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg keyword=volumio`（NVD 网页未解析出链接 →
  降级 NVD API keywordSearch；CVE.org 补全 CPE；仅命中种子自身，候选 0 条、selected=0），因此
  **没有扩展候选复现**；明细见 `docs/CVE-2026-160415-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160415 | PASS | 97 | evidence/CVE-2026-160415.pcap | poc/cve-2026-160415.py | REPORT-CVE-2026-160415.md | 未认证 socket.io callMethod -> system_controller/system 命令注入: setTimezone 注入后 GET / 返回 nonce=RV-c426b6a630237b94ff9efdb3 与 uid=1000(volumio); setHostname 注入后 GET / 返回 lower(nonce); 对照: 触发前及合法 setTimezone('UTC') 后 GET / 仍为原始 UI 页 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
