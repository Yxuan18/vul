# needle 3.5.1 —— 复现镜像 + CVE-2026-163744 复现交付

本目录是交付根目录。包含一个基于 npm `needle` **3.5.1**（受影响版本）与
`needle@3.5.2`、`needle@3.5.3`（修复对照，同一镜像内另两套 `--prefix` 安装）的复现镜像（`role=repro`）与
6 条漏洞复现三件套（PoC / PCAP / 报告）：1 条种子 + 5 条 NVD/CVE.org 关键词扩展候选：

- 种子 `CVE-2026-163744`（CVSS 3.1 **7.5 HIGH**，CWE-248）：`needle` 在
  `lib/needle.js` `send_request()` 的响应处理里用普通对象做查表且不检查自有属性
  （`decompressors[headers['content-encoding']]`、`parsers[mime.type]`），
  `lib/decoder.js` 的 `StreamDecoder` 也依赖 `iconv.encodingExists(charset)`（对 `constructor`
  这类继承属性名返回 true）。恶意服务器只要把 `Content-Encoding` / `Content-Type` /
  `charset` 设为 `constructor`，请求方 Node.js 进程就会抛出未捕获 `TypeError` 并终止。
  修复版 3.5.2 增加了 `hasOwnProperty` 查表（`lookup()`）并把 charset 校验改为
  `iconv.getDecoder()` 实测。
- 扩展候选（`discovered_from: CVE-2026-163744`，详见 `docs/CVE-2026-163744-nvd-candidates.md`）：
  - `CVE-2026-163745`（5.3）：multipart 表单字段注入——固定公开 boundary
    `--------------------NODENEEDLEHTTPCLIENT` + 未转义字段名/CRLF；3.5.2 修复（随机 boundary + escape）
  - `CVE-2026-163746`（5.9）：`setup()` 把 URL 凭证写入调用方 `options` 对象，复用对象时泄漏 Basic 凭据
    给其它主机；3.5.2 修复（改局部变量）
  - `CVE-2026-163747`（5.3）：`should_proxy_to()` 把 NO_PROXY 模式匹配整个 URL，URL 中嵌入条目即可绕过
    环境代理；3.5.3 修复（按主机名匹配）
  - `CVE-2026-162145`（6.5）：`should_follow()` 对 Location 中制表符解析不一致（`url.resolve` vs
    `new URL`），`follow_if_same_host` 被绕过、跳到其它主机；3.5.3 修复
  - `CVE-2026-162146`（7.5）：解压后正文超过 Node 最大字符串长度（512 MiB brotli 炸弹）时
    `resp.body.toString()` 未捕获异常崩溃；3.5.3 修复

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-<id>.md` —— 每条 CVE 的漏洞复现报告（6 份）
- `poc/cve-<id>.py` —— 每条 CVE 可独立运行的 PoC（末行 `REPRO_VERDICT:`，6 份）
- `evidence/CVE-<id>.pcap` + `SHA256SUMS` + `MAP.tsv`（6 份 PCAP）
- `docs/CVE-2026-163744-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档
- 镜像 tar 为外部交付物，放在交付目录之外（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163744 | PASS | 312 | evidence/CVE-2026-163744.pcap | poc/cve-2026-163744.py | REPORT-CVE-2026-163744.md | needle 3.5.1: malicious responses with inherited names crash the requesting Node.js child (exit 1/1/1): Content-Encoding: constructor -> TypeError 'decompressor.on is not a function'; Content-Type: constructor -> TypeError 'parsers[mime.type].fn is not a function'; Content-Type: text/plain; charset=constructor -> TypeError 'codec.decoder is not a constructor' (StreamDecoder); control normal response exits 0 with body echo; needle 3.5.2 handles all four with exit 0; harness alive after crashes; nonce RV-070fc5ead8d09875031b25b9 echoed and observed in 8 malicious-server requests |
| CVE-2026-163745 | PASS | 246 | evidence/CVE-2026-163745.pcap | poc/cve-2026-163745.py | REPORT-CVE-2026-163745.md | needle 3.5.1 multipart: fixed public boundary --------------------NODENEEDLEHTTPCLIENT in a field value injected extra parts (user/injected/tail seen by target server) and a field name with quote+CRLF injected an X-Evil part header; needle 3.5.2 used a random boundary and escaped quote/CR/LF, so the same inputs produced only the single 'user' part; nonce RV-3ec3c63704cb23b0133c5dc2 echoed and seen on all multipart requests |
| CVE-2026-163746 | PASS | 210 | evidence/CVE-2026-163746.pcap | poc/cve-2026-163746.py | REPORT-CVE-2026-163746.md | needle 3.5.1 setup() writes URL credentials (needleuser) into the caller's options object: reusing that options object for a second request leaked Authorization Basic bmVlZGxldXNlcjpTM2NyM3QtUGFzcy0xNjM3NDY= to the attacker host (helper host got it too); control with a fresh options object sent no Authorization to the attacker; needle 3.5.2 kept credentials in locals (helper got Basic, attacker got none, options unchanged); nonce RV-b19aa7e61c0c6a801b3cd8ae on all 6 host requests |
| CVE-2026-163747 | PASS | 184 | evidence/CVE-2026-163747.pcap | poc/cve-2026-163747.py | REPORT-CVE-2026-163747.md | needle 3.5.1 with HTTP_PROXY=http://172.17.0.1:18991 NO_PROXY=internal.corp.example: normal URL went through the proxy, but URL /bypass?ref=internal.corp.example connected straight to the origin (proxy bypass, direct hit recorded); needle 3.5.3 sent both URLs through the proxy (no bypass); nonce RV-f3b24c31e5c3cf6b09177832 on all 4 lab requests |
| CVE-2026-162145 | PASS | 304 | evidence/CVE-2026-162145.pcap | poc/cve-2026-162145.py | REPORT-CVE-2026-162145.md | needle 3.5.1 follow_if_same_host=true: /plain Location http://172.18.233.174:18988/landed blocked (302) but /tab Location 'h<TAB>ttp://172.18.233.174:18988/landed?from=tab' was resolved by legacy url.resolve as a same-host relative path and then followed by WHATWG URL to the other host (HTTP 200 from landing server, path /landed?from=tab); needle 3.5.3 rejected /tab (302, no landing); nonce RV-7b3c6b2d0f8ab04e9a9b4737 on all 9 source/landing requests |
| CVE-2026-162146 | PASS | 336 | evidence/CVE-2026-162146.pcap | poc/cve-2026-162146.py | REPORT-CVE-2026-162146.md | needle 3.5.1: a 97489-byte brotli response expanding to 536870912 bytes (24 above MAX_STRING_LENGTH) crashed the requesting Node.js child (exit 1, uncaught ERR_STRING_TOO_LONG 'Cannot create a string longer than 0x1fffffe8 characters'); plain and small-brotli controls exit 0; needle 3.5.3 reported the same error through the callback (exit 0, no crash); harness stayed alive; nonce RV-da3688b780a7873af6f9a1fc on all 6 lab requests |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（tar 在外部目录，校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"
sha256sum *.tar    # 在外部 tar 目录执行，与上面打印的 tar_sha256 对比

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'needle:3.5.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `needle:3.5.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取，镜像内 Node.js v22.24.0）；最终镜像以 scratch
  运行层只携带 node 二进制、其共享库、三份 `npm install --prefix` 的 `node_modules` 与 `/app`：
  - `/opt/needle-351/node_modules/needle` —— `needle@3.5.1`（受影响版本）
  - `/opt/needle-352/node_modules/needle` —— `needle@3.5.2`（修复对照，修复 163744/163745/163746）
  - `/opt/needle-353/node_modules/needle` —— `needle@3.5.3`（修复对照，修复 163747/162145/162146）
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`Dockerfile.naive`、`app/app.js`、`app/worker.js`）。
- `/app/app.js` 是复现 harness（纯 Node 标准库 `http`），同一进程内监听三个端口：
  - 容器 `3000` → `needle 3.5.1`（受影响，label `needle-3.5.1-vulnerable`）
  - 容器 `3001` → `needle 3.5.2`（修复对照，label `needle-3.5.2-fixed`）
  - 容器 `3002` → `needle 3.5.3`（修复对照，label `needle-3.5.3-fixed`）
- 端点：
  - `GET /health`（或 `/`、`/info`）—— 不发起 needle 请求，立即返回 JSON
    `{"ok":true,"label":...,"needle":"3.5.x","pid":...,"gateway":"172.17.0.1","nonce":...}`；
    `gateway` 是该容器的默认网关（宿主机 docker 网桥 IP，供 PoC 的恶意服务器绑定使用）。
  - `GET /fetch?url=<urlencoded>` —— **spawn 一个全新 Node 子进程**（`/app/worker.js`）用对应版本
    needle 执行 `needle.get(url)`，等待其退出后返回 JSON：`worker_exit_code`、`worker_signal`、
    `crashed`、`result`（成功时的 status/body 等）、`stdout`、`stderr`。
    子进程就是「发起请求的 Node.js 进程」：恶意响应触发未捕获 TypeError 时它退出码 1，
    harness 保持存活并如实报告崩溃细节。
  - `POST /run`（JSON body）—— 通用 worker 调度（扩展候选使用）：`{"steps":[{"label","method","url","data","options","reuse_options"}],"env":{...}}`；
    worker 按步执行并逐行输出结果 JSON，`reuse_options:true` 复用上一相同 options 对象（用于凭证泄漏候选），`env` 可设 `HTTP_PROXY`/`NO_PROXY` 等。
  - 每个响应把请求头 `X-Repro-Nonce` 回显到 JSON 的 `nonce` 字段（同时也在响应头回显）。

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'needle:3.5.1$' | head -1)
docker run -d --name needle163744-target \
    -p 127.0.0.1:18010:3000 -p 127.0.0.1:18011:3001 -p 127.0.0.1:18012:3002 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18010/health   # needle 3.5.1（受影响）
curl --noproxy '*' -sS http://127.0.0.1:18011/health   # needle 3.5.2（修复对照）
curl --noproxy '*' -sS http://127.0.0.1:18012/health   # needle 3.5.3（修复对照）
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-163744.py \
    --target "http://127.0.0.1:18010" --cve CVE-2026-163744 \
    --capture-filter "tcp port 18010 or tcp port 18011 or tcp port 18999" --iface any \
    --update-manifest --project "$PWD" --timeout 150
```

手工最小复现（PoC 自己充当恶意服务器，默认绑宿主 docker 网桥 IP 的 18999 端口，
`--fixed-target` 默认取 target 同主机 port+1 = 18011）：

```bash
REPRO_NONCE=MANUAL-12345 python3 poc/cve-2026-163744.py \
    --target http://127.0.0.1:18010 --fixed-target http://127.0.0.1:18011 --json
```

恶意服务器按路径返回不同响应头（全部带 `X-Repro-Nonce`）：
`/normal` 普通响应（对照）、`/ce` → `Content-Encoding: constructor`、
`/ct` → `Content-Type: constructor`、`/charset` → `Content-Type: text/plain; charset=constructor`。

## 默认凭据

**无凭据体系** —— 镜像里没有真实用户、口令或密钥；三个端口均不需要认证。这正是本漏洞的适用面
（任何把可控 URL / 服务器响应用 needle 请求的 Node.js 客户端都可能被恶意响应打崩）。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`/fetch` 返回 `crashed:true` 且 `worker_exit_code:1` 是预期现象**：这就是漏洞本身；stderr 里是
   Node 的未捕获异常栈（`TypeError: decompressor.on is not a function` 等）。
2. **harness 进程不会崩**：崩溃只发生在为每次 `/fetch` spawn 的 Node 子进程里（真实应用里崩溃的是
   应用自身进程）。要在 `docker logs` 里看到崩溃栈，请直接查看 `/fetch` 返回的 `stderr` 字段。
3. **`/info` 的 `gateway` 字段依赖容器默认路由**：默认 bridge 网络下是 `172.17.0.1`；若自建网络
   则是对应网桥 IP。PoC 用该值绑定恶意服务器；手工跑时如容器网络不同可加 `--evil-bind`。
4. **PoC 抓包需覆盖 harness 端口与 PoC 实验室端口**（例如种子覆盖 18010/18011/18999；各候选
   REPORT 里有对应 filter），且 `-i any` 才能同时看到宿主机↔容器与容器↔宿主机的流量；只用
   `--capture-port 18010` 会漏掉恶意响应本身。
5. **扩展候选的 PoC 用 `POST /run`（JSON spec）驱动 worker**：`/run` 返回 `results` 数组（每 step
   一行）与 `stderr`；凭证泄漏候选（163746）的 `reuse_options:true` 会复用同一 options 对象。
6. **容器以 root 运行**（无额外用户），不影响漏洞判定。

## 安全声明（必读）

该镜像演示「恶意服务器用继承属性名响应头打崩 needle 客户端」：任何请求它的 Node.js 客户端都可能
被终止；`-P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、
办公网或任何不可信网络。** 本 README 的启动命令已把端口绑定在 `127.0.0.1`。用完及时
`docker rm -f needle163744-target`。

## 这个交付不展示什么（边界）

- 不展示 2.x 分支（< 2.9.2，例如 2.9.1）的实测；本镜像实测 3.5.1（受影响）与 3.5.2/3.5.3（修复对照）。
- 各扩展候选的边界见对应 `REPORT-CVE-<id>.md` 的「没测 / 未成功的部分」；例如 163746 用同一宿主 IP
  的两个端口模拟两个主机 authority，163747/162145 用宿主网桥 IP 与另一宿主 IP/端口模拟代理与源站。
- 不展示 `Content-Encoding` / `Content-Type` / `charset` 之外的其它继承属性名（如 `toString`、
  `__proto__`）的组合利用面；PoC 只覆盖公告点名的三类。
- 不展示真实应用进程被整体终止后的用户体验；本镜像用子进程隔离以便一次运行内重复验证多组响应
  头（每次 `/fetch` 一个全新 Node 进程）。
- 不展示 HTTPS/TLS 场景或带压缩体（gzip）的合法响应混合场景；PoC 的恶意响应均为普通 HTTP 明文。
- 3.5.2/3.5.3 修复对照与 3.5.1 受影响版在**同一交付镜像**内（容器 3000/3001/3002 由宿主机
  18010/18011/18012 映射），PoC 一次运行同时请求受影响与对照侧，PCAP 覆盖两边与实验室服务器的流量。
- 不展示容器逃逸或宿主影响。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-<id>.md` —— 6 份漏洞复现报告（种子 + 5 条扩展候选）
- `poc/cve-<id>.py` —— 6 份可独立运行的 PoC
- `evidence/CVE-<id>.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-163744-nvd-candidates.md` —— 扩展检索候选文档（含 5 条候选的复现结果行）
- 镜像 tar 为外部交付物（不在本目录），校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准
