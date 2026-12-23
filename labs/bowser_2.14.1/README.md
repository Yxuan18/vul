# bowser 2.14.1 —— 复现镜像 + CVE-2026-156956 复现交付

本目录是交付根目录。包含一个基于 `bowser` **2.14.1**（npm `bowser@2.14.1`，漏洞版）与
`bowser@2.15.0`（修复对照，同一镜像内另一套 `--prefix` 安装）的复现镜像（`role=repro`）与一条
漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156956`（CVSS 3.1 **7.5 HIGH**，CWE-1333）：`bowser` 2.8.0 起在
  `src/parser-os.js` 与 `src/parser-platforms.js` 的 Firefox on iPad 规则使用
  `/Macintosh(.*?) FxiOS(.*?)\//`。当 User-Agent 含 `Macintosh` 且其后有大量 ` FxiOS` token、
  而这些 token 后没有 `/` 时，正则失败前发生超线性回溯；`Bowser.getParser()` / `Bowser.parse()`
  同步阻塞 Node.js 事件循环数秒（DoS）。2.15.0 改用线性的 `Utils.isFirefoxOnIpad()`。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156956.md` —— 漏洞复现报告
- `poc/cve-2026-156956.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156956.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156956-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档
- 顶层 `*.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156956 | PASS | 202 | evidence/CVE-2026-156956.pcap | poc/cve-2026-156956.py | REPORT-CVE-2026-156956.md | bowser 2.14.1: crafted 12693-byte UA (600x 'Macintosh ' + 1101x ' FxiOS', no '/') blocked Bowser.getParser 2915 ms (health probe 2908 ms vs baseline 5.4 ms, os=macOS non-match); same UA + '/' parsed in 0.547 ms as Firefox/iOS/iPad and plain UA in 0.153 ms; bowser 2.15.0 parsed the same crafted UA in 0.428 ms (health 3.0 ms); ratio 6812x; nonce RV-40feed07fd98d9960eda92e3 echoed |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'bowser:2.14.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `bowser:2.14.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取，镜像内 Node.js v22.24.0）；镜像内两份独立
  `npm install --prefix`：
  - `/opt/bowser-2141/node_modules/bowser` —— `bowser@2.14.1`（漏洞版）
  - `/opt/bowser-2150/node_modules/bowser` —— `bowser@2.15.0`（修复对照）
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`app.js`、`start.sh`）。
- `/app/start.sh` 拉起两个完全相同代码、不同 bowser 版本的 HTTP 服务进程（`/app/app.js`，纯 Node
  标准库 `http`）：
  - 容器 `3000` → `bowser 2.14.1`（漏洞版，label `bowser-2.14.1-vulnerable`）
  - 容器 `3001` → `bowser 2.15.0`（修复对照，label `bowser-2.15.0-fixed`）
- 端点：
  - `GET /health` —— 不调用 bowser，立即返回 `{"ok":true,"label":...,"version":...,"pid":...,"nonce":...}`
    （事件循环探针）
  - `GET /parse`（或 `/`）—— 取 `?ua=` 查询参数或 `User-Agent` 请求头，调用
    `Bowser.getParser(ua).getResult()`，返回 `parse_ms` 与解析结果（browser/os/platform/engine）
  - 每个响应把请求头 `X-Repro-Nonce` 回显到 JSON 的 `nonce` 字段
  - 服务端 `server.maxHeaderSize = 16384`（Node 默认上限）；PoC 的构造 UA 为 12693 字节，在其内

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'bowser:2.14.1$' | head -1)
docker run -d --name bowser156956-target \
    -p 127.0.0.1:18010:3000 -p 127.0.0.1:18011:3001 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18010/health   # bowser 2.14.1 (vulnerable)
curl --noproxy '*' -sS http://127.0.0.1:18011/health   # bowser 2.15.0 (fixed)
# 普通 UA（对照，快速）
curl --noproxy '*' -sS -A 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0.0.0' \
    http://127.0.0.1:18010/parse
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156956.py \
    --target "http://127.0.0.1:18010" --cve CVE-2026-156956 \
    --capture-filter "tcp port 18010 or tcp port 18011" --iface lo \
    --update-manifest --project "$PWD" --timeout 90
```

手工最小复现（PoC 自动构造 UA，`--fixed-target` 默认取 target 同主机 port+1 = 18011）：

```bash
REPRO_NONCE=MANUAL-12345 python3 poc/cve-2026-156956.py \
    --target http://127.0.0.1:18010 --fixed-target http://127.0.0.1:18011 --json
```

构造 UA 由 PoC 生成：`PREFIX + "Macintosh " * 600 + " FxiOS" + " FxiOS" * 1100`（12693 B，token 后
无 `/`）。同一 UA 末尾加 `/` 即快速返回（Firefox/iOS/iPad），是核心对照。

## 默认凭据

**无凭据体系** —— 镜像里没有真实用户、口令或密钥；两个端点均不需要认证。这正是本漏洞的适用面
（任何把可控 UA 交给 bowser 的服务都可能被单个请求阻塞）。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`/parse` 的 `parse_ms` 大于 HTTP 响应时间的一半**：这是漏洞本身 —— Node.js 单线程，正则回溯
   期间事件循环被同步占住，同进程的 `/health` 也会一起卡住（本次实测 2.146～2.9 s）。
2. **耗时随 CPU 与并行负载变化**：同一构造 UA 在不同机器上可能是 1～5 s；PoC 阈值设为 ≥ 800 ms
   （漏洞版）与 < 100 ms（修复版），若在极慢/极快机器上误判，可在 `poc/cve-2026-156956.py` 顶部
   调整 `M`/`K`（600/1100 → 更大/更小），只要保持 UA 长度 < 16384 B。
3. **修复版 2.15.0 对构造 UA 仍返回 `os: macOS`**：因为构造 UA 故意不带结尾 `/`，Firefox on iPad
   规则不命中，回退到 macOS 规则 —— 与 2.14.1 的解析结果一致（语义等价），差异只在耗时。
4. **`/health` 在触发期间可能"超时"或延迟数秒**：正常现象，见第 1 条；PoC 用独立线程轮询 `/health`
   来量化阻塞窗口。
5. **容器以 root 运行**（Node 官方镜像默认），不影响漏洞判定。
6. **抓包可能 0 帧**：若自写 PoC 没有预热/收尾延迟，请参考交付 PoC 的 `sleep(1.0)` 与 `sleep(1.5)`；
   两个端口都要抓时用 `--capture-filter "tcp port 18010 or tcp port 18011" --iface lo`。

## 安全声明（必读）

该镜像演示「把可控 User-Agent 交给 bowser 解析」的 ReDoS 脆弱服务：单个构造请求即可阻塞 Node.js
事件循环数秒；`-P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、
办公网或任何不可信网络。** 本 README 的启动命令已把端口绑定在 `127.0.0.1`。用完及时
`docker rm -f bowser156956-target`。

## 这个交付不展示什么（边界）

- 不展示 2.8.0～2.14.0 的每个中间版本（只实测 2.14.1 与 2.15.0）。
- 不展示高于 Node 默认 `maxHeaderSize`（16384 B）的 UA 或走 query/body 的 UA 场景（可放大单请求
  阻塞时长，但超出本 PoC 的抓包/复现约束）。
- 不展示 Bun/Deno/浏览器环境，也不评估 bowser 其他正则。
- 不展示多请求/并发放大的持续 DoS；PoC 只做单请求 + 并发 `/health` 探针，符合"单请求 2-10 s"约束。
- 2.15.0 修复对照与 2.14.1 漏洞版在**同一交付镜像**内（容器 3000/3001 由宿主机 18010/18011 映射），
  PoC 一次运行同时请求两侧，PCAP 覆盖两边流量。
- 不展示容器逃逸或宿主影响。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-156956.md` —— 漏洞复现报告
- `poc/cve-2026-156956.py` —— 可独立运行的 PoC
- `evidence/CVE-2026-156956.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156956-nvd-candidates.md` —— 扩展检索候选文档
- 顶层 `*.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
