# istanbul-middleware-ts 1.1.4 / CVE-2026-160575 漏洞复现交付

## 交付内容

- 镜像：`istanbul-middleware-ts:1.1.4-w036`（role=`repro`），digest
  `sha256:f89f1c77584f3a88f94cac1afeae72d71b9e2097e23ef11e8e3821a5a9ad2d7e`，
  镜像体积 137,200,844 字节（约 131 MiB）。
- 镜像 tar：位于**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件
  `istanbul-middleware-ts_1.1.4_w036.tar`，138,960,384 字节，sha256
  `5382f918fa164db083aefa2fc19055133c6400f521d613948a467269d7a018f9`，无 `.tar.sha256` 伴生文件）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/istanbul-middleware-ts_1.1.4_w036.tar
  docker load -i /home/wsl/chat/docker_tar/istanbul-middleware-ts_1.1.4_w036.tar
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '1.1.4-w036'
  ```
- 漏洞条目（详见 `REPORT-CVE-2026-160575.md`）：
  - 种子 `CVE-2026-160575` —— npm `istanbul-middleware-ts` < 1.1.5：`POST /merge` 未校验
    coverage 文件路径（CWE-22）。未认证攻击者提交带任意/`../` 路径的 coverage map，可使 Istanbul
    HTML 报告渲染服务器任意可读文件（经报告页与 `/download` ZIP 读取），并把 HTML 报告写到输出目录之外。
    实测漏洞版 1.1.4（`/coverage`）可读 `/srv/imts-secret/w036-secret.js` 并越界写 `/app/public/`；
    修复对照 1.1.5（`/fixed`）不泄漏 secret 且对含 `..` 的 key 返回 400 `Invalid coverage path`。
  - 扩展检索（NVD API + CVE.org，`keyword=istanbul-middleware-ts`）：`found=1 selected=0`
    （仅种子自身命中，无扩展候选可复现）；源告警：NVD 网页搜索无结果降级 API 检索，CVE.org 补全 CPE；
    候选文档 `docs/CVE-2026-160575-nvd-candidates.md`。未扩张：无候选。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160575 | PASS | 290 | evidence/CVE-2026-160575.pcap | poc/cve-2026-160575.py | REPORT-CVE-2026-160575.md | istanbul-middleware-ts 1.1.4 POST /merge with coverage key /srv/imts-secret/w036-secret.js rendered server file contents (IMTS-W036-ARBITRARY-FILE-READ-MARKER-9f2c41) into /coverage/w036-secret.js.html and into the /download ZIP (entry html/w036-secret.js.html); key ../public/w036-escaped-RV-073319f467091b6045a3a37d.js wrote HTML report outside outputDir to /public/w036-escaped-RV-073319f467091b6045a3a37d.js.html (404 under /coverage); fixed 1.1.5 control rendered normal app source but did not expose the secret and returned 400 'Invalid coverage path' for the traversal key; nonce=RV-073319f467091b6045a3a37d |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像瘦身审计摘要（`slimming.profile=repro-rebuild`）

- before：249,278,467 字节（单阶段 `node:22-bookworm-slim` 构建基线镜像
  `istanbul-middleware-ts:1.1.4-w036-before`）
- after：137,200,844 字节（最终镜像 `istanbul-middleware-ts:1.1.4-w036`）
- 手段：`multi-stage-build`、`scratch-runtime-base`、`node-runtime-binary-and-shared-libs-only`
  （仅拷贝 node 二进制与 ldd 共享库）、`drop-npm-cli-and-cache`、`drop-lockfiles`、
  `drop-source-maps`、`drop-docs-and-type-decls`、`drop-tests`。
- `verified_digest` 与 `image.digest` 相同；瘦身后已重新运行 `repro-verify.sh` 并绑定最终 digest。

## 启动

```bash
# 推荐：只绑宿主回环（覆盖率 /merge 端点无鉴权，不要暴露到公网/不可信网络）
docker run -d --name imts-w036 -p 127.0.0.1:18336:3000 istanbul-middleware-ts:1.1.4-w036
curl -s --noproxy '*' http://127.0.0.1:18336/healthz
# -> {"ok":true,"vuln":"1.1.4","fixed":"1.1.5"}
```

容器内监听：

| 端口 | 绑定 | 用途 |
|---|---|---|
| 3000/tcp | 容器内 `0.0.0.0`（宿主只映射 `127.0.0.1`） | 最小 Express 实验服务 |

实验服务（`/app/server.js`，cwd=`/app`，uid 1000）：

| 路由 | 用途 |
|---|---|
| `/coverage` | `istanbul-middleware-ts@1.1.4`（漏洞版，`outputDir=/app/coverage-output`） |
| `/fixed` | `istanbul-middleware-ts@1.1.5`（修复对照，`outputDir=/app/fixed-output`） |
| `/public` | 静态目录 `/app/public`（观测越界写入的 HTML 报告落点） |
| `/healthz` | 版本探针 |
| `/srv/imts-secret/w036-secret.js` | 镜像内服务器私密文件（cwd 之外，任意读证据目标） |
| `/app/source/control-app.js` | 正常 coverage 对照源码 |

> 安全提示：该服务无鉴权，`/merge` 会写报告目录；**仅用于隔离实验，严禁暴露公网或不可信网络**。
> 若用 `docker run -P`，会把容器端口发布到宿主所有接口，仅限隔离环境使用。

## 文件

- `poc/cve-2026-160575.py` —— 独立 PoC（末行 `REPRO_VERDICT: PASS ...`），含 8 项断言（正常对照 / 任意读 HTML / ZIP 泄漏 / 越界写 / 修复版 3 项对照）
- `evidence/CVE-2026-160575.pcap` —— 290 帧抓包（过滤 `tcp port 18336`，含 21 个请求全流程，含本次 nonce）
- `evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 证据校验与抓包溯源
- `REPORT-CVE-2026-160575.md` —— 复现报告（结论/环境/步骤/判定依据/对照/边界）
- `docs/CVE-2026-160575-nvd-candidates.md` —— 扩展候选文档（无候选）
- `MANIFEST.json` —— 交付契约

## 边界

- 仅在最小 Express 实验服务内复现，不代表第三方真实部署；未测试 diff-coverage / `/lcov` 端点。
- 越界写原语产出的是 Istanbul HTML 报告文件（`.html`），非任意内容任意文件写。
- 实验服务额外用 `/public` 静态路由暴露越界写落点；真实部署中文件仍落盘于
  `path.resolve(outputDir, "<traversal-key>.html")`，但未必可经 HTTP 取回。
- 未运行 `verify-image.sh`（其 `-P` 会发布端口到所有接口）；等价验证由绑定回环的容器与
  `repro-verify.sh` 完成。
