# UX4G Web Components 3.0.2 —— 复现镜像 + CVE-2026-158623 复现交付

本目录是交付根目录：一个 **UX4G Web Components（UX4G Design System，npm `ux4g-web-components`）3.0.2**
复现镜像（`role=repro`，单容器），以及 **CVE-2026-158623**（CWE-79，CVSS 8.6 HIGH：Search / Dropdown /
Combobox 组件把 `ux4g.filterCore.highlight()` 处理后的 option label 未经转义写入 DOM `innerHTML`，
用户输入匹配选项标签的搜索查询即触发 DOM XSS；修复于 3.0.3）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-158623.md`
- PoC：`poc/cve-2026-158623.py`；证据：`evidence/CVE-2026-158623.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-158623-nvd-candidates.md`（本轮已检索，`selected=0`，未扩张复现，见下）
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`ux4g:3.0.2_search`；digest：`sha256:1501240fd049f49ac1e5f0baff05203a73029e737b02cd49e4d7c3c258470fbc`
  （`docker image inspect ux4g:3.0.2_search --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`）；**以
  `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
  门禁：`clean-delivery.sh <项目根> --tar-dir /home/wsl/chat/docker_tar`（或 `delivery-check.sh` 同参数）。
- 镜像内容（`python:3.12-slim` 底座，非 root uid 10001，仅标准库，无 pip/浏览器依赖）：
  - `/app/server.py` —— 纯标准库 HTTP 服务（容器内 8080），提供：
    - `/` 索引页；`/vuln`（**3.0.2 脆弱版**运行时页面）；`/fixed`（**3.0.3 修复版**运行时页面）；
      `/benign`（3.0.2 + 良性 option label 的对照页）；`/hit?src=..&n=..` 记录 XSS 信标；`/hits` 列出信标；
    - 选项标签由服务端 HTML 转义后渲染（属正常写法，DOM 文本是普通字符串）；页面用官方
      `exports["./runtime"]` 用法：`<script type="module">import { initRuntime } from
      "/assets/ux4g-*-runtime.mjs"; initRuntime();</script>`
  - `/app/assets/ux4g-302-runtime.mjs` —— npm `ux4g-web-components@3.0.2` 的 `dist/runtime/index.mjs`
    （tarball sha256 `b4536da51cc759d87cc7ab5e8730f5baa4eb8c7b49ec615d57190045dee59d90`；
    文件 sha256 `4500e29d2232acbe1a192e68105a25acf2f1b6be3ae7db25ae340b63ce236201`）
  - `/app/assets/ux4g-303-runtime.mjs` —— npm `ux4g-web-components@3.0.3` 的 `dist/runtime/index.mjs`
    （tarball sha256 `adca1473b2e16e4b6e27eade90ec8bad8e86868ac1b80ef63a057a7f0e03a1c1`；
    文件 sha256 `18b3503eac66723befe5b004fb07bef2e24311303f58a04a2bf28d7adc0fb1ca`）
  - 构建文件（Dockerfile / Dockerfile.before / server.py / npm tarball 与解包树）已归档到兄弟目录
    `ux4g_3.0.2_search_build/`（不随交付）
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=151575532`（未瘦身基线 `Dockerfile.before`：`python:3.12-slim`
    + 两个 npm tarball 与整棵解包树 22+MB）→ `after_bytes` 为本交付镜像大小（见 MANIFEST）
  - `methods`：drop-npm-tarball-tree、ship-only-two-runtime-mjs-assets、slim-python-base、nonroot-minimal-layers
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`slimming.verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录内（例如 docker_tar/，或你放置 tar 的目录）
sha256sum *.tar          # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i <交付的 tar 文件>
docker image inspect ux4g:3.0.2_search --format '{{.Id}}'   # 应为 sha256:1501240fd049…（见上）
```

## 启动

```bash
docker run -d --name ux4g-search-158623 -P ux4g:3.0.2_search
docker port ux4g-search-158623          # 8080/tcp -> 0.0.0.0:<随机宿主端口>（-P 每次重新分配端口）
PORT=$(docker port ux4g-search-158623 8080/tcp | head -1 | sed 's/.*://')
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:${PORT}/"      # 200
curl -sS --noproxy '*' "http://127.0.0.1:${PORT}/" | grep -o '<title>.*</title>'          # UX4G 3.0.2 Search Highlight XSS Repro
```

无默认凭据（页面无需登录）。容器以 uid 10001 运行、监听 8080，无需任何额外权限/
`--privileged`/`--cap-add`/`--device`，也禁止 `--network host`。

## 一键验证

```bash
cd <交付目录>
# 需要宿主机有：装 playwright 的 python（默认 /home/wsl/.cache/argocd-xss-venv/bin/python，
# 可用 VUL_XSS_PYTHON 覆盖）、playwright chromium（~/.cache/ms-playwright）、
# Chromium 共享库（/home/wsl/.cache/chromium-libs/root/usr/lib/x86_64-linux-gnu，可用 VUL_CHROMIUM_LIBS 覆盖）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158623.py \
    --target "http://127.0.0.1:${PORT}" --cve CVE-2026-158623 \
    --capture-port "${PORT}" --update-manifest --force --timeout 180
```

预期末行 `REPRO_VERIFY: PASS`：PoC 用 headless Chromium 访问 `/benign`、`/vuln`、`/fixed`，断言
（1）Search 向量在 3.0.2 上执行并发出 `/hit?src=search&n=<REPRO_NONCE>` 信标、（2）Dropdown 向量在 3.0.2 上
执行并发出 `/hit?src=dropdown&n=<REPRO_NONCE>` 信标、（3）良性标签与修复版 3.0.3 均不执行、无信标。
仅想手工看：`REPRO_NONCE=TESTNONCE python3 poc/cve-2026-158623.py --target "http://127.0.0.1:${PORT}"`。

## 已知现象（不是坏了）

- **列表没有样式/不可见**：镜像未打包 UX4G CSS（3.0.2 的样式包约 8MB，与本次漏洞汇聚点无关）。
  DOM 注入与 `<img onerror>` 执行不依赖 CSS。
- **一次搜索会出现 2 个 `<img>` / 2 次 `/hit` 信标**：本演示页以 ES module 引入运行时后，官方
  `ux4gCustomInitList` 初始化被两个脚本各执行一次，搜索输入上挂了 2 个 listener，于是每次输入触发 2 次
  `innerHTML` 重绘。不影响判定（PoC 断言 `>=1`，信标数记 `>=2`）。
- **`/x` 返回 404**：注入的 `<img src=x>` 故意指向不存在的路径以触发 `onerror`，404 是预期行为。
- **`capture-pcap.sh stop` 会丢最后约 1–2 秒的抓包**：本次证据 PCAP 因此止于 `/fixed`（3.0.3）页面加载；
  关键证据（两条带 nonce 的 `/hit` 信标）都在 PCAP 内，修复版对照由 PoC 的 DOM 断言给出。
- **容器日志里的 `XSS-BEACON {...}`** 是 `/hit` 端点打的记录，正常现象。

## 这个环境不展示什么（边界）

- 只实测了 **Chromium 161 headless（Playwright chromium-headless-shell）**，未测 Firefox / Safari / 常规桌面 Chrome。
- 页面**没有设置 CSP**；真实站点若有严格 CSP（禁用 `unsafe-inline` 事件处理器）会阻断 inline `onerror`。
- 选项标签必须来自可被攻击者影响的应用数据（搜索索引、用户提交条目名等），并由应用以**文本**形式渲染
  进列表（本演示页服务端转义后再写入 DOM）；真实站点的具体数据流不在本次测试范围。
- 只动态实测了 Search 与 Dropdown 两个向量；**Combobox 未单独动态触发**（同一 `filterCore.highlight()`
  汇聚点，修复版 3.0.3 对同一函数与 Combobox 行构造一并修复）。
- 只实测 3.0.2（脆弱）与 3.0.3（修复）；更早版本（2.x、3.0.0 等）未单独实测，公告未给精确版本区间。
- 扩展检索（NVD/CVE.org）已执行但 `selected=0`（候选均因 CPE 版本字段 `all_versions_prior_to_3.4.0` 与
  MANIFEST 版本 `3.0.2` 比较不等被策略判 `version-mismatch`），本轮未复现任何候选，详见
  `docs/CVE-2026-158623-nvd-candidates.md`。NVD 网页通道未解析出 CVE 链接（`source_errors`），
  改由 CVE.org 通道完成检索（`channel=cveorg`，`warnings` 提示用 CVE.org 种子详情补全 CPE）。

## 安全声明

- 复现页面无认证、演示用 `/hit`、`/hits` 端点不做访问控制；镜像仅供本地隔离实验。
- 启动时 `-P` 会把 8080 发布到宿主机**所有接口**；**严禁**直接暴露到公网或不可信网络，请用
  `-p 127.0.0.1:<端口>:8080` 或防火墙限制来源；用完 `docker rm -f <容器名>` 清理。
- 镜像内不含真实用户数据，也不发任何外部请求。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158623 | PASS | 232 | evidence/CVE-2026-158623.pcap | poc/cve-2026-158623.py | REPORT-CVE-2026-158623.md | UX4G Web Components 3.0.2 option-label highlight DOM XSS (CVE-2026-158623): ux4g.filterCore.highlight() returns the option label unescaped and the Search component / [ux4g-dropdown-search] assign it with innerHTML; headless Chromium executed the injected onerror handler (document.title='xss-search-exec' / 'xss-dropdown-exec') and issued GET /hit?src=search&n=RV-490010d212bfdf686f4c83ba and GET /hit?src=dropdown&n=RV-490010d212bfdf686f4c83ba; controls: benign labels no beacon, fixed 3.0.3 (escaped highlight) no execution |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
