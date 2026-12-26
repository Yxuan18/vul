# UX4G Web Components 3.0.3 —— 复现镜像 + CVE-2026-158621 复现交付

本目录是交付根目录：一个 **UX4G Web Components（UX4G Design System，npm `ux4g-web-components`）3.0.3**
复现镜像（`role=repro`，单容器），以及 **CVE-2026-158621**（CWE-79：上下文提示 / context alert 组件的
`showContextAlert()` 把组件属性 `data-ux4g-title` / `data-ux4g-body` 与文件上传错误信息
（`ux4g.upload.error` 事件的 `detail.reason`）未经转义拼进 `alert.innerHTML`，导致 DOM XSS；
公告口径为所有 < 3.4.0 版本受影响，3.4.0 修复）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-158621.md`
- PoC：`poc/cve-2026-158621.py`；证据：`evidence/CVE-2026-158621.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-158621-nvd-candidates.md`（本轮已检索，`selected=0`，未扩张复现）
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`ux4g:3.0.3`；digest：`sha256:528fb06cbe301602050c14b39dec2f2845f010fa7743ac2654285c452f461bf3`
  （`docker image inspect ux4g:3.0.3 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/ux4g-3.0.3.tar`）；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
  门禁：`clean-delivery.sh <项目根> --tar-dir /home/wsl/chat/docker_tar`（或 `delivery-check.sh` 同参数）。
- 镜像内容（`python:3.12-slim` 底座，非 root uid 10001，仅标准库，无 pip 依赖）：
  - `/app/server.py` —— 纯标准库 HTTP 服务（容器内 8080），提供：
    - `/` 索引页；`/vuln`（**3.0.3 脆弱版**运行时页面）；`/fixed`（**3.4.0 修复版**运行时页面，同一份 HTML）；
      `/benign`（3.0.3 + 良性属性值的对照页）；`/hit?src=..&n=..` 记录 XSS 信标；`/hits` 列出信标；
    - 页面用官方 `exports["./runtime"]` 用法：`<script type="module">import { initRuntime } from "/assets/ux4g-*-runtime.mjs"; initRuntime();</script>`；
      页面里的 `data-ux4g-title` 属性值经 HTML 转义后写入，浏览器解析出的 `dataset.ux4gTitle` 即攻击者 payload
      （"组件属性"入口的自然形态）；上传组件 `[data-ux-upload]` 的 `accept=".pdf,.png"` 使任意其它扩展名走
      `File type not allowed: ${ext}` 错误信息分支。
  - `/app/assets/ux4g-303-runtime.mjs` —— npm `ux4g-web-components@3.0.3` 的 `dist/runtime/index.mjs`
    （tarball sha256 `adca1473b2e16e4b6e27eade90ec8bad8e86868ac1b80ef63a057a7f0e03a1c1`；
    文件 sha256 `18b3503eac66723befe5b004fb07bef2e24311303f58a04a2bf28d7adc0fb1ca`）
  - `/app/assets/ux4g-340-runtime.mjs` —— npm `ux4g-web-components@3.4.0` 的 `dist/runtime/index.mjs`
    （tarball sha256 `a96b9007957a57813d57590df57b62a8994eb531b7914a3ddb9d727aab4e6aa8`；
    文件 sha256 `d7799941565ba4c7c5b14d1db3d37f4bd98eb077915ada578dce06756b96f145`）
  - 构建文件（Dockerfile / Dockerfile.before / server.py / npm tarball 与解包目录）已归档到兄弟目录
    `ux4g_3.0.3_build/`。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=146629898`（未瘦身基线：`python:3.12-slim` + 整个 npm tarball 解包树
    26MB）→ `after_bytes=120625880`（本交付镜像）
  - `methods`：drop-npm-tarball-tree、ship-only-two-runtime-mjs-assets、slim-python-base、nonroot-minimal-layers
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`slimming.verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录内（例如 /home/wsl/chat/docker_tar/，或你放置 tar 的目录）
sha256sum *.tar      # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'ux4g'
docker image inspect ux4g:3.0.3 --format '{{.Id}}'   # 应为 sha256:528fb06c...（见上）
```

## 启动

```bash
docker run -d --name ux4g-303-cve158621 -P ux4g:3.0.3
docker port ux4g-303-cve158621          # 8080/tcp -> 0.0.0.0:<随机宿主端口>（-P 每次重新分配端口）
PORT=$(docker port ux4g-303-cve158621 8080/tcp | sed 's/.*://')
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:${PORT}/"        # 200
curl -sS --noproxy '*' "http://127.0.0.1:${PORT}/" | grep -o '<title>.*</title>'           # UX4G 3.0.3 Context Alert XSS Repro
```

无默认凭据（页面无需登录）。容器以 uid 10001 运行、监听 8080，无需任何额外权限/
`--privileged`/`--cap-add`/`--device`，也禁止 `--network host`。

## 一键验证

```bash
cd <交付目录>
# 需要宿主机有：装 playwright 的 python（默认 /home/wsl/.cache/argocd-xss-venv/bin/python，
# 可用 VUL_XSS_PYTHON 覆盖）、playwright chromium（~/.cache/ms-playwright）、
# Chromium 共享库（/home/wsl/.cache/chromium-libs/root/usr/lib/x86_64-linux-gnu，可用 VUL_CHROMIUM_LIBS 覆盖）
scripts/repro-verify.sh poc/cve-2026-158621.py \
    --target "http://127.0.0.1:${PORT}" --cve CVE-2026-158621 \
    --capture-port "${PORT}" --update-manifest --force --timeout 180
```

预期末行 `REPRO_VERIFY: PASS`：PoC 用 headless Chromium 访问 `/vuln`、`/fixed`、`/benign`，
断言（1）属性向量与（2）文件上传错误向量在 3.0.3 上执行并发出 `/hit?...&n=<REPRO_NONCE>` 信标、
（3）良性属性值与修复版 3.4.0 均不执行、无信标。仅想手工看：`REPRO_NONCE=TESTNONCE python3 poc/cve-2026-158621.py --target "http://127.0.0.1:${PORT}"`。

## 已知现象（不是坏了）

- **toast 没有样式/不可见**：镜像未打包 UX4G CSS（3.0.3 的 `styles/ux4g.css` 有 8.3MB，与本次漏洞汇聚点无关）。
  DOM 注入与 `<img onerror>` 执行不依赖 CSS。
- **一次点击会出现两个 toast**：本演示页以 ES module 引入运行时后，官方 `ux4gCustomInitList` 初始化被两个内联脚本
  各执行一次，所以点一次 `#attrBtn` 会看到 2 个 `.ux4g-context-alert`、2 次 `/hit?src=attr` 信标。
  不影响判定（PoC 断言 `>=1`）。
- **`/x` 返回 404**：注入的 `<img src=x>` 故意指向不存在的路径以触发 `onerror`，404 是预期行为。
- **`capture-pcap.sh stop` 会丢最后约 1–2 秒的抓包**：本次证据 PCAP 因此止于 `/fixed`（3.4.0）页面加载；
  关键证据（两次带 nonce 的 `/hit` 信标）都在 PCAP 内，修复版对照由 PoC 的 DOM 断言给出。
- **容器日志里的 `XSS-BEACON {...}`** 是 `/hit` 端点打的记录，正常现象。

## 这个环境不展示什么（边界）

- 只实测了 **Chromium 161 headless（Playwright chromium-headless-shell）**，未测 Firefox / Safari / 常规桌面 Chrome。
- 页面**没有设置 CSP**；真实站点若有严格 CSP（禁用 `unsafe-inline`）会阻断 inline `onerror` 处理器。
- 属性向量要求应用层把不可信数据放进 `data-ux4g-title` / `data-ux4g-body`（例如存储后渲染）；
  上传向量要求上传组件启用 `accept` 校验失败分支（不启用 `accept` 时错误信息不含文件名，见报告 §7）。
- 只覆盖上下文提示（context alert / toast）组件；同批公告的 popover / select / search / combobox 等属其它 CVE。
- 只实测 3.0.3（公告口径 `< 3.4.0` 全部受影响；3.3.3 等其它版本未单独实测）。
- 扩展检索（NVD/CVE.org）已执行但 `selected=0`（候选均因 CPE 版本字段 `all_versions_prior_to_3.4.0` 与
  `3.0.3` 比较不等被策略判 `version-mismatch`），本轮未复现任何候选，详见 `docs/CVE-2026-158621-nvd-candidates.md`。

## 安全声明

- 复现页面无认证、演示用 `/hit`、`/hits` 端点不做访问控制；镜像仅供本地隔离实验。
- 启动时 `-P` 会把 8080 发布到宿主机**所有接口**；**严禁**直接暴露到公网或不可信网络，请用
  `-p 127.0.0.1:<端口>:8080` 或防火墙限制来源；用完 `docker rm -f <容器名>` 清理。
- 镜像内不含真实用户数据，也不发任何外部请求。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158621 | PASS | 183 | evidence/CVE-2026-158621.pcap | poc/cve-2026-158621.py | REPORT-CVE-2026-158621.md | UX4G Web Components 3.0.3 context alert DOM XSS (CVE-2026-158621): attacker payload in data-ux4g-title and in the file-upload error reason reaches showContextAlert()'s alert.innerHTML sink; headless Chromium executed the injected onerror handler (document.title='xss-attr-exec' / 'xss-upload-exec') and issued GET /hit?src=attr&n=RV-b5e8515284ea26d2d297184b and GET /hit?src=upload&n=RV-b5e8515284ea26d2d297184b; controls: benign title no beacon, fixed 3.4.0 (textContent) no execution |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
