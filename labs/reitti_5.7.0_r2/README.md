# Reitti 5.7.0 —— CVE-2026-150276 复现镜像与交付

本目录是 Reitti **5.7.0** 复现镜像（`role=repro`，容器内同时带官方 5.8.0 修复版作对照）的交付根目录，
包含漏洞 CVE-2026-150276 的 PoC、抓包证据与复现报告。

- **CVE-2026-150276**（CVSS 7.6，CWE-79）：`POST /memories/{memoryId}/blocks/upload-image` 完全信任客户端
  filename，只取最后一个 `.` 之后子串作为扩展名落盘（无扩展名白名单、无 MIME/图片内容校验）；照片获取端点
  `/api/v1/photos/reitti/memories/{memoryId}/{filename}` 按磁盘文件名推断 `Content-Type` 并同源 inline 返回，
  不强制 attachment、不设 CSP。任意已认证普通用户可上传伪装成图片的 `.html`，拿到同源 URL 发给已登录受害者，
  脚本在应用同源上下文执行（读会话 cookie、调用同源 API）。5.8.0 修复（扩展名白名单）。
  - 报告 `REPORT-CVE-2026-150276.md`；PoC `poc/cve-2026-150276.py`；证据 `evidence/CVE-2026-150276.pcap`
- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定）

## 镜像

- 交付镜像 tag：`reitti:5.7.0`；digest：`sha256:9cf8315797fdbac90fb9a1ee2f52c31dcca363aaa17f78734a74bc6cc4aa6d27`
- 交付 tar：项目根 `reitti_5.7.0.tar`（`tar_sha256` / `tar_bytes` 见 `MANIFEST.json`）
- 容器自包含内容：
  - `debian:bookworm-slim` 基础；PGDG `postgresql-17` + `postgresql-17-postgis-3`；`redis-server`
  - Eclipse Temurin JRE 25；Debian `chromium` + Node v22 + `puppeteer-core`（`/opt/xss-harness/xss_browser.js`）
  - 官方 GitHub Release 资产：`/opt/reitti/reitti-app-5.7.0.jar`（受影响）、`/opt/reitti/reitti-app-5.8.0.jar`（修复对照）
  - 容器内 `127.0.0.1:5432`（库 `reitti570`/`reitti580`，role `reitti/reitti`，PostGIS 已建）、`127.0.0.1:6379`（redis）、
    `:8080` = Reitti 5.7.0（受影响）、`:8081` = Reitti 5.8.0（对照）
- 镜像本身不含私有前缀；私有命名空间前缀由构建者本机决定（见下面自发现命令）。

## 导入镜像

```bash
docker load -i reitti_5.7.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':5\.7\.0$' | head -1)
echo "$IMG"                      # 例如 reitti:5.7.0
sha256sum reitti_5.7.0.tar       # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker image inspect "$IMG" --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照
```

## 启动

```bash
docker run -d --name reitti-cve150276 -p 127.0.0.1:0:8080 -p 127.0.0.1:0:8081 reitti:5.7.0
for i in $(seq 1 90); do docker logs reitti-cve150276 2>&1 | grep -q 'lab ready' && break; sleep 2; done
docker port reitti-cve150276     # 8080/tcp -> 127.0.0.1:<H570>(5.7.0), 8081/tcp -> 127.0.0.1:<H580>(5.8.0)
```

- 容器内 `:8080` = **Reitti 5.7.0**（受影响）；`:8081` = **Reitti 5.8.0**（上游修复对照）。
- 建议显式绑定回环（如上）；镜像含实验弱口令（PostgreSQL `reitti/reitti`、应用 admin `AdminPass123!` 等），
  **仅用于本地实验，严禁暴露到公网或不可信网络**。
- 首次启动时内置 `admin` 口令被迁移清空，应用会跳到 `/setup` 设置新口令（PoC 自动完成：`admin/AdminPass123!`）。

## 一键验证

PoC 需要宿主能 `docker` 访问实验容器（`docker exec` 驱动容器内 headless Chromium / 读取 `docker port`）；
`--target` 指向 5.7.0 的宿主端口；5.8.0 对照端口由 `docker port <容器> 8081/tcp` 自动发现（或 `--fixed` 指定）。

```bash
H570=$(docker port reitti-cve150276 8080/tcp | head -1 | sed 's/.*://')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-150276.py \
    --target "http://127.0.0.1:$H570" --cve CVE-2026-150276 \
    --capture-port "$H570" --iface lo --update-manifest --timeout 240
```

PoC 会把 `REPRO_NONCE` 放进请求（`X-Repro-Nonce` 头，且上传文件名 / HTML payload 内含 nonce），
抓包由 `repro-verify.sh` 自动 start/stop/archive 到 `evidence/`，并校验 PCAP 含该 nonce。

手工单跑（可选，不抓包）：

```bash
REPRO_NONCE=RV-manual python3 poc/cve-2026-150276.py --target "http://127.0.0.1:$H570"
```

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-150276 | PASS | 184 | evidence/CVE-2026-150276.pcap | poc/cve-2026-150276.py | REPORT-CVE-2026-150276.md | Reitti 5.7.0: bob (ROLE_USER) uploaded filename poc-099e0b7a.html (Content-Type image/png) to upload-image -> HTTP 200, URL /api/v1/photos/reitti/memories/3/02c873b6-b97e-4927-a3db-6780877f1f0d.html; photo served 200 text/html inline, no CSP, payload byte-identical; victim admin headless Chromium executed JS (title XSS-RV-690af2444524cb47099e0b7a-AUTHED-API-200, POST /login with XSRF token+nonce); fixed 5.8.0 rejected same upload HTTP 400, legit PNG still 200 image/png (22/22 checks) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付清单

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP 校验和）
- `README.md`、`REPORT-CVE-2026-150276.md`
- `poc/cve-2026-150276.py`
- `evidence/CVE-2026-150276.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `docs/CVE-2026-150276-nvd-candidates.md` —— 扩展检索候选文档（本次 selected=0，未触发候选复现）
- `reitti_5.7.0.tar` —— 交付镜像 tar（校验和见 MANIFEST）

## 备注

- 本项目只复现 CVE-2026-150276 这一条；扩展检索（keyword=reitti，api+cveorg）命中 2 条同产品候选（CVE-2026-156675、CVE-2026-150277），均因 `< 5.8.0` 区间未被解析被判 `version-mismatch`（工具误判），本次 `selected=0` 未触发候选复现；两条已在兄弟项目 `reitti_5.7.0` 交付，见候选文档。
- 本目录所有文件不含内部镜像命名空间前缀；镜像命名由构建者本机的 `image_prefix` 决定。
- 抓包只覆盖宿主上 5.7.0 端口流量（`lo`，`tcp port <H570>`）；5.8.0 对照与容器内浏览器流量不在 PCAP 内，
  详见报告 §5.1 边界。
