# Reitti 5.7.0 —— 复现镜像 + 3 条 CVE 复现交付

本目录是交付根目录：一个 Reitti **5.7.0** 通用复现镜像（`role=repro`，容器内同时带官方 5.8.0 修复版作对照），
以及三条 Reitti 漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-150277**（CVSS 9.0，种子）：`MapStylesSettingsController` 对 `shared` 参数缺失授权 +
  `MapStyleControllerAdvice` / 模板 `/*[(${mapStylesJson})]*/` 未转义输出到 `<script>` 的存储型 XSS
  → 普通 `ROLE_USER` 可植入共享样式脚本并在管理员会话执行（创建新 ADMIN 账号）
  - 报告 `REPORT-CVE-2026-150277.md`；PoC `poc/cve-2026-150277.py`；证据 `evidence/CVE-2026-150277.pcap`
- **CVE-2026-156675**（CVSS 8.1，扩展候选，`discovered_from: CVE-2026-150277`）：Memory 对象级授权缺失（BOLA）——
  magic-link 分享链接只校验 owner 不校验作用域（越权读写 memory 的块）+ `ReittiPhotoApiController` 无归属/作用域校验
  （跨用户/越权读取照片）
  - 报告 `REPORT-CVE-2026-156675.md`；PoC `poc/cve-2026-156675.py`；证据 `evidence/CVE-2026-156675.pcap`
- **CVE-2026-150276**（CVSS 7.6，CWE-79）：`POST /memories/{memoryId}/blocks/upload-image` 完全信任客户端 filename，
  只取最后一个 `.` 之后子串作为扩展名落盘（无扩展名白名单、无 MIME/图片内容校验）；照片获取端点按磁盘文件名推断
  `Content-Type` 并同源 inline 返回，不强制 attachment、不设 CSP。任意已认证普通用户可上传伪装成图片的 `.html`，
  在应用同源上下文执行脚本；5.8.0 修复（扩展名白名单）
  - 报告 `REPORT-CVE-2026-150276.md`；PoC `poc/cve-2026-150276.py`；证据 `evidence/CVE-2026-150276.pcap`
- 扩展候选文档：`docs/CVE-2026-150277-nvd-candidates.md`、`docs/CVE-2026-150276-nvd-candidates.md`
- 交付契约：`MANIFEST.json`（镜像 digest、`slimming` 瘦身审计、`tar_sha256`/`tar_bytes`、三条 CVE 条目、nonce、PCAP 绑定）

## 镜像

- 交付镜像 tag：`reitti:5.7.0`；digest：`sha256:a41bf7ffbf3bce011411d610505a8f69c771b16a8b10366c3488ae35158a29db`；`role=repro`
- 外部镜像 tar（**不在交付目录内**）：`/home/wsl/chat/docker_tar/reitti_5.7.0.tar`
  （`tar_sha256` = `22a7ef5dcf1fdfaf0f415a7ecbe07d3380e4b0bb77e070771df76636969d7a62`，`tar_bytes` = `720441968`，
  xz 压缩 docker-archive，与 `MANIFEST.json` 一致）
- 瘦身（`slimming.profile=repro-rebuild`）：`flatten-export-import`（旧镜像 `9cf83157…` flatten 后重新
  export/import 得到当前 digest `a41bf7ff…`，docker-archive 大小 2050210304 → 2048143360 字节；文件系统内容未变）。
  三条 CVE 均在当前最终 digest 上重新验证（见 `MANIFEST.json` 的 `verified_on`）。
- 构建内容（一个容器自包含）：
  - `debian:bookworm-slim`（构建镜像经配置的 registry mirror 拉取，不写死前缀）
  - PGDG `postgresql-17` + `postgresql-17-postgis-3`（应用迁移使用 `geometry(Point,4326)`、`ST_Extent` 等 PostGIS 函数）
  - `redis-server`（应用缓存；5.7.0 用 DB 0，5.8.0 用 DB 1）
  - Eclipse Temurin JRE 25.0.5.1+2（官方 Adoptium release tarball；`pom.xml` `<java.version>25</java.version>`）
  - Debian `chromium` 156.0.8078.159 + Node v22.22.0 + `puppeteer-core` 26.3.0
    （`/opt/xss-harness/xss_browser.js`，供 PoC 以无头浏览器模拟受害管理员会话）
  - 官方 GitHub Release 资产（`reitti-app.jar`）：
    - `/opt/reitti/reitti-app-5.7.0.jar` sha256 `d9a8ac64680202eedecc591b68a55e9ec3e5aa67eb84a29d64d8957bc023b161`（受影响）
    - `/opt/reitti/reitti-app-5.8.0.jar` sha256 `abffde81d3f5e34d1d8c04172b14d592e6de1f4dcd34b8befa0116c749e1d8cd`（修复对照）
  - 启动：`SPRING_PROFILES_ACTIVE=docker`；容器内 `127.0.0.1:5432`（库 `reitti570` / `reitti580`，role `reitti` /
    `reitti`，PostGIS 扩展已建）、`127.0.0.1:6379`（redis）、`:8080` = Reitti 5.7.0（受影响）、`:8081` = Reitti 5.8.0（对照）。
- 镜像本身不含私有前缀；私有命名空间前缀由构建者本机决定（见下面自发现命令）。

## 导入镜像（离线）

```bash
docker load -i /home/wsl/chat/docker_tar/reitti_5.7.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':5\.7\.0$' | head -1)
echo "$IMG"                      # 例如 reitti:5.7.0
sha256sum /home/wsl/chat/docker_tar/reitti_5.7.0.tar   # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker image inspect "$IMG" --format '{{.Id}}'         # 与 MANIFEST.json 的 image.digest 对照
```

## 启动

```bash
docker run -d --name reitti-cve150277 -p 127.0.0.1:0:8080 -p 127.0.0.1:0:8081 reitti:5.7.0
# 等就绪（约 30~90 秒：initdb + 2 个 JVM + 139 个 Flyway 迁移）
for i in $(seq 1 90); do docker logs reitti-cve150277 2>&1 | grep -q 'lab ready' && break; sleep 2; done
docker logs reitti-cve150277 | tail -4
docker port reitti-cve150277     # 8080/tcp -> 127.0.0.1:<H570>(5.7.0), 8081/tcp -> 127.0.0.1:<H580>(5.8.0)
```

也可用 kit 的 `run-app.sh`：`bash "$KIT/scripts/run-app.sh" reitti:5.7.0 <容器名>`（注意 `-P` 会发布到宿主所有接口）。

- 容器内 `:8080` = **Reitti 5.7.0**（受影响）；`:8081` = **Reitti 5.8.0**（上游修复对照）。
- 镜像含实验弱口令（PostgreSQL `reitti/reitti`、应用 admin `AdminPass123!` 等），**仅用于本地实验，
  严禁暴露到公网或不可信网络**；建议始终用 `-p 127.0.0.1:<端口>:8080` 显式绑定回环。
- 首次启动时内置 `admin` 口令被迁移清空，应用会跳到 `/setup` 设置新口令（PoC 自动完成：`admin/AdminPass123!`）。
- 每条 CVE 验证请用**干净容器**（不同容器名），避免前一条 PoC 写入的数据库状态互相影响。

## 一键验证（三条 CVE）

PoC 需要：宿主能 `docker` 访问实验容器（用于 `docker exec` 驱动容器内 headless Chromium / 读取 `docker port`），
`--target` 指向 5.7.0 的宿主端口；5.8.0 对照端口由 `docker port <container> 8081/tcp` 自动发现（或 `--fixed` 指定）。
容器名通过环境变量 `REITTI_CONTAINER` 或 `--container` 指定（默认 `reitti-cve150277` / `reitti-cve150276`）。
`evidence/*.pcap` 已存在时需加 `--force` 覆盖（或先移走旧 pcap）。

```bash
NAME=reitti-cve150277
H570=$(docker port $NAME 8080/tcp | head -1 | sed 's/.*://')
export REITTI_CONTAINER=$NAME
P="$KIT/scripts/repro-verify.sh"

# CVE-2026-150277（20/20 checks，含管理员浏览器 XSS 执行 + 5.8.0 对照）
bash "$P" poc/cve-2026-150277.py --target "http://127.0.0.1:$H570" --cve CVE-2026-150277 \
    --capture-port "$H570" --iface lo --update-manifest --timeout 240 --force

# CVE-2026-156675（37/37 checks，含 magic-link 作用域绕过 + 跨用户照片 + 5.8.0 对照）
bash "$P" poc/cve-2026-156675.py --target "http://127.0.0.1:$H570" --cve CVE-2026-156675 \
    --capture-port "$H570" --iface lo --update-manifest --timeout 240 --force

# CVE-2026-150276（22/22 checks，.html 伪装图片上传 + 管理员浏览器执行 + 5.8.0 对照）
bash "$P" poc/cve-2026-150276.py --target "http://127.0.0.1:$H570" --cve CVE-2026-150276 \
    --capture-port "$H570" --iface lo --update-manifest --timeout 240 --force
```

说明：三个 PoC 都会把环境变量 `REPRO_NONCE` 放进请求（`X-Repro-Nonce` 头，且 payload / 机密文本 / 用户名 /
文件名里也带 nonce），抓包由 `repro-verify.sh` 自动 start/stop/archive 到 `evidence/`，并校验 PCAP 含该 nonce。

手工单跑（可选，不抓包）：

```bash
REPRO_NONCE=RV-manual python3 poc/cve-2026-150277.py --target "http://127.0.0.1:$H570" --container $NAME
REPRO_NONCE=RV-manual python3 poc/cve-2026-156675.py --target "http://127.0.0.1:$H570" --container $NAME
REPRO_NONCE=RV-manual python3 poc/cve-2026-150276.py --target "http://127.0.0.1:$H570" --container $NAME
```

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-150276 | PASS | 208 | evidence/CVE-2026-150276.pcap | poc/cve-2026-150276.py | REPORT-CVE-2026-150276.md | Reitti 5.7.0: authenticated user bob uploaded filename poc-099e0b7a.html (Content-Type image/png) to upload-image -> HTTP 200, URL /api/v1/photos/reitti/memories/1/05885969-8bf6-425f-8d78-14f6f4690c51.html; photo served 200 text/html inline, no CSP, payload byte-identical; victim admin headless Chromium on that URL executed JS (title 'XSS-RV-690af2444524cb47099e0b7a-AUTHED-API-200', POST /login with session data+nonce); fixed 5.8.0 rejected same upload HTTP 400 (legit PNG still 200 image/png) (22/22 checks) |
| CVE-2026-150277 | PASS | 325 | evidence/CVE-2026-150277.pcap | poc/cve-2026-150277.py | REPORT-CVE-2026-150277.md | Reitti 5.7.0: ROLE_USER bob created shared=on style whose name broke out of <script> ('"label":"</script><script>' in admin page); headless Chromium admin visit to /settings/map-styles executed the injected fetch POST /settings/users -> 200 and new ADMIN pwn_RV-ab6e1e5169baa7f6c4f35742 logged in on host; fixed 5.8.0: shared=on -> 403, no script, no admin created (20/20 checks) |
| CVE-2026-156675 | PASS | 462 | evidence/CVE-2026-156675.pcap | poc/cve-2026-156675.py | REPORT-CVE-2026-156675.md | Reitti 5.7.0 BOLA: edit share link scoped to memory A read out-of-scope memory B block 1 (HTTP 200, secret-2cbeb1 in body) and B's PNG photo (200, bytes match); read-only link on A also read B's photo (200); other user bob read alice's photo (200) while /memories/2 pages were 404 and anon was 401; fixed 5.8.0 returned 404 for all reads (37/37) |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付清单

- `MANIFEST.json` —— 交付契约（镜像 digest/`slimming`/tar 校验和、三条 CVE、nonce、PCAP 校验和）
- `README.md`、`REPORT-CVE-2026-150277.md`、`REPORT-CVE-2026-156675.md`、`REPORT-CVE-2026-150276.md`
- `docs/CVE-2026-150277-nvd-candidates.md`、`docs/CVE-2026-150276-nvd-candidates.md` —— 扩展检索候选文档
- `poc/cve-2026-150277.py`、`poc/cve-2026-156675.py`、`poc/cve-2026-150276.py`
- `evidence/CVE-2026-150277.pcap`、`evidence/CVE-2026-156675.pcap`、`evidence/CVE-2026-150276.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 外部镜像 tar：`/home/wsl/chat/docker_tar/reitti_5.7.0.tar`（交付目录内不含 tar）

## 备注

- 5.8.0 的 CVE-2026-150277 修复只在 `MapStylesSettingsController.saveMapStyle` 增加了
  `user.getRole() != Role.ADMIN && params.containsKey("shared") -> ForbiddenException`；模板里的
  `/*[(${mapStylesJson})]*/` 未转义输出未改（详见 `REPORT-CVE-2026-150277.md` §2/§7）。
- CVE-2026-156675 在 nvd-search 中因 CVE.org 的 `"< 5.8.0"` 区间字符串未被解析而被判 `version-mismatch`，
  属于工具误判；已人工从候选表提升复现并如实记录在候选文档与报告中。CVE-2026-150276 的扩展检索
  （keyword=reitti，api+cveorg）命中 2 条同产品候选，均因同样原因 `version-mismatch`，本次 `selected=0`。
- 抓包只覆盖宿主上 5.7.0 端口流量（`lo`，`tcp port <H570>`）；5.8.0 对照与容器内浏览器流量不在 PCAP 内，
  详见各报告边界小节。
- 本目录所有文件不含内部镜像命名空间前缀；镜像命名由构建者本机的 `image_prefix` 决定。
