# Sharp 9.24.3 漏洞复现环境（CVE-2026-156960）

本目录是 Code16 Sharp 9.24.3 两条路径穿越/任意文件读取漏洞的可复现环境与证据交付包：
- `CVE-2026-156960`：上传缩略图端点任意 `path`/`disk` 读取并公开私有盘文件（view 权限即可）
- `CVE-2026-156962`（扩展候选）：`UploadFormatter::fromFront()` 信任客户端上传 `path`/`disk` 并持久化，经签名下载 URL 读取私有盘文件（update 权限即可）

- 结论与证据：见 `REPORT-CVE-2026-156960.md` / `REPORT-CVE-2026-156962.md`、`poc/cve-2026-1569*.py`、`evidence/CVE-2026-1569*.pcap`
- 机器可读清单：`MANIFEST.json`（镜像 digest、tar 校验和、pcap sha256/帧数/nonce 均以此为准）
- 镜像角色：`repro`（最小 Laravel 12 应用 + Sharp 9.24.3 包本体）

## 1. 导入镜像

```bash
docker load -i sharp_9.24.3.tar
docker images | grep sharp          # 查看导入后的镜像名与 tag（sharp:9.24.3）
# tar 校验和以 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 为准：
python3 -c "import json;m=json.load(open('MANIFEST.json'));print(m['image']['tar_sha256'], m['image']['tar_bytes'])"
sha256sum sharp_9.24.3.tar
```

镜像 digest：`sha256:e315b3f155c8b473abb22dda0a857da27dc2df10740a05482f2caea20cb03282`（role=repro，见 `MANIFEST.json`）。

## 2. 启动

```bash
docker run -d --name sharp-9243-vuln -p 127.0.0.1:19280:80 sharp:9.24.3
# 端口可以自选；用 `docker run -P` 时每次会重新随机分配端口，用 `docker port sharp-9243-vuln` 现查
curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' http://127.0.0.1:19280/sharp/login   # 期望 200
```

不需要任何特权参数（不需要 `--privileged` / `--cap-add` / `--device`，也不需要 `--network host`）。

## 3. 默认凭据

- Sharp 后台登录：`http://127.0.0.1:19280/sharp/login`
  - 账号 `editor@example.test`，口令 `editor-pass-2026`
  - 该用户对实体 `person` 只有 instance **#1** 的 `view`/`update` 权限（策略 `App\Sharp\Policies\PersonPolicy` 写死 `instanceId == 1`）。
- 数据库：SQLite（`/var/www/html/database/database.sqlite`，容器内），无独立 DB 服务。
- 环境变量：`.env` 已内置在镜像里（`APP_ENV=production`、`APP_DEBUG=false`、`APP_URL=http://localhost`），一般无需覆盖。

## 4. 一键验证

```bash
# 1) 干净容器上（重要：PoC 有"触发前缩略图 URL 应为 404"的前置检查，重复验证请重建容器）
python3 poc/cve-2026-156960.py --target http://127.0.0.1:19280
# 末行应为：REPRO_VERDICT: PASS ...

# 2) 第二条（CVE-2026-156962，同样要求全新容器）
python3 poc/cve-2026-156962.py --target http://127.0.0.1:19280

# 3) 带抓包与 nonce 绑定的正式验证（需宿主有 dumpcap；每条 CVE 都在全新容器上跑）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156960.py \
    --target http://127.0.0.1:19280 --cve CVE-2026-156960 --project "$PWD" \
    --capture-port 19280 --iface lo --update-manifest --force
```

手工观察要点：

- 登录后 `POST /sharp/api/root/upload/thumbnail/person/1`，JSON body `{"path":"tmp/pending-upload-9f3a.svg","disk":"local","width":1200,"height":1000}`（需带 `X-XSRF-TOKEN` 头）→ 200，返回 `thumbnail` URL；
- 访问该 URL 得到 `SHARP-9243-PRIVATE-FILE-CANARY-9f3a7c21`（该文件在容器内 `storage/app/private/tmp/pending-upload-9f3a.svg`，直接经 `/storage/...` 访问是 404）。

## 5. 已知现象（不是坏了）

- **重复跑 PoC 会失败**：第二次运行时 `storage/app/public/thumbnails/tmp/pending-upload-9f3a.svg` 已存在（156960 的"触发前不存在"控制项），且实体 picture 已被改成私有路径（156962 的"触发前 picture 指向合法文件"控制项）。请 `docker rm -f sharp-9243-vuln` 后用新容器重跑。
- 156962 的更新请求返回 302（随后跳转 `/sharp/root?highlighted_entity_key=…` 是 404），这是 Sharp 9.24.3 在该路径下 `previous_page_url` 缺失时的正常重定向，不影响落库；PoC 以重新加载表单页为准。
- **`../` 路径返回 500**：这是预期现象——`Storage::disk()->get('tmp/../../.env')` 被 league/flysystem 3.x 的 `PathTraversalDetected` 拦截（`APP_DEBUG=false` 下只看到 `{"message":"Server Error"}`）；但触发该请求时 Sharp 已先在 public 盘根创建了 `1337-1337_q-90/` 目录（可用 `GET /storage/1337-1337_q-90/` 见 403 验证）。
- 缩略图 URL 的主机名是 `http://localhost`（来自 `APP_URL`），实际访问请换成你的映射地址；PoC 已按路径在本机 target 上请求。
- Apache 启动日志里有 `AH00558: Could not reliably determine the server's fully qualified domain name`，不影响功能。
- 镜像里 Composer 的 advisory 拦截被关闭（`composer.json` 的 `policy.advisories.block=false`）才能安装到受影响的 9.24.3；这是复现环境的有意设置，与漏洞无关。

## 6. 安全声明

- 默认口令很弱，且本镜像故意运行**含漏洞**的 Sharp 9.24.3。
- **严禁把容器端口暴露到公网或任何不可信网络**；请只监听 `127.0.0.1`（例如 `-p 127.0.0.1:<端口>:80`），用完 `docker rm -f`。
- 镜像内预置的"私有文件"（SVG/HR 图片）都是演示用假数据。

## 7. 这个环境不展示什么（边界）

- 只展示 Sharp **9.24.3** 受影响版本；**未**构建/实测修复版 9.24.4 / 10.0.0（两份报告 §7 已写明，修复结论来自官方 commit 比对）。
- 只配置并实测了私有 `local` 盘；`s3` 等云盘未配置。
- 公告中"用 `../` 把文件放到 thumbnails 目录之外并读取任意文件"的子向量在本栈（Laravel 12 + flysystem 3.36）不可达：源读取被 Flysystem 规范化拦截（500），能观察到的只是**目录**逃逸（触发 C）。可稳定复现的核心影响是"任意 `path`/`disk` 读取私有盘上的 SVG/图片并公开暴露"。
- 这是最小 Laravel 应用 + Sharp 包本身，不是某个真实业务系统的完整镜像；漏洞点只依赖 Sharp 控制器逻辑，故结论可迁移，但真实系统的盘配置/策略需自行核对。

## 8. 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156960 | PASS | 250 | evidence/CVE-2026-156960.pcap | poc/cve-2026-156960.py | REPORT-CVE-2026-156960.md | authenticated sharp 9.24.3 POST /sharp/api/root/upload/thumbnail/person/1 (path=tmp/pending-upload-9f3a.svg, disk=local) -> 200 http://localhost/storage/thumbnails/tmp/pending-upload-9f3a.svg?1797975643; GET /storage/thumbnails/tmp/pending-upload-9f3a.svg?1797975643 -> 200, 364 bytes, contains canary SHARP-9243-PRIVATE-FILE-CANARY-9f3a7c21 from private local disk (direct /storage/tmp/pending-upload-9f3a.svg -> 404); private image data/HR/id-card-7731.jpg re-published; unauth=401; no-view instance=403; '../' path -> HTTP 500 and created dir outside thumbnails (GET /storage/1337-1337_q-90/ 404->403) |
| CVE-2026-156962 | PASS | 190 | evidence/CVE-2026-156962.pcap | poc/cve-2026-156962.py | REPORT-CVE-2026-156962.md | authenticated sharp 9.24.3 POST /sharp/root/s-list/person/s-form/person/1 (picture path=tmp/pending-upload-9f3a.svg, disk=local) persisted client path/disk; form reload exposes signed download_url http://127.0.0.1:19280/sharp/root/download/person/1?disk=local&expires=1797982854&path=tmp%2Fpending-upload-9f3a.svg&sig -> GET HTTP 200, 364 bytes with canary SHARP-9243-PRIVATE-FILE-CANARY-9f3a7c21 (private file /storage/tmp/pending-upload-9f3a.svg directly 404; no-update instance=403) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
