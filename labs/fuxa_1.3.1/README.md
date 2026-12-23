# FUXA 1.3.1 —— 复现镜像 + CVE-2026-67441 复现交付

本目录是交付根目录：一个 FUXA **1.3.1** 复现镜像（`role=repro`，上游 `frangoteam/fuxa:1.3.1`
官方镜像 + repro 专用启动引导/预置快照），以及一条漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-67441**（种子，CVSS 4.0 8.7 HIGH / CWE-200, CWE-285）：FUXA 在 `server/main.js`
  里用 `express.static()` 注册静态文件路由（`/snapshots` webcam 快照、`/resources` 上传文件、
  `/_images`、`/_widgets`），**在任何认证之前**注册且不带鉴权；即使启用了安全功能
  （`secureEnabled = true`），未认证远程用户仍可读取这些文件。1.3.3 的修复提交
  `2c82ff57860c2bf4c7c70d04db35a57f17bbb79f`（PR #2397 "Webcam image authorization"）给
  `/snapshots` 加了 `snapshotAuth` 中间件（匿名 → 401）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-67441.md`
- PoC：`poc/cve-2026-67441.py`
- 证据：`evidence/CVE-2026-67441.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选：`docs/CVE-2026-67441-nvd-candidates.md`

## 镜像

- 交付镜像 tag（本地命名）：`fuxa:1.3.1`（另有按配置 image_prefix 命名的同 ID 标签，见插件配置）
- digest：`sha256:0bbe0b5efaaeac08fd095045a10670754575c733cb7e50d61d306a08196b2130`
- 交付 tar：项目根 `fuxa_1.3.1.tar`
  （sha256 `f00b27ec90ad56549599a17302a32f8c1db21f67f17c7dd4c906e37d04d451a8`，598754816 字节；
  与 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 一致）
- 构建内容（构建文件归档在兄弟目录 `fuxa_1.3.1_build/`，不在交付目录内）：
  - 基础镜像：`docker.1ms.run/frangoteam/fuxa:1.3.1`（Docker Hub `frangoteam/fuxa:1.3.1`，
    镜像 ID `sha256:b6c55893b5f12233197f91d870e9c64b937e750a2a04de2d4d6e8744944225fb`；
    `package.json` version `1.3.1-2789`；`server/main.js` 第 366 行
    `app.use('/snapshots', express.static(settings.webcamSnapShotsDir))` 无认证）
  - 上游 FUXA 服务端代码**零改动**；新增：
    - `/entrypoint.sh` + `/opt/fuxa-repro/bootstrap.js`：启动前写
      `/usr/src/app/FUXA/server/_appdata/mysettings.json`（`secureEnabled=true`、固定 `secretCode`、
      `tokenExpiresIn=1h`、`enableRefreshCookieAuth=false` 等），然后 `exec node main.js`（上游 CMD）
    - `server/_webcam_snapshots/` 预置 4 张 webcam 快照 JPEG（cam-line1 ×2、cam-packaging ×2，
      命名布局 `<webcamSnapShotsDir>/<camera tag>/<epoch ms>.jpg`，与 FUXA webcam 设备
      `_capture()` 写出的布局一致；每张带明文标记 `FUXA-REPRO-WEBCAM-SNAPSHOT CVE-2026-67441`
      的 JPEG COM 段）
  - 未包含：任何上游之外的补丁；无真实摄像头设备（无 `/dev/video0`）

## 导入镜像

```bash
docker load -i fuxa_1.3.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^fuxa:1\.3\.1$' | head -1)
echo "$IMG"
sha256sum fuxa_1.3.1.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name fuxa_67441 -p 127.0.0.1:18131:1881 fuxa:1.3.1
for i in $(seq 1 30); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18131/api/version)" = "200" ] && break
  sleep 1
done
docker logs fuxa_67441 | head -3
```

- 容器内 `:1881` = FUXA 自带 Node/Express 服务（直接提供静态前端 + API + 静态资源路由）。
- 容器内测试配置（repro 专用，**弱口令/固定密钥，严禁暴露公网/不可信网络**）：
  - `secureEnabled = true`（安全功能已启用；上游默认关闭）
  - 管理员 `admin` / `123456`（FUXA 内置默认管理员，users 库为空时由 `usrstorage.setDefault()` 创建；
    仅在 PoC 的基线步骤使用，不参与漏洞触发）
  - JWT `secretCode` 为镜像内 repro 固定值（`/usr/src/app/FUXA/server/_appdata/mysettings.json`）
  - webcam 快照：`/usr/src/app/FUXA/server/_webcam_snapshots/{cam-line1,cam-packaging}/*.jpg`

## 一键验证

```bash
cd /home/wsl/chat/fuxa_1.3.1
python3 poc/cve-2026-67441.py --target http://127.0.0.1:18131
# 末行：REPRO_VERDICT: PASS ...
```

PoC 行为（对照 → 基线 → 触发）：
1. 对照：匿名 `GET /api/users` → 401；匿名 `GET /api/roles` → 401（安全功能生效）
2. 基线：`POST /api/signin`（admin/123456）→ 200 + JWT；带该 JWT `GET /api/users` → 200
3. 触发：**匿名**（无 token/cookie）`GET /snapshots/cam-line1/1766400000000.jpg` →
   **200 `image/jpeg` 16218 字节**，JPEG 以 `FF D8` 开头且含标记 `FUXA-REPRO-WEBCAM-SNAPSHOT CVE-2026-67441`；
   匿名 `GET /snapshots/cam-packaging/1766400180000.jpg` → **200 `image/jpeg` 16584 字节** 含同标记
4. 健全性：匿名请求不存在的快照 → 404（证明确实是静态目录而非兜底路由）

## 严格判定（抓包 + nonce 绑定）

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-67441.py --target http://127.0.0.1:18131 \
  --cve CVE-2026-67441 --project . --capture-port 18131 --iface lo --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

## 目录

- `poc/cve-2026-67441.py` —— 种子 CVE PoC（未认证读取 /snapshots webcam 快照）
- `evidence/CVE-2026-67441.pcap` —— 74 帧；`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `REPORT-CVE-2026-67441.md` —— 结论、环境、步骤、证据、对照、边界
- `docs/CVE-2026-67441-nvd-candidates.md` —— 扩展检索候选（关键词 `fuxa`）
- `MANIFEST.json` —— 交付契约

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-67441 | PASS | 74 | evidence/CVE-2026-67441.pcap | poc/cve-2026-67441.py | REPORT-CVE-2026-67441.md | anonymous (no token/cookie) GET /snapshots/<camera>/<ts>.jpg returned HTTP 200 image/jpeg webcam snapshots (marker 'FUXA-REPRO-WEBCAM-SNAPSHOT CVE-2026-67441') while secureEnabled=true blocks anonymous /api/users and /api/roles with 401; admin signin works (200 + JWT). /snapshots/cam-line1/1766400000000.jpg -> HTTP 200 (16218 bytes); /snapshots/cam-packaging/1766400180000.jpg -> HTTP 200 (16584 bytes) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
