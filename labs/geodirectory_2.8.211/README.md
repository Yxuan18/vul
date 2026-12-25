# GeoDirectory 2.8.211 漏洞复现环境（CVE-2026-149925）

WordPress 7.2 + GeoDirectory – WP Business Directory Plugin and Classified Listings Directory
（2.8.211，受影响版本）单容器复现环境：容器 `:80` 为受影响站，`:8080` 为修复对照站
（GeoDirectory 2.8.213）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-149925 | PASS | 142 | evidence/CVE-2026-149925.pcap | poc/cve-2026-149925.py | REPORT-CVE-2026-149925.md | stored DOM XSS reproduced on GeoDirectory 2.8.211: unauthenticated guest listing #12 stored pending, admin preview rendered data-indicators-class break-out; after approval headless Chromium set title='XSSPWNRVd1508898ad', injected <img onerror> and called back /xss-probe.php with nonce (2 hits); fixed control: fixed gd=2.8.213 stored_exec_markup=False sanitized=True chromium_title='PoC rvd1503ef5f listing - GeoDirectory Lab 2.8. |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 导入镜像

交付目录顶层有一个镜像 tar（校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，
交付目录不保留 `.tar.sha256` 伴生文件）：

```bash
cd <交付目录>
sha256sum *.tar                 # 与 MANIFEST.json 的 image.tar_sha256 比对
stat -c%s *.tar                 # 与 image.tar_bytes 比对
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'wordpress-geodirectory:2.8.211'
```

（镜像仓库命名空间由本机镜像命名规则决定，`docker images` 自发现即可；MANIFEST 里只记录
不带命名空间的 `image.tag`。）

## 2. 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'wordpress-geodirectory:2.8.211' | head -1)
docker run -d --name gd-149925-repro -p 18090:80 -p 18091:8080 "$IMG"
docker port gd-149925-repro     # 查宿主端口（-P 每次重新分配，端口会变）
```

- 容器内 `:80` → `/var/www/html`：WordPress 7.2 + GeoDirectory **2.8.211**（受影响站，库 `gd211`）
- 容器内 `:8080` → `/var/www/html-213`：WordPress 7.2 + GeoDirectory **2.8.213**（修复对照，库 `gd213`）
- 首次启动需等 MariaDB 起来（几秒），镜像带 HEALTHCHECK（`/add-listing/` 两站 200）
- 站点 URL 由请求 `Host` 头动态推导，任何宿主端口映射都能正常访问

## 3. 默认凭据

| 用途 | 账号 | 口令 |
|---|---|---|
| WordPress 管理员（两站都是） | `admin` | `Gd-Admin-Passw0rd!2026` |
| MariaDB（库 `gd211` / `gd213`） | `gd` | `GdLabDb2026!` |

PoC 使用的管理员凭据可用环境变量 `GD_ADMIN_USER` / `GD_ADMIN_PASS` 覆盖。

## 4. 一键验证

- 受影响站首页：`http://127.0.0.1:18090/` → 200，GeoDirectory 站点
- 前端提交页：`http://127.0.0.1:18090/add-listing/` → 跳转到 `/add-listing/places/`，显示
  "Add Place" 表单（未登录访客可见，实验室打开了 GeoDirectory 的 "Allow posting without
  logging in?" 设置）
- 修复对照站：`http://127.0.0.1:18091/` → 200（GeoDirectory 2.8.213）
- 完整复现（PoC 自动完成 未认证提交 → 管理员审阅 pending → 审批发布 → 容器内 headless Chromium
  真实执行 → 回调取证 → 修复对照）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-149925.py --project . \
    --target http://127.0.0.1:18090 --cve CVE-2026-149925 \
    --capture-port 18090 --timeout 240 --update-manifest
# 或单独跑（不抓包）：
REPRO_NONCE=RV-xxxx python3 poc/cve-2026-149925.py --target http://127.0.0.1:18090 --json
```

结论与证据见 `REPORT-CVE-2026-149925.md`（`复现结果：PASS`）。

## 5. 已知现象（不是镜像坏了）

- 容器没有外网（`WP_HTTP_BLOCK_EXTERNAL`），页面里的地图瓦片等外部资源加载不出来；
  容器内 Chromium 跑 PoC 时带 `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"`
  让外部请求快速失败，否则页面会等待网络而卡住。
- 两站共用同一个 lab 回调日志 `/var/log/gd-xss-probe.log`（`xss-probe.php?dump=1` 读、
  `?reset=1` 截断，日志文件 0666、目录 root 属主故 reset 用截断而非删除）。PoC 每步前会 reset。
- 未登录访客提交 listing 时，GeoDirectory 会用表单里的 user_login/user_email 自动注册一个
  订阅者账号（每个 listing 一个），这是插件 `check_logged_out_author()` 的正常行为。
- 新 listing 默认 `pending`（GeoDirectory "New listing default status" 默认值）。WordPress 对
  pending 帖子要求登录且有编辑权限才能看预览；管理员账号 `admin` 可以打开提交返回的
  preview 链接（`/?post_type=gd_place&p=<id>&preview=true`）。
- 2.8.213 对照站会把 `data-indicators-class` 清洗成纯类名字符（保存阶段），页面仍正常渲染，
  只是不执行脚本。
- 镜像里 MariaDB 数据是构建时烘焙的，容器重启后回到初始状态（基线 listing "Benign baseline
  listing" 仍在，PoC 新提交的 listing 没了）。

## 6. 安全声明

- 实验室默认口令很弱（管理员 / 数据库口令已写在上面），**只用于本地隔离实验**；
  严禁把端口暴露到公网或不可信网络。
- 容器内 `xss-probe.php` 只是写固定日志文件的观察端点，不含凭据；不要把它带到生产。

## 7. 这个环境不展示什么（边界）

- 只复现 **GeoDirectory 2.8.211**（受影响）与 **2.8.213**（修复）两个版本；没有构建 2.8.212
  （changelog 显示修复在 2.8.212，但未单独实测）。
- 管理员在 pending 状态的浏览器内执行没有直接用 Chromium 录到：WordPress 对 pending 帖子的
  预览要求登录会话；PoC 用管理员 HTTP 会话确认 preview 页渲染出 payload 标记并加载同一份
  `geodirectory.min.js?ver=2.8.211`，随后按审核流程“发布”再用 Chromium 验证真实执行。
- 浏览器内触发的回调走容器 loopback，宿主机抓包看不到；PCAP 绑定靠宿主侧请求里含 nonce 的
  POST body、`X-Repro-Nonce` 头和 `dump=1` 响应。
- 只测了默认 AyeCode UI (Bootstrap 5) 设计风格、Twenty Twenty-One 主题、PHP 8.2 / WP 7.2；
  其他主题/风格/版本的差异未覆盖。

## 8. 文件清单

- `MANIFEST.json` — 交付契约（镜像 digest / tar 校验和 / CVE 条目 / nonce / pcap 校验）
- `REPORT-CVE-2026-149925.md` — 复现报告（判定依据、PCAP 摘要、对照、边界）
- `poc/cve-2026-149925.py` — 可独立运行的 PoC（末行 `REPRO_VERDICT: ...`）
- `evidence/CVE-2026-149925.pcap` — 抓包证据（`SHA256SUMS` / `MAP.tsv` 同目录）
- `docs/CVE-2026-149925-nvd-candidates.md` — 扩展检索结果（单跳候选文档）
- 顶层镜像 tar — 交付镜像（校验和见 `MANIFEST.json`）
