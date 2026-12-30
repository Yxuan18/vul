# NewsBlur commit 42e5bd9 —— 复现镜像 + CVE-2026-161354 复现交付

本目录是交付根目录：一个 **NewsBlur**（`github.com/samuelclay/NewsBlur`，受影响 commit
`42e5bd9129a252a784e3d738ce55d26dcd8fe337`，修复提交 `d11247a` 的父提交）的单容器通用复现镜像
（`role=repro`），以及 CVE-2026-161354 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、外部 tar 校验和、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-161354.md`
- PoC：`poc/cve-2026-161354.py`
- 证据：`evidence/CVE-2026-161354.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-161354-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`newsblur:42e5bd9`
- digest：`sha256:48327dee2faf116660a176de487f1e3e8866a2feaf2b582f5f64be1f1343d397`
- 镜像大小：1,206,369,656 字节（`docker image inspect`）
- 交付 tar：**不在交付目录内**，由交付方放在外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`，
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准；用 `sha256sum *.tar`
  对照，文件名按约定为 `<app>-<version>.tar` 前缀形式，可用 `ls *.tar` 自发现）。
- 构建（构建材料由 `clean-delivery.sh` 归档到兄弟目录 `newsblur_42e5bd9_build/`）：
  - 依赖阶段 `nb-base`（`python:3.9-slim` + 上游 `requirements.txt` 的 134 个包）
  - 运行阶段 `Dockerfile.slim`：只安装运行时库 + `postgresql` + `redis-server`，从依赖阶段拷贝
    `site-packages` 与 `gunicorn`，拷贝 commit 42e5bd9 源码子集（`apps/ newsblur_web/ utils/ vendor/
    templates/ config/ localization/languages.json manage.py`），镜像构建期完成数据库迁移与假数据写入
  - 瘦身审计：`profile=repro-rebuild`，`before_bytes`（单阶段基线的实测字节数）→ `after_bytes`，
    方法见 `MANIFEST.json` 的 `image.slimming.methods`
- 镜像本身不含私有前缀；镜像名前缀由构建者本机决定（用下面的自发现命令取镜像名）。

## 导入镜像

```bash
# 在外部 tar 目录里执行（交付目录内不含任何 *.tar）
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '(^|/)newsblur:42e5bd9$' | head -1)
echo "$IMG"
sha256sum *.tar      # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name nb_cve_161354 -P newsblur:42e5bd9
PORT=$(docker port nb_cve_161354 8000/tcp | head -1 | awk -F: '{print $NF}')   # -P 每次重新分配宿主端口
curl -s --noproxy '*' -A FeedFetcher/1.0 -o /dev/null -w '%{http_code}\n' \
  "http://127.0.0.1:$PORT/reader/folder_rss/1/x/unread/news"                    # 200
```

- 容器内 `:8000` = gunicorn（`repro_wsgi:application`，单 worker 进程 / 8 线程）。
- 容器内自带 **PostgreSQL 17**（127.0.0.1:5432，库 `newsblur`，用户/口令 `newsblur`/`newsblur`，由构建期
  迁移并写入假数据）与 **Redis 7**（127.0.0.1:6579，Django cache + ratelimit），不映射到宿主。
  上游 `docker_local_settings.py` 使用的容器主机名（`newsblur_db_postgres` 等）由入口脚本写入
  `/etc/hosts` 指向 127.0.0.1。
- **MongoDB 用进程内 mongomock 代替**（mongoengine `is_mock=True`，空库 + 假收藏故事在 worker 启动时
  由 `repro_wsgi.py`/`repro_mongo_seed.py` 写入）；镜像内没有 mongod、Elasticsearch、Celery worker。
- 预置假数据（全部是假数据）：
  - 账号 `victim_owner`（`user_id=1`，口令 `repro-owner-pass-2026`），
    `Profile.secret_token=OwnerTk2026x`
  - 目录 `News`（`UserSubscriptionFolders.folders='[{"News": []}]'`，与上游修复提交自带回归测试夹具一致）
  - 一条私有收藏故事 `Lab owner private saved story #1`
- 入口脚本额外启动一个模拟的“owner 自己的 RSS 阅读器”：每 6 秒用真实 token 请求
  `/reader/folder_rss/1/<owner token>/unread/news`，让 60 秒缓存（键为
  `folder_rss:1:news:unread`，不含 token）里保存 owner 自己的响应体——这正是“缓存响应泄露 owner
  secret_token”的真实触发条件。
- **安全提示**：镜像内的口令、secret_token、会话 cookie 都是实验用弱值/假数据；镜像只用于本机复现，
  `-P` 会发布到宿主所有接口，**不要暴露到公网或不可信网络**。

## 一键验证（复现 CVE-2026-161354）

```bash
PORT=$(docker port nb_cve_161354 8000/tcp | head -1 | awk -F: '{print $NF}')
python3 poc/cve-2026-161354.py --target "http://127.0.0.1:$PORT"
# 末行应为：REPRO_VERDICT: PASS ...
```

也可以让验证器自动抓包并核对 nonce（需要 dumpcap）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161354.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-161354 \
    --capture-port "$PORT" --project . --update-manifest
```

PoC 做的事（详见 `REPORT-CVE-2026-161354.md`）：
1. 对照：不存在的 `user_id=424242` 访问 folder RSS → `404`；
2. 触发：`/reader/starred_rss/1/attacker1234/`（任意 token）→ `200`，Atom 含账号私有收藏故事；
3. 触发：`/reader/folder_rss/1/secondtoken99/unread/news`（另一个任意 token）→ `200`，响应体 self link
   泄露 owner 真实 `secret_token`（来自缓存）；
4. 对照：`/reader/autologin/victim_owner/attacker1234/` → `403`；触发：用泄露的 token →
   `302` + `newsblur_sessionid` 会话 cookie（账号接管）。

## 已知现象（不影响功能）

- 启动日志有 Python 3.9 / google-auth 的 FutureWarning；`---> Starting NewsBlur development server...`
  是上游 `settings.py` 在未检测到 task/app env 时的正常打印。
- gunicorn 用 `DEBUG=False`，报错页为自定义 404/500 页面；无静态资源收集（未跑 `collectstatic`，
  上游页面未用到；本漏洞的 RSS 端点是纯服务端视图）。
- 镜像不含 newsblur 前端资源、node 服务与 Elasticsearch；与本漏洞无关。

## 边界（这个环境不展示什么）

- 只包含**受影响版本** commit 42e5bd9。没有在修复提交 `d11247a` 上做动态对照——修复行为
  （`get_private_feed_owner()` 在缓存之前用 `constant_time_compare` 校验 token，错误 token 返回 403）
  仅按上游 diff 静态核对。
- MongoDB 由 mongomock 替代（无 mongod）；三个只操作 Mongo 的 Django 迁移被记为 applied；依赖
  `$where` 聚合的 `MStarredStoryCounts.count_for_user()` 路径由预置计数值跳过（与判定无关）。
- 收藏故事/账号均为假数据；未做多用户规模化枚举、tag/highlights 分支的实测。

## 文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / tar 校验和 / slimming / CVE 条目 / nonce / PCAP） |
| `REPORT-CVE-2026-161354.md` | 复现报告（结论、判定依据、对照、边界） |
| `poc/cve-2026-161354.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT:`） |
| `evidence/CVE-2026-161354.pcap` | 本次 PoC 运行期间的真实抓包（含本次 nonce） |
| `evidence/SHA256SUMS` | PCAP 校验和 |
| `evidence/MAP.tsv` | 抓包溯源（iface/filter/起止时间/tag/nonce） |
| `docs/CVE-2026-161354-nvd-candidates.md` | NVD / CVE.org 关键词扩展候选与跳过原因 |

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161354 | PASS | 108 | evidence/CVE-2026-161354.pcap | poc/cve-2026-161354.py | REPORT-CVE-2026-161354.md | any secret_token opens /reader/starred_rss/1/ and /reader/folder_rss/1/ (HTTP 200, owner=victim_owner); cached folder feed served to token secondtoken99 leaks the owner's real secret_token, which autologins (302+sessionid) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
