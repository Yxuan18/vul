# jimmy201602 WebTerminal 0.9.6.1（Python/Django 旧版）—— 复现镜像 + CVE-2026-160151 复现交付

本目录是交付根目录：一个 **WebTerminal（Python/Django 旧版）** 通用复现镜像（`role=repro`），以及
CVE-2026-160151（`webterminal/settings.py` 硬编码 `SECRET_KEY` 被用作 DRF SimpleJWT 的
`SIMPLE_JWT.SIGNING_KEY`，可离线伪造管理员 access token 绕过认证）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160151.md`
- PoC：`poc/cve-2026-160151.py`；证据：`evidence/CVE-2026-160151.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160151-nvd-candidates.md`（关键词 `webterminal`，通道 `api+cveorg`，命中 2、候选 1 条 `CVE-2026-67614` 因 other-product 跳过、已选 0，无新增候选）

## 镜像

- 交付镜像 tag：`webterminal:0.9.6.1-w023`
  - digest：`sha256:e6bbf6e2c11888efc73bcaebebf5c73b9675107e7fd01cbaacbc2320b83d1283`
  - 大小：275,578,013 bytes（瘦身前 1,504,257,689 bytes，`repro-rebuild`）
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（文件名 `webterminal_0.9.6.1_w023.tar`），
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（external tar，不在本目录内）。
- 构建：上游 `https://github.com/jimmy201602/webterminal` commit
  `42a1f0d23fd765d4c0bc2738aab7da9c8986743f`（master，Python/Django 旧版实现），底座
  `python:3.8-slim`；源码未修改，按上游 Dockerfile 复制 `extra_settings.py.example` 并在构建期
  `makemigrations` / `migrate` / `createsuperuser.py`。
- 瘦身手段：`python:3.8-slim` 底座、apt `--no-install-recommends` + 同层清 apt lists/doc/man、
  `pip --no-cache-dir`、`PYTHONDONTWRITEBYTECODE`、不拷贝 `helper/`（安装包）、`docs/`、`frontend/`、
  `guacdclient/`、`plugins/`、`static/plugins/`、`.git`、`.github`。
- 构建文件与源码分析材料已归档到兄弟目录 `webterminal_0.9.6.1_build/`（不在交付目录内）。
- 镜像名不含私有命名空间前缀；前缀由构建者/使用方本机决定（用下面自发现命令即可加载）。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内
docker load -i /path/to/*_w023.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^webterminal:0\.9\.6\.1-w023$' | head -1)
echo "$IMG"          # webterminal:0.9.6.1-w023
sha256sum /path/to/*_w023.tar   # 与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 对照
```

## 启动

```bash
docker run -d --name webterminal-0.9.6.1-w023 \
  -p 127.0.0.1:18023:8000 \
  webterminal:0.9.6.1-w023
# 就绪约 3-5 秒（容器内启动 redis-server + daphne）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18023/common/api/users/   # 401
docker port webterminal-0.9.6.1-w023
```

- 也可用 `docker run -P`，但 `-P` 每次重新分配随机宿主端口，需 `docker port <容器名>` 现查，且 `-P`
  会发布到宿主所有接口（安全提示见下）；建议像上面一样只绑 `127.0.0.1`。
- 容器内：`0.0.0.0:8000` daphne（Django ASGI）；`127.0.0.1:6379` redis-server（channels_redis 需要，不对外发布）。

## 配置与凭据（实验数据，仅本地复现）

- **关键点**：镜像保持上游默认配置，`webterminal/settings.py` 第 25 行硬编码
  `SECRET_KEY = '$@naaul9f4zi*3s%bze)5cq)q5ufwi!gj5do=area84pimi9p*'`，同文件 `SIMPLE_JWT` 中
  `'SIGNING_KEY': SECRET_KEY` —— 这是漏洞触发条件，未做任何替换。
- `extra_settings.py` 来自上游 `extra_settings.py.example`（`DEBUG=False`、`SESSION_COOKIE_AGE=30*60`）。
- 数据库：SQLite `/opt/webterminal/db/db.sqlite3`（镜像内构建期已 migrate）。
- 应用管理员（上游 `createsuperuser.py` 默认）：用户名 `admin` / 口令 `password!23456`，id=1，
  `is_superuser=True`（**实验默认弱口令**，仅用于本地复现与 PoC 交叉验证）。

## 一键验证

```bash
curl -s --noproxy '*' -o /dev/null -w 'no-auth /common/api/users/ -> %{http_code}\n' \
     http://127.0.0.1:18023/common/api/users/                       # 401
# 完整 PoC（硬编码密钥伪造 admin token / 创建用户 / 对照组 / 交叉验证）
python3 poc/cve-2026-160151.py --target http://127.0.0.1:18023       # 末行 REPRO_VERDICT: PASS ...
```

## 已知现象

- 启动约 3-5 秒才就绪（redis-server + daphne）；期间连接失败属正常。
- 容器以 root 运行；仅限本地实验。
- `/api/token/` 登录成功返回的 access token 用硬编码 SECRET_KEY 可离线验签——用于确认服务端
  `SIMPLE_JWT.SIGNING_KEY` 就是 `settings.py` 的硬编码 `SECRET_KEY`。
- 默认认证类是 `rest_framework_simplejwt.authentication.JWTAuthentication`：伪造 token 的 `user_id`
  必须对应数据库里存在的用户（id=1 的 admin）；把 payload 里 `is_superuser` 改成 `true` 对不存在的
  user_id 无效（返回 401 `User not found`），这是上游默认配置的实际行为。
- 版本说明：上游最新 tag `0.9.6.1`（2019）的 `settings.py` 无 `SIMPLE_JWT` 代码；`SIMPLE_JWT` 自
  commit `39dd23b`（2020-10-23）起存在于 master。CVE/issue 指向的是 master 上的 `settings.py:25` 与
  `settings.py:197`，本镜像即基于 master 构建。

## 安全声明

- 镜像内**默认口令弱**（管理员 `admin`/`password!23456`，由上游 `createsuperuser.py` 写死；本文档公开），
  仅用于本地离线复现；**严禁暴露到公网或不可信网络**。
- 漏洞利用会伪造管理员 token 并写入数据库；只在授权实验环境执行 PoC。

## 这个环境不展示什么（边界）

- 不含 nginx 反代、guacd、webterminal helper、Go 1.1 重写版。
- 不含源码树中的 `helper/` 安装包、`docs/`、`frontend/`、`guacdclient/`、`plugins/`、`static/plugins/`
  （瘦身移除，与 HTTP API/JWT 校验无关）。
- 未验证 WebSocket / 终端会话、OTP/MFA 开启态、RDP/VNC 与录屏回放。
- 未验证 tag `0.9.6.1` 原版（无 SIMPLE_JWT）与 Go 1.1 版本（CVE 只针对 Python/Django 旧版）。

## 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160151 | PASS | 105 | evidence/CVE-2026-160151.pcap | poc/cve-2026-160151.py | REPORT-CVE-2026-160151.md | 硬编码 SECRET_KEY（settings.py:25 = SIMPLE_JWT.SIGNING_KEY）离线伪造 HS256 admin token：GET /common/api/users/ 200 返回 admin/admin@admin.com；POST /common/api/users/ 创建 w023-27755e8b86 并回读；对照：无凭据 401、错误密钥 token 401、正确密钥但不存在 user_id 401；/api/token/ 服务端签发 token 用硬编码密钥验签一致 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
