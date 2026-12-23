# Wallabag 2.6.17 —— 复现镜像 + CVE-2026-156965 复现交付

本目录是交付根目录：一个 wallabag **2.6.17** 复现镜像（`role=repro`，官方 Docker 镜像原样使用），
以及 **CVE-2026-156965**（`EntriesExport::produceEpub()` 外部引用滥用：已认证用户可用 entry 内容中的
`<link href>` 引用让 PHPePub 在导出 EPUB 时读取本地文件 / 请求内部主机 → 本地文件读取 + SSRF，
CWE-610，CVSS 7.1）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156965.md`
- PoC：`poc/cve-2026-156965.py`；证据：`evidence/CVE-2026-156965.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-156965-nvd-candidates.md`

## 镜像

- 交付镜像 tag（仓库名）：`docker.1ms.run/wallabag/wallabag:2.6.17`（= Docker Hub 官方
  `wallabag/wallabag:2.6.17`，经 `docker.1ms.run` 加速器拉取）；本机另打了不带仓库前缀的别名
  `wallabag:2.6.17`
- digest：`sha256:d0a1bd59b1b136fd9f755224a4fab090a4dac2371ad25bdb8deb71ec0dc61f46`
- 交付 tar：项目根 `wallabag_2.6.17.tar`（sha256 / 字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`）
- 构建内容：**上游官方镜像原样使用，未改镜像**（没有自建 Dockerfile；构建/检查脚本归档在兄弟目录
  `wallabag_2.6.17_build/`，不在交付目录内）。镜像内：wallabag 2.6.17（composer vendor 含
  `wallabag/phpepub` 4.0.10）、PHP 8.2、nginx + php-fpm（s6 管理）、SQLite 默认库
- 镜像名由构建者本机命名空间决定（本交付不写死前缀；见下面自发现命令）

## 导入镜像

```bash
docker load -i wallabag_2.6.17.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'wallabag:2\.6\.17$' | head -1)
echo "$IMG"                       # 导入后的本地镜像名（含构建者前缀）
sha256sum wallabag_2.6.17.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name wallabag-repro -p 127.0.0.1:18190:80 \
  -e SYMFONY__ENV__DATABASE_DRIVER=pdo_sqlite \
  -e SYMFONY__ENV__DOMAIN_NAME=http://127.0.0.1:18190 \
  "$IMG"
# 首次启动会执行 wallabag:install -n（建库 + 默认管理员 + 清缓存），约 20–45 秒
for i in $(seq 1 60); do curl -s --noproxy '*' http://127.0.0.1:18190/api/info >/dev/null && break; sleep 2; done
curl -s --noproxy '*' http://127.0.0.1:18190/api/info; echo
docker port wallabag-repro        # 80/tcp -> 127.0.0.1:18190
```

- 容器内 `:80` = nginx + php-fpm 提供的 wallabag；SQLite 库在
  `/var/www/wallabag/data/db/wallabag.sqlite`；`app/config/parameters.yml` 由 `/etc/wallabag/parameters.template.yml`
  经 `envsubst` 生成（含应用 `secret`）。
- **默认管理员账户：`wallabag` / `wallabag`**（`wallabag:install -n` 的默认值，ROLE_SUPER_ADMIN）。
- **安全提示**：默认口令是安装默认弱口令，镜像只用于本地复现；不要发布到公网或不可信网络，
  端口请只绑定 `127.0.0.1`。

## 一键验证

```bash
# 手工跑 PoC（REPRO_NONCE 任意字符串即可看到效果；PoC 需能 docker exec 目标容器 wallabag-repro）
REPRO_NONCE=manual-test python3 poc/cve-2026-156965.py --target http://127.0.0.1:18190
# 末行：REPRO_VERDICT: PASS ...
```

PoC 会：登录 Web（默认管理员）→ 在 `/developer/client/create` 创建 OAuth client →
`/oauth/v2/token` 换 API token → 在容器内 `127.0.0.1:8111` 起一个小 HTTP 服务（内容含本次 nonce）→
创建对照 entry（纯文本）和触发 entry（内容含 3 个 `<link rel="stylesheet" href=...>`：
`../../../../etc/passwd`、`../app/config/parameters.yml`、`http://127.0.0.1:8111/nonce.txt`）→
导出 EPUB 并断言：对照 EPUB 不含这些内容；触发 EPUB 含 `OEBPS/passwd`（与容器 `/etc/passwd`
逐字节一致）、`OEBPS/parameters.yml`、`OEBPS/nonce.txt`（含本次 nonce）；匿名导出被拒（401）。

## 严格判定（抓包 + nonce 绑定）

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156965.py --target http://127.0.0.1:18190 \
  --cve CVE-2026-156965 --capture-port 18190 --iface lo --update-manifest --project .
# 末行：REPRO_VERIFY: PASS
```

本次交付的证据：136 帧抓包（`evidence/CVE-2026-156965.pcap`，sha256
`ada3cfa8188b3a820885f0bec62f13a3f533866cc016897c5791402d01a2c0af`），nonce
`RV-7affe860f2637af9580f9524`（PCAP 原始字节可检索到）。

## 目录

- `poc/cve-2026-156965.py` —— 对照 3 项 + 触发 6 项；仅用官方 API/Web 路径，无自定义补丁
- `evidence/CVE-2026-156965.pcap` —— 136 帧抓包（本次 PoC 运行，含 nonce）；`SHA256SUMS`、`MAP.tsv`
- `REPORT-CVE-2026-156965.md` —— 结论、环境、步骤、证据、对照表、边界
- `docs/CVE-2026-156965-nvd-candidates.md` —— 扩展检索候选
- `MANIFEST.json` —— 交付契约

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156965 | PASS | 136 | evidence/CVE-2026-156965.pcap | poc/cve-2026-156965.py | REPORT-CVE-2026-156965.md | authenticated user stores entry HTML with <link href> refs and /api/entries/{id}/export.epub embeds them via PHPePub EXTERNAL_REF_ADD: EPUB contains the server's /etc/passwd (byte-identical to container file), app/config/parameters.yml (secret) and the response of an internal-only HTTP service on 127.0.0.1:8111 carrying the run nonce (SSRF); controls: anonymous export 401, plain-content entry EPUB has none of these |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
