# bitmagnet 0.10.0 —— 复现镜像 + CVE-2026-156779 / CVE-2026-156780 复现交付

本目录是交付根目录：一个从上游 `bitmagnet` **v0.10.0** 源码构建的通用复现镜像（`role=repro`，
自带 PostgreSQL 16，单容器即可运行），以及两条漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-156779**（种子）：未认证远程 DoS —— DHT `NodeAddr.UnmarshalBinary` 负长度切片 panic，
  单个伪造 UDP datagram 使整个进程退出。
- **CVE-2026-156780**（扩展复现，`discovered_from: CVE-2026-156779`）：默认宽松 CORS +
  无 Origin/CSRF 校验导致跨站请求伪造 —— 跨源页面可读 torrent 索引、经 `/import` 写入记录、
  执行 `torrent.delete` 等破坏性变更。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156779.md`、`REPORT-CVE-2026-156780.md`
- PoC：`poc/cve-2026-156779.py`、`poc/cve-2026-156780.py`
- 证据：`evidence/CVE-2026-156779.pcap`、`evidence/CVE-2026-156780.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选：`docs/CVE-2026-156779-nvd-candidates.md`（关键词 `bitmagnet`，通道 `api+cveorg`，
  命中 2 / 已选 1 = CVE-2026-156780，已复现 PASS）

> 两条漏洞共用同一个 `bitmagnet:0.10.0` 镜像、同一个容器启动命令，但验证时各自重新起容器：
> CVE-2026-156779 的 PoC 会把进程打崩（容器 `Exited (2)`），CVE-2026-156780 的 PoC 不崩溃、可重复跑。
> 跑 CVE-2026-156780 之前请重新 `docker run` 一个新容器（见下文各节）。

## 镜像

- 交付镜像 tag：`bitmagnet:0.10.0`；digest：`sha256:2fad108e1f13cf19bc8f8f8017bdbc98416f1e1149a419350377b27b0c9bf3af`
- 来源：GitHub `bitmagnet-io/bitmagnet` tag `v0.10.0` 的源码 tarball（sha256
  `9a5783f1560442be76f7cd81a8b4a053a8864c17d6e57a8b0890ed784a1c18b8`），用 `golang:1.23.6-alpine3.20`
  （与 `go.mod` 的 `go 1.23.6` 一致）`CGO_ENABLED=0` 静态构建；运行阶段 `alpine:3.20` +
  PostgreSQL 16（`postgresql16` + `postgresql16-contrib` 提供 migration 需要的 `pg_trgm`）+ 客户端。
  镜像**未修改 bitmagnet 源码**，漏洞是上游 0.10.0 的原始缺陷。
- 构建材料（`docker/` 源码树、Dockerfile、entrypoint、构建/运行日志）已归档到兄弟目录
  `bitmagnet_0.10.0_build/`，不在交付目录内。
- 镜像名里没有私有命名空间前缀（构建时另 tag 了一份不带前缀的同 ID 镜像导出；交付 tar 里的镜像名
  即 `bitmagnet:0.10.0`）。

## 导入镜像

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.10\.0$' | head -1)
echo "$IMG"          # bitmagnet:0.10.0
sha256sum *.tar      # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name bm_156779 \
  -p 127.0.0.1:33330:3333 \
  -p 127.0.0.1:33340:3334/udp \
  "$IMG"
docker port bm_156779          # 查看实际端口映射（用 -P 时每次端口都不同，务必现查）
until [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:33330/)" = 301 ]; do sleep 1; done
docker logs bm_156779 | tail -5
#  应看到: started worker {"key":"dht_crawler"} / {"key":"queue_server"} / {"key":"http_server"}
```

- 容器内默认端口：
  - HTTP API / WebUI / GraphQL：`:3333/tcp`（`/` 返回 301 重定向到 WebUI；`/graphql`、`/metrics` 等）
  - DHT UDP server：`:3334/udp`（`DHT_SERVER_PORT=3334`，默认值；`dht_crawler` worker 启动它）
  - 内嵌 PostgreSQL 16：`127.0.0.1:5432`（只在容器内）
- 镜像内入口 `entrypoint.sh` 会先启动内嵌 PostgreSQL（首次启动 `initdb` 到 `/var/lib/postgresql/data`，
  建库 `bitmagnet`），再 `exec bitmagnet worker run --all`。
- **复现 CVE-2026-156779 必须发布 `3334/udp`**（本仓库 PoC 用宿主 `127.0.0.1:33340/udp`）。只发布 HTTP
  端口时 DHT 不可达，漏洞不成立。
- 默认凭据：PostgreSQL `postgres` / `postgres`（库 `bitmagnet`），只监听容器内 `127.0.0.1`；
  bitmagnet 本身**没有登录鉴权**（默认 WebUI/GraphQL 对本机开放）。都可以用环境变量覆盖：
  `POSTGRES_*`（`POSTGRES_HOST/PORT/USER/PASSWORD/NAME/SSLMODE` 或 `POSTGRES_DSN`）、
  `DHT_SERVER_PORT`、`DHT_CRAWLER_SCALING_FACTOR`、`DHT_CRAWLER_BOOTSTRAP_NODES`、`TMDB_ENABLED`、
  `HTTP_SERVER_*` 等（配置键大写、点换下划线，见上游 `bitmagnet config show`）。
- 镜像内已设置的环境变量（入口脚本）：`POSTGRES_HOST=127.0.0.1`、`POSTGRES_PORT=5432`、
  `POSTGRES_USER=postgres`、`POSTGRES_PASSWORD=postgres`、`POSTGRES_NAME=bitmagnet`、
  `POSTGRES_SSLMODE=disable`、`TMDB_ENABLED=false`、`DHT_SERVER_PORT=3334`、
  `DHT_CRAWLER_SCALING_FACTOR=1`、`DHT_CRAWLER_BOOTSTRAP_NODES=127.0.0.1:9`。
  其中 `DHT_CRAWLER_BOOTSTRAP_NODES=127.0.0.1:9` 是**为了让靶机在 PoC 发送前不会被公网 DHT 回复打崩**
  （见「已知现象」）；DHT server 仍监听 `0.0.0.0:3334/udp` 并响应任何入站 KRPC。

## 一键验证

```bash
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:33330/    # 301
```

手工复现 CVE-2026-156779（注意：会立刻把靶机进程打崩）：

```bash
REPRO_NONCE=manual-nonce-156779 REPRO_HTTP_PORT=33330 \
  python3 poc/cve-2026-156779.py --target 127.0.0.1:33340
# 末行应为：REPRO_VERDICT: PASS ...
docker inspect --format 'ExitCode={{.State.ExitCode}}' bm_156779     # 2
docker logs bm_156779 2>&1 | tail -30    # panic: runtime error: makeslice: len out of range @ nodeaddr.go:35
```

一体化抓包 + nonce 绑定 + 校验（需要 dumpcap/tshark，见插件 preflight）：

```bash
docker rm -f bm_156779; docker run -d --name bm_156779 \
  -p 127.0.0.1:33330:3333 -p 127.0.0.1:33340:3334/udp "$IMG"
until [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:33330/)" = 301 ]; do sleep 1; done
REPRO_HTTP_PORT=33330 bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156779.py \
  --project "$PWD" --target 127.0.0.1:33340 --cve CVE-2026-156779 \
  --capture-filter "udp port 33340" --iface lo --update-manifest
# 末行：REPRO_VERIFY: PASS
```

说明：这是 UDP 漏洞，抓包用 `--capture-filter "udp port <宿主UDP端口>"`（不能用 `--capture-port`）；
PoC 开头 0.8s / 结尾 1.5s 的延时用来等 `dumpcap` 附着并让 pcapng 缓冲落盘。

手工复现 CVE-2026-156780（跨源 CSRF；**不崩溃进程**，需一个**新起的**容器，见下面的命令；
PoC 会导入一条随机 infoHash 的 torrent 并在末尾删除它，可重复跑）：

```bash
docker rm -f bm_156779; docker run -d --name bm_156779 \
  -p 127.0.0.1:33330:3333 -p 127.0.0.1:33340:3334/udp "$IMG"
until [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:33330/)" = 301 ]; do sleep 1; done
REPRO_NONCE=manual-nonce-156780-a1 python3 poc/cve-2026-156780.py --target http://127.0.0.1:33330
# 末行应为：REPRO_VERDICT: PASS ...
```

一体化抓包 + nonce 绑定 + 校验：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156780.py \
  --project "$PWD" --target "http://127.0.0.1:33330" --cve CVE-2026-156780 \
  --capture-filter "tcp port 33330" --iface lo --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

## 已知现象

- 首次启动需要约 3–6 秒跑 PostgreSQL `initdb` 和 bitmagnet 的 19 个 goose migration；日志出现
  `goose: successfully migrated database to version: 19` 后才开始监听 HTTP/DHT。
- **用上游默认 DHT bootstrap 时，容器可能自行崩溃**：默认 bootstrap 是公网 DHT
  （`router.bittorrent.com:6881` 等），crawler 发出的查询收到真实节点的回复时，如果回复里的
  `ip`/`values` 字段长度 < 2 字节，同样会触发 `nodeaddr.go:35` 的 panic（构建期实测约 23 秒后自崩）。
  本镜像已把 `DHT_CRAWLER_BOOTSTRAP_NODES` 设为 `127.0.0.1:9` 以避免这种与 PoC 无关的崩溃；
  想观察公网自发触发可用 `-e DHT_CRAWLER_BOOTSTRAP_NODES=router.bittorrent.com:6881` 覆盖。
- `docker stats` 里该容器常驻内存约几十 MB（crawler scaling factor 降到 1）；属正常。
- 日志里的 `TMDB` 相关告警是因为 `TMDB_ENABLED=false`，不影响功能。
- 容器 `Exited (2)` 且日志末尾是 `panic: runtime error: makeslice: len out of range` —— 这就是漏洞
  触发后的正常结果（进程崩溃），不是镜像坏了。
- 上游目前没有修复版（2026-12-23 检查 `main` 与 `v0.10.1-beta.1` 仍是同一份有缺陷代码）；issue #537
  给出了建议修复（检查 `len(b) < 2` 并给读循环加 `recover()`）。

## 安全声明与边界

- 这是**漏洞复现环境**，bitmagnet 本身没有认证，且 DHT UDP 端口是未认证暴露面。**严禁暴露到公网或
  不可信网络**；只映射到 `127.0.0.1` 或隔离实验网段。内嵌 PostgreSQL 默认口令 `postgres`，只在容器内
  监听，不要另行发布到宿主。
- 该环境只证明 CVE-2026-156779 与 CVE-2026-156780 在 bitmagnet 0.10.0 上成立；
  不代表其他版本（0.1.0–0.9.x）也逐个实测过（源码同构，但只在 0.10.0 动态验证）。
- CVE-2026-156779 没有「修复版」可对照（上游未修复）；对照基于 PoC 内的合法 ping 与 2 字节 `ip` 边界。
  详见 `REPORT-CVE-2026-156779.md` §7。
- CVE-2026-156780 是服务端视角验证（带外域 `Origin` 的 HTTP 请求 + 读 `Access-Control-*` 响应头），
  **没有起真实浏览器**做端到端；公网页面对 `127.0.0.1` 的浏览器私有网络访问限制属浏览器策略，
  不是 bitmagnet 的防护。详见 `REPORT-CVE-2026-156780.md` §7。
- 扩展检索（`docs/CVE-2026-156779-nvd-candidates.md`）：NVD 网页通道无结果，降级用 NVD API 2.0
  `keywordSearch` + CVE.org（通道 `api+cveorg`），未做产品过滤降级（同产品候选 CVE-2026-156780 已复现）。
  候选不再递归扩展。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156779 | PASS | 11 | evidence/CVE-2026-156779.pcap | poc/cve-2026-156779.py | REPORT-CVE-2026-156779.md | bitmagnet DHT 127.0.0.1:33340 answered valid ping and 2-byte-ip boundary query, then a single crafted datagram (ip=0-byte string) triggered negative slice length panic; process stopped answering UDP (and HTTP) probes; nonce=RV-6ec26d2ee... |
| CVE-2026-156780 | PASS | 104 | evidence/CVE-2026-156780.pcap | poc/cve-2026-156780.py | REPORT-CVE-2026-156780.md | bitmagnet http://127.0.0.1:33330 default CORS allows foreign Origin http://evil.example (ACAO:*, POST allowed), has no Origin/CSRF check: cross-origin /import wrote torrent 9a4262493c14.., cross-origin putTags + suggestTags + torrent.delete all executed; control (DELETE preflight) not allowed |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
