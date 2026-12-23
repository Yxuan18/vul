# Daptin 0.13.84 —— 复现镜像 + CVE-2026-156554 复现交付

本目录是交付根目录：一个基于上游官方镜像的 Daptin **0.13.84** 通用复现镜像（`role=repro`），
以及 CVE-2026-156554（未认证 Olric 缓存监听器 → 管理员冒充）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156554.md`
- PoC：`poc/cve-2026-156554.py`；证据：`evidence/CVE-2026-156554.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-156554-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`daptin:0.13.84`；digest：`sha256:ee735b910d8cf3d283b903fee48ee9e76b0f4b8c9d881b254e15204857542ded`
- 来源：上游官方镜像 `daptin/daptin:v0.13.84`（多架构 manifest-list digest
  `sha256:680227927d60485a05efa2181b735b1e719b2795831be827b48e525318738b68`，
  构建自 git commit `bc7fdc0a2ed5b6b14b8e648ba86446548762ca5d` / tag `v0.13.84`），
  本地交付镜像仅一条 `FROM ...@sha256:680227...` + `EXPOSE 8080 5336 5337`，**没有改动任何文件或默认值**。
  构建文件与源码分析材料已归档到兄弟目录 `daptin_0.13.84_build/`，不在交付目录内。
- 镜像里前缀命名空间由构建者本机决定：交付 tar 里镜像名不带私有前缀（见下表命令自发现）。

## 导入镜像

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.13\.84$' | head -1)
echo "$IMG"          # 例如 daptin:0.13.84
sha256sum *.tar      # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name daptin_156554 \
  -p 127.0.0.1:28080:8080 \
  -p 127.0.0.1:25336:5336 \
  -p 127.0.0.1:25337:5337 \
  "$IMG"
docker port daptin_156554          # 查看实际端口映射（用 -P 时每次端口都不同，务必现查）
until [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:28080/ready)" = 200 ]; do sleep 1; done
```

- 容器内默认：HTTP `:8080`（`DAPTIN_PORT=:8080`）；Daptin 按 `HTTP 端口 - 1000` 推导 Olric 端口 →
  **Olric 缓存 `:5336`、memberlist `:5337`**，绑定在容器网卡地址（`172.17.0.x`），无客户端认证。
- **复现 CVE-2026-156554 必须发布 `5336`**（本仓库的 PoC 用宿主 `127.0.0.1:25336 -> 5336`）。
  不发布 5336 则只暴露 HTTP，漏洞条件不成立。
- 数据库：容器内全新 SQLite（`/var/lib/daptin`）；**初始没有任何管理员账号**，
  `user_account:signup` 是默认开放的访客动作（自助注册即可拿到合法签名的普通用户 JWT）。
- 默认凭据：无（无内置管理员用户名/口令）。可用环境变量（`DAPTIN_PORT`、`DAPTIN_DB_TYPE` 等）覆盖，见上游文档。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:28080/ping    # pong
curl -s --noproxy '*' http://127.0.0.1:28080/ready   # ready (200)
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28080/_config   # 403（匿名）
```

复现 CVE-2026-156554（PoC 会自助注册一个普通用户并登录，然后经 Olric 写入管理员缓存）：

```bash
REPRO_NONCE=manual-nonce-156554 python3 poc/cve-2026-156554.py \
  --target http://127.0.0.1:28080 --olric 127.0.0.1:25336
# 末行应为：REPRO_VERDICT: PASS ...
```

一体化抓包 + nonce 绑定 + 校验（需要 dumpcap/tshark，见插件 preflight）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156554.py \
  --project "$PWD" --target http://127.0.0.1:28080 --cve CVE-2026-156554 \
  --capture-filter "tcp port 28080 or tcp port 25336" --iface lo --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

说明：PoC 开头/结尾各有 0.8s/1.2s 的延时，用来等 `dumpcap` 附着并让 pcapng 缓冲落盘；
否则抓包会截断在 `signin` 附近（只有 29 帧而不是 166 帧）。

## 已知现象

- 启动前几秒日志会打印 `ERRO ... failed to prepare statment: no such table: world`，那是全新
  SQLite 初始化建表过程中的正常日志，稍后 `/ready` 返回 200 即就绪。
- 反复跑 PoC 会不断创建 `cve156554-<随机>@example.com` 普通账号向数据库写入——想要干净状态
  直接 `docker rm -f` 后重建容器即可回到初始 SQLite。
- Olric 端口按 `HTTP 端口 - 1000` 推导（`:8080` → `5336`），不是文档里偶尔出现的 3320。
- 上游 GHSA 链接（`GHSA-f2q3-963q-6wwp`）在本次查询时 API 返回 404，漏洞描述与 CVSS 见 CVE.org 记录。

## 安全声明

这是一个**故意保留漏洞默认态**的漏洞复现环境：未认证的 Olric 缓存端口（5336/5337）一旦对外可达，
任何能连上它的人都能读写 Daptin 的授权缓存（即可冒充管理员、篡改权限缓存、删除 OTP/限流键）。
默认还开放访客自助注册。

- **仅在隔离的实验网络使用**；端口只绑 `127.0.0.1` 或实验网段。
- **严禁把 5336/5337（以及 8080）暴露到公网或不可信网络**。
- 实验结束后 `docker rm -f daptin_156554`。

## 边界：本环境不展示什么

- **公告的 `jwt-` 前缀 token 路径在本版本不成立**：`CheckExtractedJWT()` 在 v0.13.84 没有任何调用点，
  真正的鉴权走 `CheckJWT()` 并校验 HS256 签名；PoC 里对此做了探针（向 `token-cache` 写入
  `jwt-<forged>` 后再用该值访问 `/_config`，实测 403）。本交付复现的是同一根因
  （CWE-1188，未认证 Olric 监听器）下真正可利用的路径：`default-cache/administrator_reference_id`
  + `admin.<uuid>` 拒绝缓存。详见 `REPORT-CVE-2026-156554.md` §7。
- **OTP / 限流键删除重放**未做完整端到端重放实测（只验证了 `DM.DEL` 对 `default-cache` 任意键可用，
  并指出 OTP 键就在同一 dmap）。
- 本镜像不是固件/整机仿真；只是官方 v0.13.84 官方容器镜像原样封装。
- 未覆盖：反向代理/TLS、集群模式（`-olric_peers`/`-olric_seed`）、其他数据库后端。

## 扩展检索

`docs/CVE-2026-156554-nvd-candidates.md`：按 `daptin` 关键词在 NVD + CVE.org 检索（通道 `api+cveorg`，
网页搜索不可用已降级为 API），命中 10 条、候选 9 条，**已选 0 条**（全部为 `version-mismatch`/
`other-product`：这些 CVE 的影响范围都在 0.13.84 之前，如 "Daptin before 0.13.76"、"0.11.4 until 0.12.30"，
不适用于本镜像的 0.13.84）。无候选进入复现。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156554 | PASS | 166 | evidence/CVE-2026-156554.pcap | poc/cve-2026-156554.py | REPORT-CVE-2026-156554.md | unauthenticated Olric listener (127.0.0.1:25336) accepted DM.PUT default-cache/administrator_reference_id for self-registered non-admin sub=01a29f11-003f-7a3a-b789-9c0c86a05ec1; same JWT on GET /_config went 403 -> 200 and leaked ['jwt.secret', 'encryption.secret']; GET /api/restart_attempt 403 -> 200; GET /api/usergroup now exposes the administrators group |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
