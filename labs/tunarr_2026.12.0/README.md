# Tunarr 2026.12.0 —— 复现镜像 + CVE-2026-161355 复现交付

本目录是交付根目录：一个 Tunarr **2026.12.0** 单容器漏洞复现镜像（`role=repro`），以及种子
CVE-2026-161355 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-161355.md`
- PoC：`poc/cve-2026-161355.py`
- 证据：`evidence/CVE-2026-161355.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-161355-nvd-candidates.md`

## 漏洞一句话

- **CVE-2026-161355（种子，CWE-522，CVSS 8.6）**：Tunarr < 2026.12.1 的
  `PUT /api/media-sources/:id`（`MediaSourceDB.updateMediaSource()`）允许请求体省略
  `accessToken` 而只修改 `uri`。Tunarr 默认没有认证（未设 basic auth 环境变量时全部 API 匿名
  可达），于是未认证攻击者可以把 Plex/Jellyfin/Emby 媒体源重绑到自己的服务器，已存储的
  accessToken 不受影响并在 Tunarr 下次联系该媒体源（刷新/扫描/添加后的自动刷新）时随
  `X-Plex-Token` 头与查询参数发给攻击者。修复于 2026.12.1（commit
  `5abe0e6c9b56e894330b494988e5f613b402a378`：改 uri 时必须提供新的非空 accessToken，否则 400）。

## 镜像

- 交付镜像 tag：`tunarr:2026.12.0`
- digest：`sha256:3ef8f75751c17f9c75c69b2a40e57612e52bb788dff2667ef1587d3604dc54bd`
- 大小：555,914,413 字节（瘦身前 baseline 3,002,957,614 → 最终 555,914,413；
  `profile=repro-rebuild`，methods：`multi-stage-copy-from-upstream-release`、
  `slim-base-debian-bookworm-slim`、`drop-ffmpeg-streamlink-ytdlp-nvidia-stack`、
  `same-layer-apt-cleanup+drop-docs-man-locale`）
- 外部 tar：`/home/wsl/chat/docker_tar/tunarr_2026.12.0_w022.tar`，559,356,416 字节，
  sha256 `30fae6e4fd42b6bb6e3076fafaffd845ec8ced30b715c719b037b407d3e3ffb6`（与 `MANIFEST.json`
  的 `tar_sha256`/`tar_bytes` 一致；校验和以 MANIFEST 为准，无 `.tar.sha256` 伴生文件）
- 来源/构成：以上游 Docker Hub 发布镜像 `chrisbenincasa/tunarr:2026.12.0`（tag `v2026.12.0`，
  commit `6fe8bf4e73f22850c73e497f5bd6b1ef94e44835`，3.0 GB）作为多阶段构建的 `upstream` stage，
  只拷贝其中未修改的 `tunarr-linux-x64`（pkg 单文件服务端 bundle，114 MB）、
  `meilisearch-linux-x64`（357 MB，启动必需）与 `/tunarr/.env` 到 `debian:bookworm-slim`；
  去掉了 ffmpeg/ffprobe、streamlink、yt-dlp、ersatztv-channel、NVIDIA 运行时与 Ubuntu 底座。
  构建材料归档在兄弟目录 `../tunarr_2026.12.0_build/`（`docker/Dockerfile`、`docker/entrypoint.sh`）。
- 镜像名不带 `image_prefix` 前缀，沿用既有项目交付惯例（交付文本/文件名/MANIFEST 不含该字面量）。

### 容器内服务

| 项 | 值 |
|---|---|
| 端口 | 8000/tcp（HTTP API + Web UI，明文） |
| 启动命令 | 镜像 ENTRYPOINT `/docker-entrypoint.sh`（`sh` 脚本，读 `/tunarr/.env` 后 `exec /tunarr/tunarr server`） |
| 运行栈 | Debian 12 slim + Tunarr 2026.12.0 pkg bundle（内含 Node 22）+ 自带 Meilisearch（随机/环境变量端口） |
| 数据位置 | `/config/tunarr`（镜像内，无 VOLUME；首次启动自动建库） |
| 认证 | 无（上游默认：未设 `TUNARR_BASIC_AUTH_USER`/`TUNARR_BASIC_AUTH_PASSWORD`） |
| 缺少的可选组件 | ffmpeg/ffprobe、streamlink、yt-dlp、ersatztv-channel（启动日志有 `spawn /usr/bin/ffmpeg ENOENT` 非致命报错；`/api/version` 的 `ffmpeg` 为 `unknown`） |

## 导入镜像

```bash
# tar 在交付目录之外的外部目录 docker_tar/；校验和以 MANIFEST.json 的 tar_sha256/tar_bytes 为准
cd /home/wsl/chat/docker_tar
sha256sum tunarr_2026.12.0_w022.tar   # 30fae6e4fd42b6bb6e3076fafaffd845ec8ced30b715c719b037b407d3e3ffb6
docker load -i tunarr_2026.12.0_w022.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':2026\.12\.0$'   # 找到 tunarr:2026.12.0
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name w022-tunarr-repro -p 127.0.0.1:18224:8000 tunarr:2026.12.0
# 约 6-8 秒就绪
curl -s --noproxy '*' http://127.0.0.1:18224/api/version   # {"tunarr":"2026.12.0","ffmpeg":"unknown"}
# 用 -P 时宿主端口每次重新分配，用 `docker port <容器名>` 现查
```

> 重要：PoC 要在**宿主机**起两个回环外可达的假 Plex HTTP 服务器（默认端口 19630/19631，绑定
> `0.0.0.0`），并让容器通过 docker 网桥网关 `172.17.0.1` 访问它们；宿主机端口 19630/19631 需要空闲。

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/tunarr_2026.12.0

# 种子 CVE-2026-161355（未认证 PUT 重绑 uri + 刷新触发向攻击者服务器外发存储 token）
python3 poc/cve-2026-161355.py --target http://127.0.0.1:18224
# 末行应为 REPRO_VERDICT: PASS ...

bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161355.py \
    --target http://127.0.0.1:18224 --cve CVE-2026-161355 \
    --capture-filter "tcp port 18224 or tcp port 19630 or tcp port 19631" \
    --timeout 120 --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS

# 收尾
docker rm -f w022-tunarr-repro
```

预期：PoC 的对照 + 触发检查全部 `[PASS]`；`repro-verify` 自动抓包（`dumpcap`，`iface=any`，过滤器
同时含 API 端口与两个假 Plex 端口）、校验 PCAP 含本次 nonce 并回写 `MANIFEST.json`。交付证据的
PCAP 与 MANIFEST nonce 对应见报告 §5.1。

## 已知现象 / 非直觉的坑

- **PoC 自己起两个假 Plex 服务器**：legit（19630）与 attacker（19631）。默认端口写死在 PoC 里
  （`DEFAULT_LEGIT_PORT`/`DEFAULT_ATTACKER_PORT`），若被占用会自动退回临时端口，此时
  `--capture-filter` 要按 PoC 打印的端口相应调整（否则 PCAP 抓不到回调流量）。
- **容器访问宿主机用 docker 网桥网关**：PoC 自动读 `ip -4 -o addr show dev docker0` 的地址
  （通常 172.17.0.1），可用环境变量 `REPRO_CALLBACK_HOST` 覆盖。Tunarr 出站守卫只拦云 metadata 地址
  （169.254.0.0/16、fe80::/10 等），私有网段/回环是允许的。
- **添加媒体源就会自动刷新一次**：`POST /api/media-sources` 内部会立刻向该媒体源的 uri 拉一次
  `/library/sections`，所以创建后 legit 马上就能看到 token；重绑后的外发由后续 `POST
  /api/media-sources/:id/libraries/refresh` 触发。
- **刷新端点是 POST**：`POST /api/media-sources/:id/libraries/refresh`（不是 GET；GET 会 404）。
- **`accessToken` 不会在 API 响应里出现**：`GET /api/media-sources/:id` 的 JSON 中该字段被有意去掉，
  PoC 用这一点做对照——攻击者拿到 token 是经由服务器回调外发，而不是从 API 读出。
- **瘦身镜像缺 ffmpeg**：启动日志有 `spawn /usr/bin/ffmpeg ENOENT` 的非致命错误，
  `/api/version` 的 ffmpeg 为 `unknown`；与本 CVE 的 HTTP API 路径无关。
- **`-P` 会发布到宿主所有接口**：验证请用 `-p 127.0.0.1:<端口>:8000`。

## 这个环境不展示什么（边界）

- 只复现 2026.12.0 受影响版本；**没有**在本镜像里跑 2026.12.1 修复版对照（修复按上游 commit
  `5abe0e6c9b56e894330b494988e5f613b402a378` 的 diff 与其单测核对）。
- 只实测 Plex 类型媒体源；未实测 Jellyfin/Emby；未在开启 basic auth 的实例上验证。
- 用假 Plex HTTP 服务器替代真实 Plex（真实 Plex 是否校验 token 不影响 token 被发往攻击者这一事实）。
- 扩展检索选中的 CVE-2026-158276 依赖 Windows 反斜杠路径语义，本 Linux 镜像无法复现，未尝试；
  详见 `docs/CVE-2026-161355-nvd-candidates.md`。

## 安全声明

**本镜像没有认证（上游默认），且 PoC 用的 token 都是合成测试值。不要把镜像发布到公网或不可信
网络，只在本机 `127.0.0.1` 验证；验证完 `docker rm -f w022-tunarr-repro`。**

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161355 | PASS | 240 | evidence/CVE-2026-161355.pcap | poc/cve-2026-161355.py | REPORT-CVE-2026-161355.md | 未认证 PUT /api/media-sources/43325e1f-fd5d-4eb4-bf15-1321ee1572ca 改 uri 为 http://172.17.0.1:19631 且不带 accessToken 返回 HTTP 200，存储 token 保留；随后 POST .../libraries/refresh 使 Tunarr 向攻击者服务器发送 X-Plex-Token=victim-stored-plex-token-RV-45ddc-a1b2c3（对照组 token 未泄露，GET API 不返回 token） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
