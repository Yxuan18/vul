# Youtube-dl-REST (commit 7707808) —— CVE-2026-162577 复现环境

最小复现镜像（`role=repro`）：基于 `node:20-bookworm-slim`，内含上游
`develon2015/Youtube-dl-REST` commit `77078080f2f8cfdcc046f172b6c5e40329b6d773` 源码与
`yt-dlp`（pip 安装），运行 `node index.js`（Express，容器内监听 80）。

- 漏洞 **CVE-2026-162577**（CWE-78，CVSS 9.8）：`index.js` 的 `POST /y2b/subtitle` 路由里
  `locale` 校验被注释掉（`// !locale.match(...) //`），worker 线程把 `locale` 直接拼进
  `yt-dlp --sub-lang '${locale}' ...` 命令字符串，再用 `child_process.execSync`（`/bin/sh -c`）执行。
  未认证攻击者用单引号 + shell 元字符的 `locale` 即可执行任意命令（以服务用户 `node`，uid=1000）。
- 复现证据：`poc/cve-2026-162577.py` + `evidence/CVE-2026-162577.pcap` + `REPORT-CVE-2026-162577.md`。
- 扩展检索：`docs/CVE-2026-162577-nvd-candidates.md`（NVD + CVE.org 关键词 `youtube-dl-rest`，
  命中仅种子自身，0 个候选，未扩张）。

## 镜像与 tar

- 镜像：`youtube-dl-rest:7707808`（digest `sha256:cf73a15b7fc336ec2367d8fde464cebe4032ebd37f7ed80cfb40297906ab08e9`）
- 外部 tar：交付在交付目录之外的 `/home/wsl/chat/docker_tar/`（文件 `youtube-dl-rest_7707808.tar`，
  280269824 字节；`sha256` 以 `MANIFEST.json` 的 `tar_sha256` 为准，不依赖 `.tar.sha256` 伴生文件）
- 校验与导入：

```bash
sha256sum /home/wsl/chat/docker_tar/youtube-dl-rest_7707808.tar   # 对比 MANIFEST.json 的 tar_sha256
docker load -i /home/wsl/chat/docker_tar/youtube-dl-rest_7707808.tar
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep youtube-dl-rest   # 自发现加载后的镜像名
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：839030015（未优化基线：`node:20-bookworm-slim` + apt 安装 `git/ffmpeg/python3/python3-pip`
  + `pip install yt-dlp` + 完整 `npm install`，保留 apt lists、pip 缓存与 npm 缓存）
- after_bytes：271533584（同一 `node:20-bookworm-slim` 底座，`npm install --omit=dev` 并在同一层清缓存；
  `apt --no-install-recommends` 安装 `python3/python3-pip` 后 `pip install yt-dlp` 再同层
  `apt purge --auto-remove python3-pip` 并清 apt lists/pip 缓存；不安装 `git/ffmpeg/pyenv`）
- methods：`rebuild-on-node20-bookworm-slim-base`、`npm-install-omit-dev-clean-npm-cache`、
  `apt-no-install-recommends-purge-pip-same-layer`、`drop-ffmpeg-git-pyenv-not-needed-for-subtitle-path`
- 瘦身后的最终镜像（同一 digest）已重新跑 `verify-image.sh` 与 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest

## 启动

```bash
# 推荐：端口只绑 127.0.0.1（固定宿主端口示例）
docker run -d --name w008-ytdl-rest -p 127.0.0.1:36080:80 youtube-dl-rest:7707808
curl --noproxy '*' http://127.0.0.1:36080/          # 首页 200（含“解析结果”）

# 或者随机端口（-P 每次重新分配宿主端口，必须现查；注意 -P 会发布到宿主所有接口）
docker run -itdP --name w008-ytdl-rest youtube-dl-rest:7707808
docker port w008-ytdl-rest 80/tcp
```

- 容器内 `80` = Express 服务（`/` 静态页、`POST /y2b/subtitle` 等接口）
- 无默认凭据：服务没有任何认证/登录
- 运行用户 `node`（uid=1000）；无需任何特权：不使用 `--privileged` / `--cap-add` / `--device` /
  `--network host`
- **安全声明**：本镜像仅为漏洞复现用途，服务无认证且存在未认证 OS 命令注入，默认 `-P` 会把端口发布到
  宿主所有接口，**严禁暴露到公网或不可信网络**；本地复现请用 `-p 127.0.0.1:<端口>:80`。

## 一键验证

```bash
cd /home/wsl/chat/youtube-dl-rest_7707808
KIT=/home/wsl/yixuan_skills/vul/kit
P=36080    # 若用 -P 请用 docker port 现查
REPRO_NONCE=RV-demo1234 python3 poc/cve-2026-162577.py --target http://127.0.0.1:$P
# 期望最后一行：REPRO_VERDICT: PASS ...
```

或由验证器自动抓包并校验 nonce：

```bash
bash $KIT/scripts/repro-verify.sh poc/cve-2026-162577.py \
     --target http://127.0.0.1:$P --cve CVE-2026-162577 \
     --capture-port $P --update-manifest
# 期望最后一行：REPRO_VERIFY: PASS
```

## 已知现象与边界

- **离线/受限网络**：容器内 `yt-dlp` 访问 YouTube 会被连接重置，正常字幕下载不成功，
  `POST /y2b/subtitle` 的对照请求返回 `{"success":false}`；这是预期现象，不影响漏洞复现
  （命令注入由 `execSync` 的 shell 拼接触发）。
- **未安装 ffmpeg**：字幕格式转换路径（`yt-dlp` 成功下载后才会走到）未安装 `ffmpeg`；本环境
  **不展示**正常下载/转码成功，只展示 `execSync` 命令注入。
- **与上游 Dockerfile 差异**：上游用 `node:18.14`、apt `git/ffmpeg`、GitHub release 下载 `yt-dlp`、
  pyenv Python 3.10，并以 root 运行；本镜像用 `node:20-bookworm-slim`、pip 版 `yt-dlp`、
  非特权用户 `node`（所以注入命令输出 `uid=1000(node)`）。
- **另一个未单独取证的同 handler 注入面**：`utils.js:getWebsiteUrl()` 的 `default` 分支把
  `website` 原样拼进命令（也未转义）。本交付只对 `locale` 向量出具三件套证据。
- 漏洞可见于容器日志 `docker logs w008-ytdl-rest` 的“下载字幕, 命令: ...”。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162577 | PASS | 81 | evidence/CVE-2026-162577.pcap | poc/cve-2026-162577.py | REPORT-CVE-2026-162577.md | unauthenticated POST /y2b/subtitle with locale payload executed `id` as service user uid=1000(node) and wrote /rce-proof-RV-fbd28f594d3a96f5279bcf14.txt (served HTTP 200, contains nonce RV-fbd28f594d3a96f5279bcf14); benign locale=en and invalid-ext controls did not |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

详细报告：`REPORT-CVE-2026-162577.md`；候选检索：`docs/CVE-2026-162577-nvd-candidates.md`。
