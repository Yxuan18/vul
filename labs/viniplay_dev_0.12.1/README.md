# ViniPlay dev_0.12.1 —— CVE-2026-157027 复现交付

本目录是交付根目录，包含一个 ViniPlay **dev_0.12.1**（commit
`549c60a96e8ea49ad3f27e5a5b034ba60416aa9b`，0.12.0 发布之前的受影响快照）的复现镜像
（`role=repro`）与漏洞复现三件套（PoC / PCAP / 报告）：

- **CVE-2026-157027**（CWE-78，CVSS 8.8 HIGH）：`GET /api/vod/duration` 把 `url` 查询参数直接拼进
  `child_process.exec()` 的 `ffprobe` 命令字符串（双引号内），已认证的非管理员用户可用
  `$(...)` / 反引号注入任意 shell 命令，以服务进程权限执行。修复提交 `d2945cea`（合入 0.12.0）
  改用 `execFile()`、校验 http(s) URL 并把路由改为 `POST`。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-157027.md` —— 复现报告（含对照、PCAP 帧摘要、边界）
- `poc/cve-2026-157027.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`；自动完成建管理员 →
  建非管理员用户 → 登录 → 对照 → 触发；可选 `VINIPLAY_FIXED_TARGET` 跑修复版对照）
- `evidence/CVE-2026-157027.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-157027-nvd-candidates.md` —— NVD/CVE.org 关键词扩展检索记录
  （关键词 `viniplay`，通道 `api+cveorg`，只命中种子自身，候选 0 条、已选 0 条）
- `viniplay_dev_0.12.1.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157027 | PASS | 293 | evidence/CVE-2026-157027.pcap | poc/cve-2026-157027.py | REPORT-CVE-2026-157027.md | ViniPlay dev_0.12.1 (commit 549c60a)：非管理员会话 GET /api/vod/duration?url=$(id>...) 后静态目录 marker vod-pwn-dollar-RV-84c0a178aba75461382e8c7f.txt 回读 'uid=0(root) gid=0(root) groups=0(root)' 且含本次 nonce（命令以服务进程权限执行），反引号变体同样落盘；对照：未认证 401、合法 URL 不落盘；修复版 d2945cea GET 无此路由、POST 400 拒绝 payload 且未落盘 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像与运行

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i viniplay_dev_0.12.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':dev_0.12.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest

# 3) 起容器（只绑定回环，不暴露公网）
docker run -d --name viniplay-repro-157027 -p 127.0.0.1:18098:8998 "$IMG"
curl -sS --noproxy '*' http://127.0.0.1:18098/api/auth/needs-setup   # {"needsSetup":true}
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `viniplay:dev_0.12.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `node:18-bookworm-slim`（Node v18.20.8，经本机镜像加速器拉取）+ `apt-get install ffmpeg`
  （ffprobe 5.1.9）。
- 应用源码原样取自 ViniPlay commit `549c60a96e8ea49ad3f27e5a5b034ba60416aa9b`（`server.js`、
  `vodProcessor.js`、`xtreamClient.js`、`package.json`、`public/`），**未改任何代码**。
- 依赖：`npm install --omit=dev --ignore-scripts`（237 个包；`diskusage` 在 Node ≥18.15 走
  `fs.statfs` 路径不需原生插件，bcrypt 自带预编译二进制）+ `npm rebuild sqlite3`（取预编译 N-API 二进制）。
- `SESSION_SECRET` / `VAPID_CONTACT_EMAIL` 通过镜像 ENV 固定（避免每次启动重新生成 session secret）。
- 与上游 Dockerfile（Ubuntu 24.04 + jellyfin-ffmpeg7 + NVIDIA/Intel GPU 驱动）的差异仅在硬件加速
  相关路径；`/api/vod/duration` 的命令拼接逻辑一致。
- 构建材料（`Dockerfile` 等）归档在兄弟目录 `_build/docker/`，不随交付保留。

## 复现（重跑）

```bash
# 一键：验证器自动生成 nonce、抓包（lo，过滤两个容器端口）、归档 PCAP、回写 MANIFEST
VINIPLAY_FIXED_TARGET=<修复版实例URL，可选> \
  "$KIT/scripts/repro-verify.sh" poc/cve-2026-157027.py --target http://127.0.0.1:18098 \
    --cve CVE-2026-157027 --project . \
    --capture-filter "tcp port 18098 or tcp port 18099" --iface lo --update-manifest
```

修复版对照实例（可选，不交付）：用修复提交 `d2945cea` 的源码按同法构建（控制组镜像
`viniplay-fixed:0.12.0-d2945ce`，digest `sha256:120a1da12323e5376037128c95c57e11742601ee2e1ffa0b367f7902c9749b32`），
绑定 `127.0.0.1:18099:8998`，用 `VINIPLAY_FIXED_TARGET=http://127.0.0.1:18099` 启用对照 C。

## 安全提示

- PoC 与容器只用于**本地授权复现**：请只绑定回环地址，**不要暴露到公网/不可信网络**。
- PoC 会创建一个管理员与一个非管理员测试账号（`repro_admin` / `repro_viewer`，口令见 PoC 源码），
  仅存在于一次性的复现容器内。
