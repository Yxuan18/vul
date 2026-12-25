# zip-a-folder 7.0.0 —— 复现镜像 + CVE-2026-158338 复现交付

本目录是交付根目录。包含一个基于 npm 包 `zip-a-folder@7.0.0` 的最小可复现环境（`role=repro`：一个把
调用方给的 source/glob 模式交给真实 `zip-a-folder` 的 `zip()` / `tar()` 的最小 Node HTTP 服务）与一条
漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158338`（CWE-22 路径遍历，CVSS 3.1 **7.5 HIGH**）：`zip-a-folder` 2.0.0 <= v < 7.0.1 的
  `collectGlobEntries()` 直接把调用方给的 glob pattern 交给 `tinyglobby.globSync(pattern, {cwd})`，
  未限制绝对路径 / `..`，也不检查匹配结果是否落在 `cwd` 内；攻击者控制 `zip()` / `tar()` / `sevenZip()`
  的 source 时可用绝对路径 glob（如 `/srv/secret*.txt`）把 Node 进程可读的任意文件打进归档
  （条目名形如 `../../../srv/secret.txt`）。修复 commit
  `ac12a45d30cfc5f1040699c95c5f3b8773345094`（7.0.1 起拒绝绝对路径与 `..` 段并逐个
  `_assertInsideCwd` 校验）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-158338.md`
- PoC：`poc/cve-2026-158338.py`
- 证据：`evidence/CVE-2026-158338.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-158338-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 39 / 候选 38 / 已选 0）
- 镜像 tar：`zip-a-folder_7.0.0.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158338 | PASS | 90 | evidence/CVE-2026-158338.pcap | poc/cve-2026-158338.py | REPORT-CVE-2026-158338.md | 7.0.0 的 POST /archive 接受绝对路径 glob /srv/secret*.txt，返回 zip/tar 内含 ../../../srv/secret.txt 与 ZIPAFOLDER-SECRET-158338；对照 '*.txt' 仅含 ['hello.txt', 'notes.txt']；7.0.1 修复版以 'escapes the working directory' 拒绝同一 pattern |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i zip-a-folder_7.0.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'zip-a-folder:7.0.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `zip-a-folder:7.0.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `docker.1ms.run/library/node:22-bookworm-slim`；`zip-a-folder@7.0.0`（真实 npm 包，含
  `tinyglobby` 依赖）以 vendored `node_modules` 放进镜像（构建期无需联网）。
- `/app/server.js`：极简「归档服务」（Node 22 标准库 `http`），模拟把调用方传入的 source/glob 交给
  `zip-a-folder` 的一类应用：
  - `GET /health`（及 `GET /`）→ `{"status":"ok","service":"zip-a-folder-archive","package":"zip-a-folder","version":"7.0.0","cwd":"/app/work/public"}`
  - `POST /archive` → body `{"format": "zip"|"tar", "pattern": "<目录或 glob 模式>"}`；进程
    cwd=`/app/work/public`，把 `pattern` 原样传给 `zip(pattern, outfile)` / `tar(pattern, outfile)`，
    成功 200 返回 `{"ok":true,"format","pattern","bytes","archive_b64","nonce"}`；异常 400 返回
    `{"ok":false,...,"error":"<原始异常信息>","nonce"}`。
    （`/zip` 与 `/tar` 是 `/archive` 的别名。）
  - 请求头 `X-Repro-Nonce` 会被回显进响应 JSON（证据绑定用）。
- 镜像内文件：
  - `/app/work/public/hello.txt`、`/app/work/public/notes.txt` —— 工作目录内的正常文件（对照用）
  - `/srv/secret.txt`（`ZIPAFOLDER-SECRET-158338 sector-7 launch codes`）、
    `/srv/backup-credentials.txt` —— 工作目录外的敏感文件（触发目标）
- 镜像默认 `APP_PORT=8080`，`CMD ["node", "/app/server.js"]`，`EXPOSE 8080`（无认证）。
- 构建材料（`Dockerfile`、`server.js`、vendored `node_modules`）不在交付目录，已归档到兄弟目录
  `zip-a-folder_7.0.0_build/docker/`（另 `docker-7.0.1/` 是修复版对照用的构建材料）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`、无认证：

```bash
docker run -d --name zaf700 -p 127.0.0.1:18640:8080 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18640/health
```

（`-p 127.0.0.1:<宿主端口>:8080` 只绑本机回环，比 `-P` 更收敛；端口可自选一个空闲端口。）

修复版对照（可选，不在交付镜像内）：用归档的 `zip-a-folder_7.0.0_build/docker-7.0.1/` 构建
`zip-a-folder@7.0.1` 的本地镜像（标签自定），同样 `-p 127.0.0.1:<端口>:8080` 启动，PoC 用环境变量
`ZAF_FIXED_TARGET=http://127.0.0.1:<端口>` 指向它。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
cd <交付目录>
ZAF_FIXED_TARGET=http://127.0.0.1:<修复版端口> bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-158338.py --target http://127.0.0.1:<vuln端口> --cve CVE-2026-158338 \
    --capture-filter "tcp port <vuln端口> or tcp port <修复版端口>" --iface lo \
    --project "$PWD" --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（无 `ZAF_FIXED_TARGET` 时跳过对照 C4）：

```bash
REPRO_NONCE=manual-nonce-01 ZAF_FIXED_TARGET=http://127.0.0.1:<修复版端口> \
    python3 poc/cve-2026-158338.py --target http://127.0.0.1:<vuln端口>
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

## 默认凭据

**无认证**——`server.js` 是复现靶，不带任何认证机制；漏洞的前提是应用把不可信的 source/glob 参数交给
`zip-a-folder`。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`pattern` 必须是 glob（含 `* ? [ ] { } ,` 之一）或目录路径**：`zip-a-folder` 用
   `looksLikeGlob()` 分流——不含 glob 字符的字符串被当目录，不存在时 400
   `Source must be a directory when no glob pattern is used.`。所以 PoC 用 `/srv/secret*.txt`。
2. **`../secret*` 在 7.0.0 上未匹配到文件（返回 400 `No glob match found`）**：tinyglobby 不展开
   `..` 段；**绝对路径 glob**（`/srv/secret*.txt`）稳定触发。公告里的「absolute or '..'」在本次实测中
   以绝对路径分支成立（修复版对两者都会拒绝）。报告 §7 有说明。
3. **触发成功时 zip/tar 条目名带 `../../..` 前缀**（如 `../../../srv/secret.txt`）：`collectGlobEntries`
   把绝对路径匹配结果直接作为 `relativePath` 写进归档，属漏洞表现。
4. **修复版 7.0.1 对绝对路径 / `..` 返回 HTTP 400**：`error` 原文为
   `Glob pattern escapes the working directory: "<pattern>" (absolute paths are not allowed)`
   （`..` 段则为 `.. segments are not allowed`）；对照 `*.txt` 仍 200 正常打包。
5. **`/archive` 之外路径 404**；`POST` 非 `/archive`/`/zip`/`/tar` 404。

## 安全声明（必读）

该镜像**默认无认证地暴露一个会把请求参数原样交给 `zip-a-folder.zip()/tar()` 打包并把归档回传的 HTTP
服务**，进程为 root，且这正是被复现的漏洞面：任何能访问 8080 的客户端都能让服务把容器内任意可读文件
（如 `/srv/secret.txt`）打包带走。`docker run -P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验
网络使用，严禁暴露公网、办公网或任何不可信网络。** 用完及时 `docker rm -f zaf700`。

## 这个交付不展示什么（边界）

- 不覆盖真实应用的鉴权/限流/输入过滤层：靶服务不做任何校验（这正是攻击面）。
- 不覆盖 `sevenZip()`（同一 `collectGlobEntries()` 入口，公告称同样受影响，本靶未暴露）。
- 不覆盖 Windows 路径 / 反斜杠变体；只在 Linux 容器实测。
- 抓包在宿主 `lo` 上完成（容器端口绑 127.0.0.1），非容器内抓包；不含 TLS。
- 扩展检索（`docs/CVE-2026-158338-nvd-candidates.md`）：命中 39、候选 38、**已选 0**，无同产品可复现候选。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-158338.md` —— 漏洞复现报告（结论/环境/步骤/证据/对照/边界）
- `poc/cve-2026-158338.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-158338.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158338-nvd-candidates.md` —— 扩展检索候选文档
- `zip-a-folder_7.0.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
