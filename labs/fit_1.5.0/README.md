# FIT 1.5.0 —— 复现镜像 + CVE-2026-156784 复现交付

本目录是交付根目录。包含一个基于 `joshuakto/fit` **1.5.0**（TypeScript/Node，Obsidian 插件）的
复现镜像（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156784`（CWE-22，CVSS 3.1 **8.0 HIGH**）：加密同步中 `Encryption.decryptPath()`
  逐段解密后直接 join 返回，不拒绝 `..` 段或绝对路径；`RemoteGitHubVault.buildStateFromTree()`
  把解密后的路径原样放进远端 state，`LocalVault.writeFile()/deleteFile()` 直接按该路径写/删。
  拥有共享仓库 push 权限且知道共享加密口令的攻击者，可以推送「解密后为穿越序列」的 tree entry
  （GitHub 只看到密文路径段），受害者同步时在 Obsidian vault 目录之外创建/覆盖/删除文件。
  修复在 1.6.0-beta.2 之后的 main：`c887a57`（读取远端时 `isSafeRemotePath()` 拒绝）+
  `8301f25`（`LocalVault` 写入/删除出口 `assertInsideVault()`）。
- 受影响范围按公告为 `1.5.0..1.6.0-beta.2`；本镜像固定受影响 tag **1.5.0**（公告源码链接即 1.5.0），
  并在同一镜像内并列放置 **main @ 6ed10f77**（含上述两个修复提交）作为对照（容器端口 8081）。

## 交付契约与证据

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156784.md` —— 漏洞复现报告
- `poc/cve-2026-156784.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156784.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156784-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档
- `fit_1.5.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156784 | PASS | 68 | evidence/CVE-2026-156784.pcap | poc/cve-2026-156784.py | REPORT-CVE-2026-156784.md | FIT 1.5.0 encrypted sync: attacker-pushed tree entry (encrypted with the shared vault password via FIT encryptPath: 2FdG2wODepQZQm8LGEiN2TmY/mQzSREtOy9_v7JzVBk_DtQG...) decrypts to '../outside/pwn-RV-287df89ea91c3de20ad8b0bc.md'; sync success, withinVaultRoot=False, file created outside vault with content 'FIT-TRAVERSAL-PROOF nonce=RV-287df89ea91c3de20ad8b0bc written outside the vault ', githubApi 4 requests token=nonce; fixed main@6ed10f77 same push -> success=False 'Refusing remote path outside the vault', outsideExists=False; normal encrypted sync OK on both |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i fit_1.5.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'fit:1.5.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `fit:1.5.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与端口

```bash
bash "$KIT/scripts/run-app.sh" <image_prefix>/fit:1.5.0 fit_repro_1   # -P 随机端口
docker port fit_repro_1
#   8080/tcp -> 0.0.0.0:<P>    FIT 1.5.0（受影响）
#   8081/tcp -> 0.0.0.0:<P+1>  FIT main@6ed10f77（修复对照）

# 健康检查（宿主端口一律加 --noproxy '*'）
curl --noproxy '*' http://127.0.0.1:<P>/health
curl --noproxy '*' http://127.0.0.1:<P+1>/health

# 运行 PoC（自动用 P+1 作对照，或 --control 显式指定）
REPRO_NONCE=RV-demo-1 python3 poc/cve-2026-156784.py --target http://127.0.0.1:<P>

# 清理
docker rm -f fit_repro_1
```

`POST /sync` 接口（PoC 使用）：

- `GET /health` → `{"ok":true,"version":"1.5.0"|"fixed-main-6ed10f77","service":"fit-sync-lab"}`
- `POST /sync` body `{"scenario":"normal"|"traversal","nonce":"<run nonce>"}`（`X-Repro-Nonce` 头也接受）
  → 在容器内跑一次完整 FIT 同步并返回 JSON：`sync.result`、`attackerPush.entries`、`outsideFile`、
  `vaultFiles`、`githubApi`。

### 安全警告

- 镜像只用于本地漏洞复现实验，**无任何认证**；`run-app.sh` 的 `-P` 会把端口发布到宿主**所有接口**
  （`0.0.0.0`），**严禁暴露到公网或不可信网络**；实验结束后 `docker rm -f` 清理容器。
- 容器以非 root 用户 `node` 运行，无需 `--privileged`/`--cap-add`/`--device`/`--network host`，
  也不访问真实 GitHub 或外网。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-bookworm-slim`（经本机镜像加速器拉取）；npm 安装 FIT 的运行时依赖
  `@octokit/core 7.0.8`、`@octokit/plugin-retry 8.1.1`、`ignore 7.0.18`、`node-diff3 4.0.0`
  与打包用 `esbuild 0.28.2`。
- 两套 FIT 源码树（`git archive`，仅 `src/`）：
  - `/app/fit-1.5.0/src` —— tag `1.5.0`（commit `0c9630df`，受影响）
  - `/app/fit-fixed/src` —— main @ `6ed10f77`（含修复 `c887a57` + `8301f25`，1.6.0-beta.2 之后）
- 复现 harness（`/app/harness`，esbuild 打包到 `/app/dist/server-*.mjs`）：
  - `obsidian-shim.ts` —— Obsidian 模块的 Node 运行时替身（`obsidian` 包只含类型，无运行时代码）
  - `vault.ts` —— 磁盘型 Obsidian Vault 替身（`FileSystemAdapter` 语义：`join(vaultRoot, path)`，
    不拒绝 `..`；vault 索引不含隐藏路径）
  - `mock-github.ts` —— 本地 GitHub REST API 替身，提供「攻击者已推送」的 commit/tree/blob
  - `harness.ts` —— 用 FIT 自己的 `Encryption.encryptPath()/encryptContent()` 生成攻击者推送内容，
    并用真实的 `Fit` + `FitSync` 跑一次完整同步（`FitSync.sync()` → `applyRemoteChanges()` →
    `LocalVault.applyChanges()`）
  - `server.ts` —— 每版本一个 HTTP 服务（`:8080` = 1.5.0，`:8081` = 修复版）
- 容器入口 `entrypoint.sh` 同时启动两个服务；`syncHiddenFiles=false`，仓库只含两个加密路径条目
  （`notes/welcome.md` 与 `../outside/pwn-<nonce>.md`）。
- 构建材料归档在兄弟目录 `<项目>_build/docker/`、`<项目>_build/harness/`、`<项目>_build/work/`，
  不属交付物。

## 已知现象 / 边界

- 本镜像未运行真实 Obsidian 桌面应用，也没有连接真实 GitHub：harness 用磁盘型 Vault 替身和本地
  GitHub API 替身复刻两侧外部行为，漏洞路径上全部是 FIT 自己的代码。详见
  `REPORT-CVE-2026-156784.md` §3 与 §7。
- 动态验证了 vault 外**创建**文件；覆盖/删除走同一代码路径且修复版同出口拦截，但未单独动态验证。
- 绝对路径变体与 1.6.0-beta.2 的静态归属说明见报告 §7/§5.3。
