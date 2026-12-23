# OrchardCore 3.0.1 漏洞复现交付（CVE-2026-157030）

本目录是 **CVE-2026-157030**（OrchardCore ≤ 3.0.1 的 `ManageMediaFolderAuthorizationHandler`
路径穿越：只有 `ManageOwnMedia` 权限的用户可用未解析的 dot segments 逃出自己的 `_Users` 目录，
写到/删除其他用户的媒体）的可复现环境 + 证据。结论见 `REPORT-CVE-2026-157030.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `orchardcore_3.0.1.tar` | 镜像 tar（约 970MB，`docker load -i` 导入） |
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/字节数、CVE 结论、nonce、pcap） |
| `REPORT-CVE-2026-157030.md` | 复现报告（结论 **PASS**，含判定依据、对照、边界） |
| `poc/cve-2026-157030.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: ...`） |
| `evidence/CVE-2026-157030.pcap` | 392 帧抓包（含本次 nonce 与穿越请求/响应） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-157030-nvd-candidates.md` | 自动扩展检索（NVD API + CVE.org）的候选记录 |

## 镜像

- 导入（tar 校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，没有伴生 `.tar.sha256`）：
  ```bash
  sha256sum orchardcore_3.0.1.tar    # bb26c3a4c36e9f0a1cc361e78f4b1a95647e40d764dd2094fe9f2d728d56c66c
  stat -c%s orchardcore_3.0.1.tar    # 970553856
  docker load -i orchardcore_3.0.1.tar
  docker images                      # 查导入后的镜像名：orchardcore:3.0.1
  ```
  镜像 digest：`sha256:f128c75106f5e69385fb740ac6512559c5f20cbf3daf1dd569f5a9a5025e64ce`
  （构建时也打了 `<prefix>/orchardcore:3.0.1` 本地 tag，两者 digest 相同；`<prefix>` 见配置
  `image_prefix`）。
- 内容：`mcr.microsoft.com/dotnet/aspnet:10.0` + 两份 `dotnet publish` 产物
  （OrchardCore 3.0.1 官方 NuGet 包，.NET 10）：
  | 容器端口 | 目录 | 内容 | 用途 |
  |---|---|---|---|
  | 80 | `/app` | OrchardCore 3.0.1（官方包，未改动） | 受害目标 |
  | 8080 | `/app-fixed` | OrchardCore 3.0.1 + 模块 `Lab.MediaFixReplica` | 修复逻辑对照 |
- 两个站点都在构建镜像时用 OrchardCore **AutoSetup** 安装完成（SQLite 库与 `_Users` 媒体文件随镜像落盘），
  启动即可用，不需要手工 Setup。实验账号（弱口令，仅本地实验）：
  | 账号 | 口令 | 角色/权限 |
  |---|---|---|
  | `admin` | `Admin!Passw0rd1` | Administrator |
  | `attacker` | `Attack3r!Passw0rd` | MediaOwnUser：`AccessAdminPanel` + `ManageOwnMediaContent` |
  | `victim` | `V1ctim!Passw0rd` | PlainUser（其媒体：`_Users/66666666-6666-4666-8666-666666666666/victim-secret.svg`） |
  | `plain` | `Pl4in!Passw0rd` | PlainUser（仅 `AccessAdminPanel`，无媒体权限的对照用户） |
- 启动（建议只绑 127.0.0.1；端口可自选，PoC 会自动把 target 端口 +1 当作修复对照端口）：
  ```bash
  docker run -d --name oc-lab -p 127.0.0.1:18080:80 -p 127.0.0.1:18081:8080 orchardcore:3.0.1
  curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' http://127.0.0.1:18080/Login   # 200 即就绪
  ```
- 运行后验证：
  ```bash
  bash <kit>/scripts/repro-verify.sh poc/cve-2026-157030.py \
      --target http://127.0.0.1:18080 --cve CVE-2026-157030 \
      --capture-filter "tcp port 18080 or tcp port 18081" --iface lo --force --update-manifest
  # 末行: REPRO_VERIFY: PASS
  ```

## 漏洞摘要

- 漏洞点：`OrchardCore.Media` 的 `ManageMediaFolderAuthorizationHandler`。3.0.1 的
  `NormalizePath()` 只替换反斜杠并裁掉首尾 `/` 与空格，**不折叠 `..`**；处理器用
  `StartsWith("_Users/<自己的 UserId>/")` 判定"自己的目录"，攻击者提交
  `_Users/<自己>/../<别的用户>/...` 时被判为"自己的目录"（授予 `ManageOwnMedia`），
  但文件存储层按 OS 语义折叠 `..`，于是落到了别人的目录。
- 影响：仅持 `ManageOwnMediaContent` 的用户可以（a）上传文件到其他用户的媒体目录并公开访问，
  （b）删除其他用户的媒体文件；（同一个授权缺陷对 `DeleteFolder` 同样成立，本次未做破坏性实测）。
- 修复（commit `94d4ff14`，PR #19653）= 授权前先把路径 URL 解码、归一化并折叠 dot segments，
  再按"解析后的路径"决定要求的权限（别人的目录要求 `ManageOthersMedia`，攻击者没有该权限 → 拒绝）。

## 判定标准（实测）

| 步骤 | 请求 | vuln :80 | fix 对照 :8080 |
|---|---|---|---|
| 自己目录上传（对照） | `Upload?path=_Users/<attacker>` | 200，可访问 | 200，可访问 |
| 直接越界删除（对照） | `DeleteMedia?path=_Users/<victim>/victim-secret.svg` | 302 `/Error/403` | 302 `/Error/403` |
| 直接越界上传（对照） | `Upload?path=_Users/<victim>` | 302 `/Error/403`，无写入 | 302 `/Error/403` |
| **穿越上传（触发）** | `Upload?path=_Users/<attacker>/../<victim>` | **200**，文件可从 `/media/_Users/<victim>/pwn-<nonce>.svg` 读到 | **302 `/Error/403`**，无写入 |
| **穿越删除（触发）** | `DeleteMedia?path=_Users/<attacker>/../<victim>/victim-secret.svg` | **200**，随后受害者文件 404 | **302 `/Error/403`**，受害者文件仍 200 |
| 无媒体权限用户（对照） | `plain` 用户 `GetFolders` / 穿越 `DeleteMedia` | 302 `/Error/403` | — |

> OrchardCore 的 cookie 认证下 `Forbid()` 表现为 302 跳转到 `/Error/403?ReturnUrl=...`
> （不是 403 状态码）；PoC 以 "302 且 Location 含 `/Error/403`" 或 403 判为被拒，并用副作用
> （文件是否存在）独立确认。

## 边界与说明

- **修复对照不是官方 3.1 构建**：可达 NuGet 镜像最高只有 3.0.1（修复尚未发版）。`:8080` 用模块
  `Lab.MediaFixReplica` 在 3.0.1 二进制之上复刻 commit `94d4ff14` 的路径解析 + 授权判定逻辑；
  与上游差异（按字面折叠 vs 经补丁版 FileSystemStore 解析）与理由见报告 §7。
- 媒体根（`path=/`、`path=_Users/<attacker>/../..`）对 `ManageOwnMediaContent` 用户在 vuln 与 fix
  对照里都返回 200——这是 3.0.1 权限语义（`ManageMediaContent` 被 `ManageOwnMedia` 蕴含）所致，
  修复守住的是"其他用户目录"；详见报告 §7。
- 未测：`DeleteFolder`（破坏性）、Secure Media、外部存储、多租户；详见报告 §7。
- 详见 `REPORT-CVE-2026-157030.md`。

## 安全声明

- 镜像里的口令是**实验弱口令**，没有任何加固。
- 这是个**故意存在路径穿越**的靶场镜像：**严禁**把 80 / 8080 端口暴露到公网或不可信网络；
  请只绑定 `127.0.0.1`，用完 `docker rm -f oc-lab`。默认不要用 `docker run -P`（会发布到宿主所有接口）。
- PoC 会删除受害者文件（漏洞效果）；重复验证前请重新起一个干净容器。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157030 | PASS | 392 | evidence/CVE-2026-157030.pcap | poc/cve-2026-157030.py | REPORT-CVE-2026-157030.md | attacker (ManageOwnMediaContent only) escaped _Users/11111111-1111-4111-8111-111111111111 with unresolved dot segments: upload path=_Users/<own>/../<victim> -> 200, file pwn-RV-075b798ed39ff485275122ee.svg served from victim folder with nonce; DeleteMedia _Users/<own>/../<victim>/victim-secret.svg -> 200 and victim file 404; controls: own-folder upload 200, direct victim path 403, plain user 403; fix-replica: same traversal upload/delete 403 and victim file intact |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
