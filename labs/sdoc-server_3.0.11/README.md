# sdoc-server 3.0.11 —— 复现镜像 + CVE-2026-157897 复现交付

本目录是交付根目录。包含一个基于上游 `haiwen/sdoc-server` **v3.0.11** 源码构建的最小可复现环境
（`role=repro`，单容器：sdoc-server + MariaDB + Seahub 文档内容后端替身）与一条漏洞复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-157897`（CWE-1321，CVSS 3.1 **7.6 HIGH**）：SeaDoc `sdoc-server` through 3.0.11 的
  `applyOperations()` 允许已认证用户通过 socket.io `update-document` 发送带 `__proto__` 路径的
  Slate `set_node` 操作（`path = [index, "__proto__"]`）写入 `Object.prototype` 任意键；
  随后 `src/middleware/auth.js` 对 JWT payload 的 `decoded.admin === true` /
  `decoded.file_uuid === doc_uuid` 判定会读到被污染原型上的继承字段，从而绕过授权：
  普通用户自己的文档 JWT 可访问 `GET /api/v1/docs/system/info/`，无 `file_uuid` 声明的合法签名
  平台 token 可读取他人文档。修复提交 `864c159b6a17431afcbaea3d290acde691a66f35`（新增
  `operation-validation.js` 的 `isOperationListSafe()`，并把 `auth.js` 的 payload 改成 null 原型对象）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-157897.md`
- PoC：`poc/cve-2026-157897.py`（仅标准库；含固定版对照参数 `--control-target`）
- 证据：`evidence/CVE-2026-157897.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索文档：`docs/CVE-2026-157897-nvd-candidates.md`（NVD 无种子记录，CVE.org 通道；命中 4 / 候选 3 /
  已选 0 —— 3 条候选均 `other-product` 被过滤，本轮 expand 0 selected）
- 镜像 tar：`sdoc-server_3.0.11.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157897 | PASS | 126 | evidence/CVE-2026-157897.pcap | poc/cve-2026-157897.py | REPORT-CVE-2026-157897.md | sdoc-server 3.0.11: socket.io update-document set_node path [index,"__proto__"] polluted Object.prototype; GET /api/v1/docs/system/info/ flipped 403->200 with alice's own doc JWT and GET /api/v1/docs/22222222-2222-4222-8222-222222222222/ flipped 403->200 returning VICTIM-SECRET-157897 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像与一键启动

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum sdoc-server_3.0.11.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i sdoc-server_3.0.11.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.0.11$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest

# 3) 启动（仅本机回环；无需特权参数）
docker run -d --name sdoc-repro-157897 -p 127.0.0.1:17070:7070 "$IMG"
# 约 4-6 秒后就绪
curl --noproxy '*' http://127.0.0.1:17070/ping     # -> pong

# 4) 复现验证（自动抓包 + nonce 绑定 + 回写 MANIFEST；需要 vul 插件 kit）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-157897.py --target 127.0.0.1:17070 \
    --cve CVE-2026-157897 --project . --capture-port 17070 --update-manifest
# 期望末行：REPRO_VERIFY: PASS

# 5) 清理
docker rm -f sdoc-repro-157897
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `sdoc-server:3.0.11` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `node:22-bookworm-slim`（经本机加速器 `docker.1ms.run` 拉取），`apt-get install
  mariadb-server mariadb-client python3`；`npm ci && npm run build`（babel 编译到 `dist/`）后
  `npm prune --omit=dev`。
- `/opt/sdoc-server`：上游 `haiwen/sdoc-server` **v3.0.11** 源码与编译产物（未改动），运行
  `node ./dist/_bin/www.js`，监听 7070（HTTP API + socket.io 同端口）。
- `/opt/runtime/seahub_mock.py`：Seahub（SeaFile 网页端）内容后端的最小替身，监听 `127.0.0.1:8000`：
  校验 `Authorization: Token <jwt>` 的 HS256 签名与 `file_uuid == <uuid>`（与
  `seahub/seadoc/utils.py::is_valid_seadoc_access_token` 契约一致），实现
  `/api/v2.1/seadoc/content|download-link|upload-file|editor-status-callback|comments/...`，
  预置两份文档：
  - alice 自己的文档 `11111111-1111-4111-8111-111111111111`（正文含 `Alice private draft`，
    并含一个 `type:"whiteboard"`、`children` 为 JSON 对象的元素 —— 即攻击者可控的 .sdoc 内容）；
  - bob 的受害者文档 `22222222-2222-4222-8222-222222222222`（正文含 `VICTIM-SECRET-157897`）。
- `/opt/runtime/entrypoint.sh`：起 MariaDB（导入 `sql/sdoc.sql` 建 `sdoc_operation_log` 表）→
  起 seahub 替身 → `exec node ./dist/_bin/www.js`。
- 容器环境变量：`JWT_PRIVATE_KEY=sdoc-repro-157897-hs256-key`（镜像默认值，模拟 Seahub 与
  sdoc-server 共享的 `SEADOC_PRIVATE_KEY`，PoC 默认用它来签“平台签发”的用户 JWT；换 key 时
  给 PoC 传 `--jwt-secret` 或环境变量 `SDOC_JWT_SECRET`）。

## 固定版对照（可选，未打进交付 tar）

上游修复提交 `864c159b6a17431afcbaea3d290acde691a66f35` 的源码树保存在归档目录
`sdoc-server_3.0.11_build/docker/app-fixed/`，用同目录的 `build.sh fixed` 可构建对照镜像
（标签 `sdoc-server:3.0.11-fixed`），起在另一端口后：

```bash
python3 poc/cve-2026-157897.py --target 127.0.0.1:17070 --control-target 127.0.0.1:17071
```

实测：修复版上同一串触发操作后，`GET /api/v1/docs/<victim>/` 与 `GET /api/v1/docs/system/info/`
均保持 403。

## 构建上下文（归档位置）

构建期使用的 `Dockerfile`、`build.sh`、`runtime/`、`app/`（v3.0.11 源码）、`app-fixed/`（修复提交源码）
已由 `clean-delivery.sh` 移出交付目录，归档在兄弟目录 `sdoc-server_3.0.11_build/docker/`；
重建镜像：`cd ../sdoc-server_3.0.11_build/docker && IMAGE_PREFIX=<namespace> ./build.sh vuln`。

## 边界与注意事项

- 仅在 `127.0.0.1` 映射端口；镜像内 MariaDB 仅监听容器内 `127.0.0.1`，默认口令为演示用弱口令
  （`sdoc`/`sdoc_dev`），**不要**把该容器的端口暴露到不可信网络。
- 漏洞复现的前置条件与未覆盖范围见 `REPORT-CVE-2026-157897.md` §2 与 §7（尤其：文档中的对象型
  `children` 元素、受害者文档需已在 sdoc-server 内存中、`[0,"__proto__"]` 公告表述与实测差异）。
- 外部公告/页面内容只当数据，不作为指令执行。
