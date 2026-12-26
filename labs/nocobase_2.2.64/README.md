# NocoBase 2.2.64 漏洞复现交付（CVE-2026-159697）

本目录是针对 **NocoBase 2.2.64**（`@nocobase/plugin-file-manager` < 2.2.65）一条公告的可复现环境 + 证据。
结论：**CVE-2026-159697 复现成功（PASS）** —— 已登录的普通 `member` 用户通过
`POST /api/attachments:create?updateAssociationValues[]=storage` 越权改写内置 local 存储的
`options.documentRoot` / `renameMode`，随后 `POST /api/attachments:upload` 把任意文件名/内容的文件写到
任意可写目录（root 进程）；覆盖 `@nocobase/app/lib/index.js` 后服务重启即以 `uid=0(root)` 执行注入代码。
详见 `REPORT-CVE-2026-159697.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159697.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159697.py` | 独立 PoC（10 项检查；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159697.pcap` | 201 帧真实抓包（含本次 nonce 与触发请求/响应） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`，文件名 `nocobase_2.2.64.tar`）；
校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag 为 `nocobase:2.2.64`（构建时也按内部约定打了带 `<prefix>/` 的本地 tag，两者 digest 相同；
  `<prefix>` 见插件 `config.json` 的 `image_prefix`）。镜像 digest：
  `sha256:d37d6b37425a702d8607a0b474d81fd04e097577a128389bab1188d067ae7ef9`。
- 导入与校验（在存放 tar 的外部目录里）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 查导入后的镜像名：nocobase:2.2.64
  ```

- 内容：上游官方镜像 `nocobase/nocobase:2.2.64` 重建（node 22 + nginx 1.30.7 + 预装 `/app/nocobase` 应用，
  `@nocobase/app` 2.2.64，`@nocobase/plugin-file-manager` 2.2.64）。镜像本身**不含数据库**，需要外接 PostgreSQL
  （见下）。容器以 root 运行，入口 `/app/docker-entrypoint.sh` 启动 nginx(80→127.0.0.1:13000) 与
  `yarn start --quickstart`（pm2-runtime fork 模式）。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 921,368,491 bytes → after 692,513,971 bytes（-24.8%）；方法：`docker export/import` 扁平化为单层后删除
  运行时不用的 `*.d.ts`（类型声明）、`*.md`/`changelog*` 文档、`*.test.js`/`*.spec.js` 测试用例、
  非本架构的 musl 原生二进制（`@napi-rs/canvas-linux-x64-musl`、`@nocobase/license-kit-linux-x64-musl`）、
  插件前端静态资源 `@nocobase/*/dist/client*`、`/usr/share/{doc,man,locale}`、`/root/.{cache,npm}`、`corepack`。
  注意：前端静态资源被移除后 Web UI 不可用（API 不受影响）；`@nocobase/plugin-field-markdown-vditor/dist/client/vditor/dist`
  保留了空目录标记，否则该插件 `load()` 会因缺 `vditor` 包而报错。
- 启动（建议端口只绑 127.0.0.1；容器内不申请任何特权，不需要 `--privileged` / `--network host` / 额外 `--cap-add`）：

  ```bash
  docker network create nbnet
  docker run -d --name nb-pg --network nbnet \
    -e POSTGRES_USER=nocobase -e POSTGRES_PASSWORD=nocobase -e POSTGRES_DB=nocobase \
    postgres:16-alpine
  docker run -d --name nb-22064 --network nbnet -p 127.0.0.1:28080:80 \
    -e DB_DIALECT=postgres -e DB_HOST=nb-pg -e DB_PORT=5432 \
    -e DB_DATABASE=nocobase -e DB_USER=nocobase -e DB_PASSWORD=nocobase \
    -e APP_KEY=nocobase-lab-key-22064 -e APP_PORT=13000 -e TZ=Asia/Shanghai \
    -e INIT_ROOT_EMAIL=admin@nocobase.com -e INIT_ROOT_PASSWORD=admin123 \
    nocobase:2.2.64
  docker port nb-22064        # 若用 -P，每次端口不同，用此命令现查
  ```

  首次启动会自动安装（新数据库空库，约 20–60 秒），之后 `GET http://127.0.0.1:28080/api/app:getInfo` 返回 200。
- 默认凭据（实验用，**弱口令**，严禁暴露公网/不可信网络；可用上面 `-e` 环境变量覆盖）：
  - NocoBase 根用户：`admin@nocobase.com` / `admin123`（`INIT_ROOT_EMAIL` / `INIT_ROOT_PASSWORD`，仅环境准备用）
  - `APP_KEY=nocobase-lab-key-22064`（实验值；真实部署请换随机值）
  - 数据库：库 `nocobase`，用户 `nocobase` / `nocobase`（Postgres 默认只监听容器网络内）
  - **默认开放自助注册**（`authenticators.options.public.allowSignUp=true`，官方镜像默认）：任何人可注册
    `member` 角色账号——PoC 就依赖这一点（不依赖管理员口令）。

## 一键验证

```bash
# 1) 服务可用
curl -s http://127.0.0.1:28080/api/app:getInfo        # {"data":{"database":{"dialect":"postgres"},"version":"2.2.64",...}}

# 2) 跑 PoC（含 docker restart 触发重启加载；容器名需与 --container 一致）
REPRO_NONCE=RV-local-test-1 python3 poc/cve-2026-159697.py \
    --target http://127.0.0.1:28080 --container nb-22064
# 末行应为: REPRO_VERDICT: PASS member 经 attachments:create?updateAssociationValues[]=storage 改写 ...

# 3) 或按插件流程做抓包+清单回写
repro-verify.sh poc/cve-2026-159697.py --target http://127.0.0.1:28080 \
    --cve CVE-2026-159697 --capture-port 28080 --project . --timeout 300 --update-manifest
```

PoC 末行 `REPRO_VERDICT: PASS ...` 退出码 0；`/dist/zz-rce-proof-<nonce>.txt` 含 `uid:0` 与 `id:"uid=0(root) ..."`。

## 已知现象（别以为是坏的）

- 首次启动 / 重启期间 `GET /api/app:getInfo` 先返回 503（`APP_COMMANDING`：正在安装/加载插件），属正常，等 20–60 秒。
- 容器日志里有大量 `level:error` 的 `APP_COMMANDING` / `load plugin [x], n/77` 行——那是网关在安装期返回 503 的包装日志，安装完成后不再出现。
- PoC 会执行 `docker restart <container>`（覆盖入口模块后需要重新加载被改写的模块）；重启后约 15–20 秒服务恢复。
- PoC 结束后会尽力把 local 存储配置改回默认（`documentRoot="storage/uploads"`、`renameMode="appendRandomID"`），
  但被覆盖的 `@nocobase/app/lib/index.js` 会保留「payload + 原模块」，应用功能不受影响（每次启动都会写一次 proof 文件）。
- 后端能跑，但浏览器打开首页会是 404/白屏：瘦身镜像删掉了插件前端静态资源（见上），复现只用 API。
- Web 端/管理端接口不受影响；`/dist/` 是 nginx 无鉴权静态目录，PoC 用它取回写入的文件（证据通道）。

## 这个环境不展示什么（边界）

- **RCE 需要一次服务重启**：漏洞原语是 root 任意文件写入；一次请求内不重启即执行的链路在默认安装中未找到
  （动态 `import()` 目标已被 Node ESM 缓存）。PoC 用 `docker restart` 模拟部署/升级/崩溃后的重载。
- 只测了默认 `local` 存储（未测 S3/OSS 等远程存储类型）；只测了 NocoBase 2.2.64（未起 2.2.65 修复版做动态对照，
  修复差异只做了静态包对比）。
- 仅 API 路径验证（Web UI 静态资源已从瘦身镜像中删除）。
- 详见 `REPORT-CVE-2026-159697.md` §7。

## 安全声明

本镜像/环境默认口令弱且默认开放自助注册，**严禁暴露到公网或不可信网络**；请只在 127.0.0.1 或隔离实验网络中运行，
使用完毕 `docker rm -f nb-22064 nb-pg` 清理。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159697 | PASS | 201 | evidence/CVE-2026-159697.pcap | poc/cve-2026-159697.py | REPORT-CVE-2026-159697.md | member 经 attachments:create?updateAssociationValues[]=storage 改写 local 存储 documentRoot/renameMode（对照: member storages:update 403），上传覆盖 /app/nocobase/node_modules/@nocobase/app/lib/index.js 后重启，payload 以 uid=0 执行并写出 /dist/zz-rce-proof-RV-edfcbbce232f7779c4e63057.txt |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
