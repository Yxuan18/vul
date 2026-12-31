# jpom_2.11.16 — Jpom 2.11.16 漏洞复现镜像

本目录是 **CVE-2026-162492**（Jpom < 2.11.17 脚本 EDIT 权限越权执行服务端脚本）的最小复现交付包。
结论与证据见 `REPORT-CVE-2026-162492.md` 与 `MANIFEST.json`。

## 交付内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest、外部 tar 校验和、CVE 条目（PASS + nonce + pcap） |
| `REPORT-CVE-2026-162492.md` | 复现报告（结论 / 环境 / 步骤 / 证据 / 对照 / 边界） |
| `poc/cve-2026-162492.py` | 单文件 PoC（仅标准库），末行 `REPRO_VERDICT: PASS ...` |
| `evidence/CVE-2026-162492.pcap` | 本次验证抓包（nonce 绑定，见 `evidence/SHA256SUMS`） |
| `README.md` | 本文件 |

镜像 tar **不在**交付目录内（外部交付目录，例如 `docker_tar/`）。校验和以 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 为准：

- tar sha256：`251f68bda4829179ef0ad218dc5ffe03da63f50ab7204c90e1cea9665891d2a9`
- tar 字节数：`322525184`

```bash
# 在外部 tar 目录中核对（文件名按 *.tar 自发现，本文件不写具体 tar 名）
sha256sum *.tar
# 导入镜像
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'jpom:2.11.16$' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
# 期望 digest: sha256:a15701d2100b644d897728e208c5791cce3462c1162ae015fd3e0228ee3da2a2
```

## 镜像信息

- 镜像：`jpom:2.11.16`（role=repro）
- digest：`sha256:a15701d2100b644d897728e208c5791cce3462c1162ae015fd3e0228ee3da2a2`
- 体积：317,293,093 字节（原始官方镜像 556,784,168 字节）
- 基础：官方 `jpomdocker/jpom:2.11.16` 的 `/usr/local/jpom-server`（Jpom server 2.11.16 发行目录，内含
  `server-2.11.16.jar`）复制到 `eclipse-temurin:8-jre-jammy`（去掉原镜像的完整 JDK/Maven/apt 层）
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：`profile=repro-rebuild`，before=556784168，
  after=317293093，methods=`multi-stage-rebuild-from-official-jpom-dist`、
  `replace-bundled-full-jdk-maven-with-eclipse-temurin-8-jre-jammy`、`drop-apt-maven-layers`

## 启动

```bash
# 建议仅绑定回环地址；-P 会让 Docker 每次重新分配宿主机端口（需用 docker port 现查）
docker run -d --name jpom-repro -p 127.0.0.1:22122:2122 "$IMG"
docker port jpom-repro          # 2122/tcp -> 127.0.0.1:22122
# 或：docker run -dP "$IMG" && docker port jpom-repro
```

- 容器内服务端口：**2122/tcp**（Jpom server）。
- 首次启动约 20–40 秒就绪；就绪判断（POST，返回 `code=222` 表示系统待初始化，`200` 表示已初始化）：

```bash
curl -sS --noproxy '*' -X POST http://127.0.0.1:22122/check-system
curl -sS --noproxy '*' http://127.0.0.1:22122/login-config
```

## 默认凭据与初始化

- Jpom 首次访问需要初始化系统（`POST /install_submit.json`）。PoC 会自动用以下管理员完成初始化（幂等）：
  - 管理员账号：`admin`
  - 管理员口令（明文）：`Jpom@Repro2026`（接口传 `sha1(明文)`）
- 复现用受限账号（PoC 自动创建）：
  - `w028editor`：权限组 `w028-script-edit`，仅工作空间 `DEFAULT` 的 **EDIT** 权限（无 EXECUTE）
  - `w028viewer`：权限组 `w028-viewer`，仅工作空间 `DEFAULT` 成员（无任何方法权限）
  - 口令由接口随机生成，PoC 在运行中自行读取，无需手工设置
- 数据库：内嵌 H2（`jpom.db.mode=H2`，默认 `jpom/jpom`，未开启 H2 控制台/远程访问）——与官方镜像一致。

## 一键验证（跑 PoC / 复核）

```bash
# 方式 A：由 kit 验证器自动抓包并校验（推荐）
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-162492.py \
    --target http://127.0.0.1:22122 --cve CVE-2026-162492 \
    --capture-port 22122 --update-manifest --report REPORT-CVE-2026-162492.md

# 方式 B：直接重跑 PoC（同一容器幂等）
REPRO_NONCE=manual-check python3 poc/cve-2026-162492.py --target http://127.0.0.1:22122
```

PoC 断言：EDIT-only 用户可 `POST /script/save.json` + `POST /script/trigger-url` 取得
`/api/server_script/<id>/<token>`，调用后返回 `logId`，`/script_log/log` 显示脚本以 `uid=0 user=root`
在容器内执行；对照断言：无 EDIT 权限用户保存/取 trigger-url 均 `code=302`，同 EDIT 账号访问
EXECUTE 门 `WebSocket /socket/script_run` 被拒，错误 trigger token 返回 `code=405`。

## 已知现象（不是镜像坏了）

- 首次启动需 20–40 秒才有 HTTP 响应；启动日志里有大量 JVM G1 GC 诊断行
  （`-XX:+PrintAdaptiveSizePolicy`，官方 `Server.sh` 默认开启），属正常。
- **本镜像关闭了登录图形验证码**：环境变量 `JPOM_WEB_DISABLEDCAPTCHA=true`（对应 `jpom.web.disabled-captcha`），
  官方默认是开启（false）。这是为 PoC 自动化登录做的复现环境调整，与漏洞成立条件无关；如需与官方默认一致，
  启动时覆盖 `-e JPOM_WEB_DISABLEDCAPTCHA=false`（此时需图形验证码登录）。
- 容器内 Jpom 以 **root** 运行，脚本即由 root 执行；如果以非 root 运行，脚本权限为对应 OS 用户。
- 官方镜像的健康检查命令为 `curl -X POST http://localhost:2122/check-system`，本镜像保留该行为。

## 安全声明

- 默认管理员口令 `Jpom@Repro2026` 为弱口令，**仅供本地隔离复现**；容器内服务以 root 运行。
- 严禁把本镜像的端口暴露到公网或不可信网络；启动示例已绑定 `127.0.0.1`。
- 不要在承载真实数据的宿主机/生产环境运行。

## 边界（本环境不展示什么）

- 只复现 CVE-2026-162492 在 Jpom 2.11.16 + Docker（root）下的路径；未测 2.11.17 修复版本、
  `server_script_batch` 批量触发、agent 节点脚本（`node_script`）与定时任务路径。
- 未覆盖真实生产部署（非 root / 反向代理 / 集群）的差异。
- 详细边界见 `REPORT-CVE-2026-162492.md` §7。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162492 | PASS | 299 | evidence/CVE-2026-162492.pcap | poc/cve-2026-162492.py | REPORT-CVE-2026-162492.md | Jpom 2.11.16: EDIT-only user w028editor saved script 5b6f07ea59c441079e868bde597a2596 and got trigger-url /api/server_script/5b6f07ea59c441079e868bde597a2596/<token>; invoking it returned logId 5ec1c3e688914cc1a643e430ed95f93a and script log showed uid=0 user=root (container OS command execution); viewer without EDIT got code 302; same editor denied EXECUTE websocket /socket/script_run; bad token rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
