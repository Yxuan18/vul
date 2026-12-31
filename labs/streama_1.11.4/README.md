# Streama 1.11.4 漏洞复现环境（CVE-2026-162899）

Streama 是一款自托管的流媒体服务（Grails 3 / Spring Boot 应用）。本目录是受影响版本
**Streama 1.11.4** 的可复现 Docker 环境，用于复现 CVE-2026-162899（ProfileController 越权修改
他人资料，可重置管理员密码接管账号）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 校验和、瘦身审计、CVE 条目与证据绑定） |
| `REPORT-CVE-2026-162899.md` | 漏洞复现报告（结论 PASS） |
| `poc/cve-2026-162899.py` | 单文件 PoC（纯标准库，直接 `python3` 可跑） |
| `evidence/CVE-2026-162899.pcap` | 本次验证运行的真实抓包（SHA256SUMS 登记，含 nonce） |
| `docs/CVE-2026-162899-nvd-candidates.md` | 关键词扩展检索候选文档 |
| `README.md` | 本文件 |

## 镜像与外部 tar

- 镜像 digest：`sha256:64ee474de2dbd6a537c825abe7f0164fd05b5060980522e0ea580feaf7d42253`
  （与 `MANIFEST.json` 的 `image.digest` 及各 CVE 的 `verified_on` 一致）。
- 镜像 tar 不在交付目录内，位于**交付目录之外的外部 tar 目录**（默认 sibling `<项目>_artifacts`；
  本流水线放在编排器指定的外部 tar 目录）。用自发现方式定位：

  ```bash
  ls *.tar                      # 在外部 tar 目录中按名称自行发现
  ```

  校验和与字节数以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不依赖
  `.tar.sha256` 伴生文件）。

- 导入命令（用 `*.tar` 自发现，不写死 tar 文件名）：

  ```bash
  docker load -i *.tar
  docker images | grep -i streama      # 查出导入后的镜像名（<仓库>/streama:1.11.4 或 streama:1.11.4）
  ```

- 镜像构成：基于 `eclipse-temurin:8-jre-alpine`，仅含官方发布包 `streama-1.11.4.jar`
  （sha256 `992f38bbf4b2dd426098ed55b551c7a4f863dbd5b8aa4f5b59dd587499622cdb`），无额外软件包。

### 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：368699834（基于 `eclipse-temurin:8-jre` 的 Debian 版重建底座）
- after_bytes：263554583
- methods：switch-base-image-temurin-8-jre-to-8-jre-alpine；drop-unused-shell-packages-by-slim-base；single-layer-app-layout（详见 `MANIFEST.json` 的 `image.slimming`）

## 启动与访问

```bash
# 只绑定本机回环，随机宿主端口（推荐；每次重建端口都会变，必须 docker port 现查）
docker run -d --name streama -p 127.0.0.1::8080 <镜像名>
docker port streama 8080/tcp          # 形如 127.0.0.1:xxxxx
```

- 应用容器内监听 8080；首次启动约 18–20 秒（Grails/Spring Boot 初始化内嵌 H2 数据库、默认角色与
  默认管理员）。
- 浏览器访问 `http://127.0.0.1:<宿主端口>/`，会跳到 `/login/auth`。
- **默认凭据**：`admin` / `admin`（Streama 首次启动自动创建的默认管理员，账号同时具备
  ROLE_ADMIN / ROLE_CONTENT_MANAGER / ROLE_TRUSTED_USER）。
- 数据库：生产 profile 默认使用内嵌 H2 文件库 `/app/streama/streama.mv.db`，无需额外数据库容器；
  若需重置实例，删除/重建容器即可（`docker rm -f streama` 后重新 `docker run`）。
- 上传目录：`/data/streama`（已预建）。
- 可用环境变量：`ACTIVE_PROFILE=mysql` 并配合 `MYSQL_HOST/MYSQL_PORT/MYSQL_DB/MYSQL_USER/MYSQL_PASSWORD`
  可切换到外部 MySQL（默认不启用，交付环境用内嵌 H2）。

## 一键验证

```bash
PORT=$(docker port streama 8080/tcp | sed 's/.*://')
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/"      # 期望 302 → /login/auth
poc/cve-2026-162899.py 依赖初始态（admin/admin 可登录），请在**刚启动的干净容器**上运行：
REPRO_NONCE=manualtest123 python3 poc/cve-2026-162899.py --target "http://127.0.0.1:$PORT"
# 期望末行：REPRO_VERDICT: PASS ...
```

带抓包的一体化复现（推荐，需 dumpcap；下文 `$KIT` 指 vul kit 脚本目录，如
`/home/wsl/yixuan_skills/vul/kit`）：

```bash
"$KIT/scripts/repro-verify.sh" poc/cve-2026-162899.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-162899 --capture-port "$PORT" --project . --update-manifest
```

## 已知现象

- 首次启动前 15–20 秒内请求会连接失败或超时，属正常初始化；等 `docker logs streama` 出现
  `Started Application` 后再访问。
- 启动日志里 `MigrationService - SQL Executed, 0 rows Updated` 是 H2 兼容迁移语句，无害。
- **PoC 会修改管理员密码**（把 `admin` 的密码改成 PoC 内的新口令，并把旧口令作废）。运行后该容器
  不再是初始态；再次运行 PoC 前需 `docker rm -f streama` 并重新创建容器。
- PoC 以默认管理员 `admin/admin` 创建普通用户 `attacker` 属于环境初始化（Streama 只能由管理员
  创建/邀请账号）；漏洞利用本身由非管理员 `attacker` 完成。
- 密码修改后立即登录偶尔可能受 Hibernate 二级缓存影响；PoC 内置最多 20 秒重试。

## 安全声明

- 默认口令（`admin`/`admin`）极弱，仅用于本地复现。**严禁把本环境暴露到公网或不可信网络**。
- 推荐始终使用 `-p 127.0.0.1::8080` 只绑定回环；如果使用 `-P` 随机端口会发布到宿主所有接口，
  必须自行用防火墙限制来源。
- 容器内运行 root 仅为便捷复现，不适用于生产。

## 这个环境不展示什么（边界）

- 只包含受影响版本 **1.11.4**（受影响区间 1.6.0–1.11.4 的最后一个发布）；不含修复版本 1.11.5
  （修复提交 `a06ee3937633c09be7bdf84695213237c128ad45`），因此不用于对比修复后行为。
- 使用内嵌 H2；未展示 MySQL production profile（漏洞在数据绑定层，与数据库无关）。
- 未包含 Streama 的媒体库内容（无影片/剧集），仅演示账号接管链路。
- 扩展检索选中的候选 CVE-2026-73039 已在 v1.11.4 修复（提交 `1fa79534`，2026-08-09 合并，早于
  v1.11.4 发布），本环境不展示该漏洞；详见 `docs/CVE-2026-162899-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162899 | PASS | 155 | evidence/CVE-2026-162899.pcap | poc/cve-2026-162899.py | REPORT-CVE-2026-162899.md | non-admin attacker PUT /profile/update.json id=1 reset admin(id=1) password; admin login with new password ok and /user/index.json HTTP 200 (was 403 for attacker) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
