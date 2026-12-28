# loonflow 3.2.3 —— 复现镜像 + CVE-2026-160166 / CVE-2026-121937 复现交付

本目录是交付根目录：一个 loonflow **3.2.3** 复现镜像（`role=repro`，单容器，SQLite 最小配置；
另含一个 3.2.2 实例用于扩展候选 CVE-2026-121937），以及两条漏洞的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 报告：`REPORT-CVE-2026-160166.md`（种子）、`REPORT-CVE-2026-121937.md`（扩展候选）
- PoC：`poc/cve-2026-160166.py`、`poc/cve-2026-121937.py`
- 证据：`evidence/CVE-2026-160166.pcap`、`evidence/CVE-2026-121937.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160166-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`loonflow:3.2.3_w028`；digest：`sha256:c4c39ae4fb79e39d92b28ee9d169d178e845bb176ab54139c115a9eb3ab6b992`；大小 194,830,683 bytes
- 源码：上游 loonflow tag `r3.2.3`（commit `219df1f72c6cbbf2d99639c1b072b9a3c923a2ac`）的 `backend/`；
  另含 tag `r3.2.2` 的 `backend/`（仅用于扩展候选 CVE-2026-121937 的受影响版本对照）
- 构建：`python:3.12-slim` + 最小运行依赖（Django 5.2.12、PyJWT 2.12.0、celery 5.5.3、redis 6.4.0、
  requests、schema、simplejson、cryptography、gunicorn 22.0.0）；`settings/config.py` 由上游
  `settings/config.py.sample` 复制，**仅**把 `DATABASES` 改为 SQLite，`JWT_SALT` 回退值
  `aUApFqfQjyVYAPo8` 保持上游原样（漏洞前提）
- 构建文件（Dockerfile / entrypoint / patch_config / seed 脚本 / 源码）在兄弟目录 `loonflow_3.2.3_build/`（不在交付目录）
- 镜像本身不含私有前缀；tar 与镜像名按原样导入即可

## 外部 tar

镜像 tar **不在交付目录内**（交付目录禁止放 tar）。本机交付位置：
`/home/wsl/chat/docker_tar/loonflow_3.2.3_w028.tar`
（默认约定是 sibling `<项目>_artifacts/`，本流水线统一用外部 tar 目录）

- 字节数：206,336,512；sha256：`cc1debdee54561cca743ba9616eb63b2c85e2389c5ffb537722d9bffdeaad474`
- 校验以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不生成 `.tar.sha256` 伴生文件）：

```bash
sha256sum /path/to/loonflow_3.2.3_w028.tar    # 应等于 cc1debde...474，字节数 206336512
docker load -i loonflow_3.2.3_w028.tar
docker image inspect loonflow:3.2.3_w028 --format '{{.Id}} {{.Size}}'
# 期望 sha256:c4c39ae4fb79e39d92b28ee9d169d178e845bb176ab54139c115a9eb3ab6b992 194830683
```

## 启动

```bash
docker run -d --name loonflow-w028-repro \
  -p 127.0.0.1:28028:8000 \
  -p 127.0.0.1:28029:8001 \
  loonflow:3.2.3_w028
# 等就绪（约 5–15 秒；无凭据探测应 401）
for i in $(seq 1 30); do
  c=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:28028/api/v1.0/accounts/users)
  [ "$c" = "401" ] && break; sleep 1
done
echo "3.2.3 -> $c"
curl -s --noproxy '*' -o /dev/null -w '3.2.2 -> %{http_code}\n' http://127.0.0.1:28029/api/v1.0/accounts/users
```

| 宿主端口（示例） | 容器端口 | 作用 |
|---|---|---|
| 28028 | 8000 | **loonflow 3.2.3**（种子 CVE-2026-160166；也是 CVE-2026-121937 的已修复版本对照） |
| 28029 | 8001 | **loonflow 3.2.2**（CVE-2026-121937 受影响版本） |

- 端口映射示例都绑定 `127.0.0.1`；**不要用 `-P`**（`-P` 每次随机端口且发布到宿主所有接口，必须用
  `docker port <容器名>` 现查；要发布时也应显式绑定 127.0.0.1）
- 两个实例各自独立 SQLite 库：容器内 `/app/loonflow/db.sqlite3`（3.2.3）、`/app/loonflow-322/db.sqlite3`（3.2.2）

## 默认凭据（弱口令，仅用于本地实验）

| 账号 | 口令 | 类型 | 备注 |
|---|---|---|---|
| `admin@loonflow.local` | `AdminPassw0rd160166` | admin | 两个实例相同；phone `13800001606` |
| `analyst@loonflow.local` | `UserPassw0rd160166` | normal | 两个实例相同；对预置工单无任何关系/权限 |

预置数据（两个实例相同）：工作流 `11111111-...`（报销审批(160166)）；工单
`66666666-6666-4666-8666-666666666666`（差旅报销-160166，creator=admin）；2 条流转记录（处理人 admin）。
可用环境变量 `TENANT_NAME` / `TENANT_DOMAIN` / `LOONFLOW_DATA_DIR` 覆盖（仅首次建库时生效；
本镜像已在构建期完成 migrate 与初始化）。

## 一键验证

```bash
# ① 无凭据被拒（401）
curl -s --noproxy '*' -w '\nHTTP %{http_code}\n' http://127.0.0.1:28028/api/v1.0/accounts/users

# ② 正常登录（200，返回 jwt）
curl -s --noproxy '*' -H 'Content-Type: application/json' \
  -d '{"email":"admin@loonflow.local","password":"AdminPassw0rd160166"}' \
  http://127.0.0.1:28028/api/v1.0/login | head -c 200; echo

# ③ 两条漏洞 PoC（默认 target 已指向示例端口）
python3 poc/cve-2026-160166.py --target http://127.0.0.1:28028   # 末行 REPRO_VERDICT: PASS ...
python3 poc/cve-2026-121937.py                                   # 末行 REPRO_VERDICT: PASS ...

# ④ 抓包 + nonce 绑定复验（需要 dumpcap/tshark）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160166.py --project "$PWD" \
  --target http://127.0.0.1:28028 --cve CVE-2026-160166 --capture-port 28028 --iface lo \
  --update-manifest --force                                       # REPRO_VERIFY: PASS
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-121937.py --project "$PWD" \
  --cve CVE-2026-121937 --capture-filter "tcp port 28028 or tcp port 28029" --iface lo \
  --update-manifest --force                                       # REPRO_VERIFY: PASS
```

PoC 说明：

- 两个 PoC 在设置了 `REPRO_NONCE` 时开头 `sleep 1.0`、结尾 `sleep 2.0`，用于等 `dumpcap` 附着并让
  pcapng 缓冲落盘（否则可能截断末尾请求）。
- `cve-2026-160166.py`：用公开常量 `aUApFqfQjyYVAPo8` 自行签发 HS256 token（`data.email=admin@loonflow.local`），
  读管理员专属 `/api/v1.0/accounts/users` 与 `/api/v1.0/accounts/my_profile`；对照 = 无凭据 401 /
  错误密钥 500 / 过期 token 500；另演示冒充 `analyst@loonflow.local` 及 RBAC 仍生效。
- `cve-2026-121937.py`：默认 `--target http://127.0.0.1:28029`（3.2.2）、`--control-target http://127.0.0.1:28028`（3.2.3）；
  普通账号 `analyst` 的 `ticket_detail_form` 被拒且 3.2.3 同请求被拒，而 3.2.2 的
  `ticket_flow_history` 返回 200 并泄露处理人 email/phone/审批意见。

## 瘦身审计（MANIFEST `image.slimming`）

- profile：`repro-rebuild`
- before：1,388,088,034 bytes（naive 构建：`python:3.12` 全量底座 + 完整 `requirements/common.txt` +
  完整源码树 + pip 缓存，采样镜像 `loonflow:3.2.3_before_w028`，digest `sha256:5f51957ac743199ccaf43eba65fa258fdb07a1856e84651f153641fc404f20d4`，仅用于测量）
- after：194,830,683 bytes（交付镜像）
- methods：`slim-python-3.12-slim-base`、`drop-full-requirements-common-txt-to-minimal-runtime-deps`、
  `pip-no-cache-dir`、`single-layer-install-and-cleanup`、`drop-frontend-docs-tests-from-context`、
  `no-bytecode-and-drop-pycache`

## 已知现象 / 坑

- **错误或过期的 JWT 返回 HTTP 500**（不是 401）：中间件 `AppPermissionCheck` 抛出的
  `CustomCommonException` 未被转成 401 响应，Django 以通用 500 页返回；服务端日志会打印
  `Invalid token` / `Token expired`。这是上游行为，不影响漏洞成立；PoC 只断言"无数据、被拒"。
- `APPEND_SLASH=False`：接口路径**不要**加尾斜杠（`/api/v1.0/login`、`/api/v1.0/accounts/users`）。
- 登录接口是 `POST /api/v1.0/login`（JSON：`{"email":..., "password":...}`），返回的 jwt 在 `data.jwt`。
- 首次建库/登录略慢（约 1–2 秒）；冷启动到端口就绪约 5–15 秒。
- git 克隆的源码未包含前端；只提供后端 API（漏洞在 Django API 认证/授权层，与前端无关）。
- 本机访问请加 `--noproxy '*'`，否则可能被宿主全局代理劫持。

## 安全声明

- 镜像内是**实验用弱口令**与固定测试数据，镜像只用于本地复现与验证。
- 严禁把本镜像/容器暴露到公网或不可信网络；默认示例只绑定 `127.0.0.1`。
- 两个实例都使用上游默认硬编码 JWT 密钥（这正是漏洞），任何能访问端口的人都能伪造令牌。

## 本环境不展示什么（边界）

- 未覆盖 MCP 入口（`mcp_ticket_server.py`）、PostgreSQL/Redis/Celery 与前端 nginx 的完整编排；
  本镜像用 SQLite 最小配置（仅 `DATABASES` 不同，其余设置与上游 sample 一致）。
- 3.2.2 实例只为复现 CVE-2026-121937；未测试 3.2.0/3.2.1 等更早版本。
- 未测试 token 吊销/登出、多租户隔离、其它业务接口。
- 详细边界见两份报告的「§7 没测 / 未成功的部分」。

## 扩展（NVD / CVE.org 关键词扩展）

- 检索：`nvd-search.sh --seed CVE-2026-160166`；哨兵 `NVD_SEARCH: OK found=3 selected=1 channel=api+cveorg keyword=loonflow`
- 源：`nvd-api` + `cveorg`；`nvd-web` 网页解析失败→降级到 NVD API（`degraded` 为空、warnings/source_errors 见候选文档「检索备注」；检索 JSON 随清理归档到兄弟 build 目录 `work/nvd-search-CVE-2026-160166.json`）
- 候选 2 条：`CVE-2026-121937`（selected，PASS，见 `REPORT-CVE-2026-121937.md`）；
  `CVE-2023-25230`（skipped，`other-product`，未创建文件；仅出现在候选文档正文）
- 候选文档：`docs/CVE-2026-160166-nvd-candidates.md`

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160166 | PASS | 92 | evidence/CVE-2026-160166.pcap | poc/cve-2026-160166.py | REPORT-CVE-2026-160166.md | forged HS256 JWT (key aUApFqfQjyYVAPo8 from settings/config.py.sample) for admin@loonflow.local read admin-only /api/v1.0/accounts/users and /my_profile (HTTP 200 code=0, users=['admin@loonflow.local', 'analyst@loonflow.local']); no-cred 401, wrong-key/expired rejected; normal-user forge analyst@loonflow.local impersonated |
| CVE-2026-121937 | PASS | 86 | evidence/CVE-2026-121937.pcap | poc/cve-2026-121937.py | REPORT-CVE-2026-121937.md | loonflow 3.2.2 normal user analyst@loonflow.local (no view permission: ticket_detail_form denied, 3.2.3 flow_history denied) reads ticket 66666666-6666-4666-8666-666666666666 flow_history via HTTP 200 code=0: 2 records leaking processor_email=admin@loonflow.local, phone=13800001606 and comments; anon=401; fixed in r3.2.3 (commit a6495b0c2ca9) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
