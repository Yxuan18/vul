# Dawarich 1.25.0 漏洞复现交付（CVE-2026-158232）

本目录是一套可重跑的漏洞复现交付物：Dawarich 1.25.0（受影响版本）的 OwnTracks `.rec` 导入
worker 不安全反序列化（CWE-502）→ 后台 import worker 内 RCE。

## 1. 内容

| 路径 | 说明 |
|---|---|
| `*.tar` | 应用镜像 tar（`dawarich:1.25.0`，从配置的 registry mirror 拉取的 `freikin/dawarich:1.25.0`）|
| `MANIFEST.json` | 交付契约：镜像 digest、tar 校验和、每条 CVE 的 verdict / pcap / nonce |
| `poc/cve-2026-158232.py` | 可独立运行的 PoC（对照 + 触发 + 证据断言，末行 `REPRO_VERDICT: PASS ...`）|
| `evidence/CVE-2026-158232.pcap` | 本次验证运行的真实抓包（104 帧，nonce 可在其中检索到）|
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | pcap 校验和与抓包溯源 |
| `REPORT-CVE-2026-158232.md` | 复现报告（结论、环境、步骤、证据、对照、边界）|
| `docs/CVE-2026-158232-nvd-candidates.md` | 扩展检索记录（NVD + CVE.org，`selected=0`）|

镜像与 tar 校验和以 `MANIFEST.json`（`image.digest` / `image.tar_sha256` / `image.tar_bytes`）为准，
**没有 `.tar.sha256` 伴生文件**。查看方式：

```bash
docker load -i *.tar            # 导入镜像（tar 文件名自发现）
docker images | grep dawarich   # 确认镜像名/标签
python3 -c "import json;d=json.load(open('MANIFEST.json'));print(d['image'])"
sha256sum *.tar                 # 与 MANIFEST 的 image.tar_sha256 比对
```

## 2. 起环境（三容器，一键）

漏洞需要 PostgreSQL/PostGIS + Redis + Rails/Sidekiq（应用镜像内为**嵌入式 Sidekiq**，
`SIDEKIQ_EMBEDDED=true`）。三个容器在同一自建 docker 网络 `dawarich-repro-net` 内，
应用端口**只绑定宿主 127.0.0.1**。构建期脚本与 compose 已归档到 `../dawarich_1.25.0_build/docker/`
（`docker-compose.yml`、`run-env.sh`）：把这两个文件拷回本目录的 `docker/` 后：

```bash
bash docker/run-env.sh 13000
# 等价于：
#   docker compose -p dawarich-repro -f docker/docker-compose.yml up -d
#   （首次启动 entrypoint 会 db:migrate / data:migrate / db:seed，约 1–2 分钟）
```

`run-env.sh` 会等健康检查、创建实验用户（`repro@dawarich.lab` / `Repro-Passw0rd-2026`，
status=active、plan=pro）并打印一个 API key。

- 镜像：`dawarich:1.25.0`（若本地没有，先 `docker load -i *.tar`）；
  `postgis/postgis:17-3.5-alpine` 与 `redis:8-alpine`（`run-env.sh` 会按需从配置的 mirror 拉取）。
- 端口：宿主 `127.0.0.1:13000` → 容器 `3000`（如需别的宿主端口，`run-env.sh 13001`）。
- 健康检查：`curl --noproxy '*' http://127.0.0.1:13000/api/v1/health` → `{"status":"ok"}`。
- 无 `--privileged` / `--cap-add` / `--device` / `--network host`，不注册宿主 binfmt，不改宿主网络。

默认凭据（**仅隔离实验网络使用**）：Web/API 用户 `repro@dawarich.lab` / `Repro-Passw0rd-2026`；
数据库 `postgres` / `password`，库名 `dawarich_production`；Redis 无口令（内网）。可用环境变量
（`DATABASE_*`、`REDIS_URL`、`SECRET_KEY_BASE`、`APP_PORT` 等，见 compose 文件）覆盖。

## 3. 一键验证

```bash
export DAWARICH_API_KEY=<run-env.sh 打印的 API key>
python3 poc/cve-2026-158232.py --target http://127.0.0.1:13000 --api-key "$DAWARICH_API_KEY"
# 完整证据链（自动抓包 + nonce 绑定 + 回写 MANIFEST）：
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158232.py \
     --target http://127.0.0.1:13000 --cve CVE-2026-158232 --project . \
     --capture-port 13000 --update-manifest
```

PoC 的行为：先做对照（上传普通 `.rec`，断言标记文件 404），再上传含 Oj `^o` gadget 的 `.rec`，
等 `Import::ProcessJob` 跑完后 `GET /pwn-<nonce>.txt`，断言响应体含 `uid=`、hostname 与本次 nonce。
预期输出末行：`REPRO_VERDICT: PASS ...`；`repro-verify.sh` 末行 `REPRO_VERIFY: PASS`。

## 4. 已知现象与坑（别误判成镜像坏了）

- **首次启动慢**：entrypoint 会跑 `rails db:migrate` + `rake data:migrate` + `db:seed`，1–2 分钟；
  这期间 `/api/v1/health` 不通是正常的，`run-env.sh` 会轮询等待。
- **导入是异步的**：`POST /api/v1/imports` 返回 201 时 `status=created`，worker 完成后才变
  `completed`；PoC 会轮询 `/api/v1/imports/<id>`。
- **`.rec` 必须被识别为 owntracks**：`Imports::SourceDetector` 只看文件前 2KB 是否含
  `"_type":"location"`；PoC 的第一条普通记录满足该条件。
- **重复点会被去重**：多次复现时 `points_count/processed` 可能为 0（同一坐标/时间戳已入过库），
  这不影响 RCE 证据（标记文件按 nonce 命名）。
- **`Oj` 的语义**：`{"^m":":execute"}`（值以 `:` 开头）才是 Ruby 符号 `:execute`；`^o` 的
  对象属性键**不带** `@`（`"sources"` → `@sources`）；`^c` 解析一个常量（类/模块）。
- **本容器内没有 python3/curl**：验证只用宿主机的 python3/curl；容器内只有 `wget`、`sh`、Ruby。
- **marker 文件写在容器内 `/var/app/public/`**，通过应用静态文件服务读回（生产配置
  `public_file_server.enabled = true`）；这是 RCE 副作用的可观察面，不是应用自带功能。

## 5. 安全声明

- 镜像与本环境为**漏洞复现实验室**，默认口令弱、`SECRET_KEY_BASE` 固定、无 TLS；
  **严禁暴露公网或不可信网络**，compose 只把端口发布到 `127.0.0.1`。
- 容器内的 RCE 通过上传文件触发（`File.write` + `id` 输出到 `public/`），属于对隔离靶机的
  受控验证；请勿对未授权系统使用。
- 复现完毕请清理：`docker compose -p dawarich-repro -f docker/docker-compose.yml down -v`
  （或 `docker rm -f dawarich-repro-app dawarich-repro-db dawarich-repro-redis`）并删除自建网络
  `dawarich-repro-net`。

## 6. 本环境不展示什么（边界）

- 只验证**受影响版本 1.25.0** 的 `.rec` 路径；未拉 1.26.0 镜像做端到端对照（修复对照是在
  1.25.0 容器内切到 `Oj.default_options = { mode: :compat }`——即 1.26.0 的那一行改动——后重放，
  见报告 §6/§7）。
- 1.25.0 的 **v2 用户归档导入**（`Users::ImportData::V2Handler`）所有 `Oj.load` 都带
  `mode: :strict`，不在本漏洞范围内，本环境不做该路径验证。
- 未覆盖 Web UI 上传的浏览器流程（与 API 上传共用同一 `Imports::Create` / `Import::ProcessJob`）。
- gadget 依赖本镜像 bundle 的 ActiveSupport 8.1.4.1 类（`DeprecatedInstanceVariableProxy` +
  `CodeGenerator`）；换框架版本需要重新找 gadget。`erb 6.0.7` 的 `result` 有守卫，常见 ERB
  gadget 在此 bundle 失效（本报告未使用）。
- 扩展检索（NVD + CVE.org，关键词 `dawarich`）命中种子自身 1 条、`selected=0`，没有扩展候选。

## 7. 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158232 | PASS | 104 | evidence/CVE-2026-158232.pcap | poc/cve-2026-158232.py | REPORT-CVE-2026-158232.md | authenticated upload of exploit.rec -> Import::ProcessJob -> OwnTracks::RecParser Oj.load(object mode) -> ActiveSupport::CodeGenerator class_eval -> `id` executed in the worker; GET /pwn-RV-1ffd17f73c98c1c0b9c6ab29.txt returned 'uid=0(root) gid=0(root) groups=0(root)\|93620a9cc3b1\|RV-1ffd17f73c98c1c0b9c6ab29'; control upload wrote no marker |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
