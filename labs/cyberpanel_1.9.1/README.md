# CyberPanel 1.9.1 漏洞复现交付（CVE-2026-157164 + 扩展候选）

本目录是 **CyberPanel 1.9.1**（usmannasir/cyberpanel，上游 git tag `v1.9.1`）可一键启动的 Docker 复现环境
与证据链。每条结论写在 `REPORT-<ID>.md`，本文件只做导航、镜像说明与重跑步骤。

- **CVE-2026-157164**（种子，CVSS 9.1 CRITICAL / CWE-77, CWE-78）：Cloud API `leaveSwarm`
  （`highAvailability/haManager.py`）把 `commands` 参数直接送 `subprocess.call(command, shell=True)`，
  持管理员 API token 即可在面板主机执行任意命令（**PASS**）。
- 扩展（NVD+CVE.org 关键词 `cyberpanel`）：`CVE-2026-147806` 复现 **PASS**（1.9.1 的
  `backup/restoreStatus` 绝对路径穿越：未登录读任意 `<path>/status` 并 `sudo rm -rf` 该目录）。

## 目录

| 路径 | 说明 |
|---|---|
| `cyberpanel-1.9.1.tar` | 镜像 tar（813,919,232 字节，`docker load -i` 导入，tag `cyberpanel:1.9.1`） |
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/字节数、2 条 CVE 结论、nonce、pcap） |
| `REPORT-CVE-2026-157164.md` | 种子报告（**PASS**） |
| `REPORT-CVE-2026-147806.md` | 扩展候选报告（**PASS**） |
| `poc/cve-*.py` | 2 个可独立运行的 PoC（末行 `REPRO_VERDICT: <PASS\|FAIL\|UNVERIFIED> ...`） |
| `evidence/CVE-2026-157164.pcap`（42 帧）、`evidence/CVE-2026-147806.pcap`（42 帧） | 真实抓包（含本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-157164-nvd-candidates.md` | NVD / CVE.org 关键词扩展候选与复现结果 |

复现状态：

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157164 | PASS | 42 | evidence/CVE-2026-157164.pcap | poc/cve-2026-157164.py | REPORT-CVE-2026-157164.md | POST /cloudAPI/ leaveSwarm with admin API token executed 'commands' via subprocess.call(shell=True); canary exec-RV-c556307bba1105a4587f52eb.txt written by uid=0 inside container: CB-CVE-2026-157164 \| uid=0(root) gid=0(root) groups=0(root) \| 9af27542bdb6 \| |
| CVE-2026-147806 | PASS | 42 | evidence/CVE-2026-147806.pcap | poc/cve-2026-147806.py | REPORT-CVE-2026-147806.md | POST /backup/restoreStatus (no login, only CSRF token) with backupFile=/canary/evid-RV-407fbe67226197618e7c9e39-x returned status='{"status": "PTSTATUS-RV-407fbe67226197618e7c9e39 Done\\n", "restoreStatus": 1, "running": "Completed", "error_message": "None", "abort": 1}' and deleted that absolute directory via sudo rm -rf |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 导入与校验（校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，没有伴生 `.tar.sha256`）：
  ```bash
  sha256sum cyberpanel-1.9.1.tar   # 应为 6bf44700690e20d8554da5739f5ce0948c4881781f5176008bb9706c9cfe2199
  stat -c%s cyberpanel-1.9.1.tar   # 应为 813919232
  docker load -i cyberpanel-1.9.1.tar
  docker images                    # 查导入后的镜像名：cyberpanel:1.9.1
  ```
  镜像 digest：`sha256:351c9e52fe4686df0c973bb442f43682ff57efe035e661fc618a8348d57c36b3`
  （`docker image inspect cyberpanel:1.9.1 --format '{{.Id}}'`）。
- 内容：
  - 基础 `ubuntu:22.04` + `python2.7`（2.7.18）+ `Django==1.11.29`（上游 `requirments.txt` 指定 Django 1.11）
    + pip 包 `requests pexpect bcrypt mysqlclient psutil ipaddr pydns docker`，以及 `sudo`（上游代码到处调用）。
  - **上游 CyberPanel `v1.9.1` 源码原样**部署在 `/usr/local/CyberCP`（`git clone --branch v1.9.1`）。
  - 启动 `CMD`：`python2.7 manage.py runserver 0.0.0.0:8090 --noreload`（与官方 `lscpd` 同 8090 端口）。
  - 预置管理员：`admin` / `CyberPanel123`，`api=1`（API Access 开启），ACL `admin`；Cloud API token =
    `Basic YWRtaW46Q3liZXJQYW5lbDEyMw==`（即 `Basic base64(admin:CyberPanel123)`，上游
    `plogical/hashPassword.generateToken` 的算法）。
- **改动集**（相对上游 v1.9.1 tag；应用逻辑未改，只是让 Python2 面板在容器里能跑）：
  1. `CyberCP/settings_repro.py`：`from CyberCP.settings import *` 后把 `DATABASES` 从 MySQL(127.0.0.1:3307)
     换成 SQLite（`repro.sqlite3`）；启动时用 `DJANGO_SETTINGS_MODULE=CyberCP.settings_repro`。
  2. `ApachController/` 桩（`ApacheVhost` / `ApacheController` 任一属性被调用即抛 NotImplementedError）：
     上游 `.gitignore` 排除了该目录，公开 tag 里没有；lab 只用 Cloud API，不涉及 Apache vhost。
  3. `IncBackups/IncBackupsControl.py` 一行：`from IncBackups.models import ...` → `from .models import ...`
     （Python2 隐式相对导入与包名 `IncBackups/IncBackups.py` 撞名，否则 URLconf 加载 ImportError）。
  4. `repro_env/seed_admin.py`：按官方安装器逻辑 `ACLManager.createDefaultACLs()` + 建 `Administrator`
     （`api=1`），并 `makemigrations` + `migrate` 建表（官方安装器亦如此）。
  构建材料（Dockerfile、patches.json、settings_repro.py、shim、seed 脚本）在归档目录
  `../cyberpanel_1.9.1_build/work/docker/`（`work/src` 为上游 v1.9.1 源码克隆）。

## 启动（一键）

```bash
# 在交付目录（含 MANIFEST.json）里执行；端口 18090 可自选；只绑 127.0.0.1
mkdir -p work/canary
docker run -d --name cb-191-lab -p 127.0.0.1:18090:8090 \
    -v "$PWD/work/canary:/canary" cyberpanel:1.9.1
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18090/     # 200 = 登录页
```

- `/canary` 是宿主 `work/canary` 的 bind-mount，用于落**命令执行证据**（canary 文件由容器内 root 写入，
  宿主 PoC 以普通用户读取）；不挂载也能验证「HTTP 行为」，但两个 PASS 的 PoC 会 FAIL（找不到 canary）。
- **安全警告**：面板默认口令弱（`admin` / `CyberPanel123`），本环境只用于本地复现；
  **严禁暴露到公网 / 不可信网络**，请只绑 `127.0.0.1` 并在用完 `docker rm -f cb-191-lab`。
- 需要重新抓包时：`dumpcap` 在本机对 `lo` 生效，抓包请用 `--iface lo`（默认 `any` 在该环境抓不到回环流量）。

## 复现步骤（可重跑）

```bash
# 种子（抓包一体化：自动生成 nonce → 跑 PoC → 抓包 → 归档 → 回写 MANIFEST）
bash <KIT>/scripts/repro-verify.sh poc/cve-2026-157164.py --target http://127.0.0.1:18090 \
     --cve CVE-2026-157164 --project . --capture-port 18090 --iface lo --update-manifest --force
# -> REPRO_VERIFY: PASS

# 扩展候选（147806 同上可抓包）
bash <KIT>/scripts/repro-verify.sh poc/cve-2026-147806.py --target http://127.0.0.1:18090 \
     --cve CVE-2026-147806 --project . --capture-port 18090 --iface lo --update-manifest --force
```

## 扩展复现（NVD + CVE.org）

- 关键词：`cyberpanel`（来源：种子 CPE，来自 CVE.org 种子详情补全）；查询 URL 与数据源见候选文档
  `docs/CVE-2026-157164-nvd-candidates.md`（`keyword_source=cpe`）。
- 通道：`api+cveorg`（NVD 网页结果未解析出 CVE 链接 → 降级 NVD API `keywordSearch`，并合并 CVE.org
  `restapiv1/search`；`source_errors: nvd-web=网页未解析出 CVE 链接`；`degraded` 字段为空，非 CPE 缺失降级）。
- 结果：命中 32 条，候选 31；已选候选里本交付包含 1 条 PASS：`CVE-2026-147806`（未复现候选已按交付要求剔除）。
  候选不再递归扩展。

## 边界与已知限制

- 未在官方全量安装（lscpd + OLS + MariaDB）上复测：官方安装脚本从 `cyberpanel.sh` 下载的
  安装包在本机返回 403；故采用「原厂 v1.9.1 源码 + 最小运行环境」。
- 未发现上游修复版本：`vulnStatus=Deferred`，`GHSA-27jx-5239-v6rw` 链接 404，上游 `stable`
  分支（Python3，2.4.x）仍保留 `leaveSwarm` 的 `subprocess.call(command, shell=True)` 与路由；
  因此**没有修复版对照镜像**。
- 面板进程以 root 运行（官方 `lscpd.service` 无 `User=`，与真实部署一致）。
- 镜像/文件里出现的 `work/`、`docs/`、`poc/`、`evidence/` 之外的构建材料在 `../cyberpanel_1.9.1_build/`（不删除，仅移出交付目录）。
