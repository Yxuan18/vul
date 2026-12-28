# spug 4.1.2 漏洞复现交付（CVE-2023-54431 + 扩展候选 CVE-2026-160413）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2023-54431 | PASS | 94 | evidence/CVE-2023-54431.pcap | poc/cve-2023-54431.py | REPORT-CVE-2023-54431.md | lowpriv(deploy.request.add) 提交 deploy_id='w032x; id; echo <nonce>; false #' 后接口 error 回显 'uid=0(root) gid=0(root) groups=0(root)'+nonce；对照组未登录401/无权限'权限拒绝'/正常deploy_id正常上传；绝对路径 deploy_id 越界写文件并可经 nginx 读回 nonce |
| CVE-2026-160413 | PASS | 104 | evidence/CVE-2026-160413.pcap | poc/cve-2026-160413.py | REPORT-CVE-2026-160413.md | pipeuser(仅 pipeline.pipeline.do) 以 token='../../../../../data/spug/spug_web/build/pocpipe-RV-39667c3879d1b96b981d6bd2' 上传 /api/pipeline/upload/ 返回 ok，文件写出到 TRANSFER_DIR 之外并被 nginx 以 GET /pocpipe-RV-39667c3879d1b96b981d6bd2/n1/proof.txt 读回 nonce，二次上传可覆盖；对照未登录401/无权限'权限拒绝'/正常token留在TRANSFER_DIR |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

每条漏洞的完整结论、证据与边界见 `REPORT-CVE-<id>.md`；扩展检索记录见
`docs/CVE-2023-54431-nvd-candidates.md`。

## 1. 交付物与外部镜像 tar

- 本目录只含交付件：`MANIFEST.json`（契约）、`README.md`、`REPORT-*.md`、`poc/`、`evidence/`、`docs/`。
- 镜像 tar **不在本目录**，由交付方放在外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/`，文件名
  `spug_4.1.2_w032.tar`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：
  `sha256 = 82c61d27284a48a62735f7b951f7ca3f0abf8e1867d354e6097f4be698cc3da8`，`bytes = 284643328`。
- 导入与核对：

  ```bash
  sha256sum <外部tar目录>/*.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
  docker load -i <外部tar目录>/spug_4.1.2_w032.tar
  IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^spug:4.1.2-w032$' | head -1)
  docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
  # 期望 digest sha256:6aef378d3a647e6c6f20cf92f3b74660a97d7da1b18a446bea77538f4ab69109，size 270849499
  ```

## 2. 镜像与瘦身审计

- tag：`spug:4.1.2-w032`（按既有项目惯例使用无前缀 tag 并带唯一后缀 `w032`；未用配置的 `image_prefix`
  前缀，交付文档中也不含该字面量），digest `sha256:6aef378d3a647e6c6f20cf92f3b74660a97d7da1b18a446bea77538f4ab69109`，size 270,849,499 字节。
- 来源：上游 `openspug/spug` tag `v4.1.2` 源码（`spug_api`、`docs/docker/*`、`docker/entrypoint.sh`），
  与上游官方镜像 `openspug/spug:4.1.2`（433,376,250 字节）同一版本。
- 瘦身审计（`slimming.profile = repro-rebuild`）：
  - before = 433,376,250 字节（上游官方 4.1.2 镜像），after = 270,849,499 字节（-37.5%）
  - methods：multi-stage-python-deps、dropped-build-toolchain-from-runtime、minimal-runtime-apt-no-install-recommends、
    dropped-git-perl-locales-openssh-sshfs、pip-no-cache-dir、stripped-pycache-and-package-tests、
    reused-upstream-built-web-assets、gitpython-refresh-quiet
  - 主要手段：pip 依赖在 builder 阶段编译后只拷 `/usr/local`；运行阶段只装 nginx/redis-server/supervisor/
    tzdata/rsync/curl 与 libmariadb3、libldap、libsasl2；去掉 git/perl/locales/openssh/sshfs/sshpass/unzip 等；
    同层清理 apt lists 与 doc/man/locale；去掉 site-packages 的 `__pycache__`、`tests`。

## 3. 启动命令

```bash
docker run -d --name spug-repro -p 127.0.0.1:18032:80 \
    -e TZ=Asia/Shanghai -e SPUG_ADMIN_PASSWORD='SpugAdm1nPass' "spug:4.1.2-w032"
docker port spug-repro          # 若改用 -P，端口每次重新分配，必须现查
```

- 仅绑 `127.0.0.1`（示例用 `-p 127.0.0.1:<端口>:80`）；不要用 `--network host`/`--privileged`，也不需要
  `cap_add` 或 `/dev/fuse`（本复现路径不需要 sshfs 传输节点）。
- 启动约 15–20 秒（entrypoint 先 rsync 代码到 `/data`、生成 overrides、`updatedb`、建 admin、起 supervisord）。
  健康检查：`curl --noproxy '*' http://127.0.0.1:18032/api/account/login/` 返回 200。
- 默认 `MYSQL_HOST` 未设置 → 使用容器内 SQLite（`/data/spug/spug_api/db.sqlite3`）与内置 Redis；
  如需 MySQL，设 `MYSQL_HOST/MYSQL_PORT/MYSQL_DATABASE/MYSQL_USER/MYSQL_PASSWORD`（按上游 entrypoint 约定）。

## 4. 默认凭据（可被环境变量覆盖）

- 超级管理员：`admin` / `SpugAdm1nPass`（由 `-e SPUG_ADMIN_PASSWORD=...` 指定；不设则 entrypoint 随机生成并打印到容器日志）。
- 实验低权账号（通过 `admin` API 一次性创建，见 `REPORT-CVE-2023-54431.md` §3–§4）：
  - `lowpriv` / `LowPriv1Pass`：角色 `deploy-uploader`（`deploy.request.view|add`）
  - `nopriv` / `Nopriv1Pass`：角色 `viewer`（`deploy.request.view`，无 `add`，对照）
  - `pipeuser` / `PipeUser1Pass`：角色 `pipeline-do`（仅 `pipeline.pipeline.do`）

## 5. 一键验证

```bash
cd <交付目录>
# 1) 准备实验账号（admin API，一次性）
python3 ../spug_4.1.2_build/setup_lowpriv.py http://127.0.0.1:18032
# 2) 种子漏洞（自动抓包 + nonce 绑定 + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2023-54431.py --target http://127.0.0.1:18032 \
    --cve CVE-2023-54431 --capture-port 18032 --project . --update-manifest
# 3) 扩展候选
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160413.py --target http://127.0.0.1:18032 \
    --cve CVE-2026-160413 --capture-port 18032 --project . --update-manifest
```

- 期望：两个 PoC 末行均为 `REPRO_VERDICT: PASS ...`，`repro-verify.sh` 末行 `REPRO_VERIFY: PASS`。
- 也可手工看：`curl --noproxy '*' -X POST http://127.0.0.1:18032/api/account/login/ -H 'Content-Type: application/json' -d '{"username":"lowpriv","password":"LowPriv1Pass","type":"default"}'`
  返回 `access_token` 与 `permissions: ["deploy.request.view","deploy.request.add"]`。

## 6. 已知现象 / 非直觉的坑

- **登录 JSON 必须带 `"type": "default"`**（前端总是发送该字段）；缺失时 `login_histories.type` 为
  NOT NULL 会返回 `Exception: NOT NULL constraint failed: login_histories.type`。
- **curl `-F` 会把 `;` 当成选项分隔符**：用 `curl -F 'deploy_id=a; id #'` 时只会发出 `a`；PoC 手工拼
  multipart body 才能把含 `;` 的 `deploy_id` 发出去。
- **抓包需留出落盘窗口**：PoC 末尾 `sleep 1.5` 秒，否则 repro-verify 在 PoC 退出后立刻发 SIGINT，
  dumpcap 最后一批请求会丢帧。
- **`has_real_ip: false`**：经 nginx 转发 `X-Forwarded-For: 127.0.0.1`，登录响应 `has_real_ip` 为 false，
  前端会弹安全提示；不影响 API 和 PoC。
- 从 admin 登录响应看 `is_supper: true` 时 `permissions` 为空数组（超管绕过权限检查，不代表无权限）。
- 镜像没有 git 二进制（`GIT_PYTHON_REFRESH=quiet`），仓库管理里涉及 git 的功能不可用（与漏洞路径无关）。
- `/etc/locale` 未安装 en_US.UTF-8，使用 `LANG=C.UTF-8`；中文输出/接口正常。

## 7. 这个环境不展示什么（边界）

- 只验证了 Spug v4.1.2 + SQLite 试用模式（`MYSQL_HOST` 未设）+ 容器默认 root 运行；未验证 MySQL/MariaDB
  后端、多 worker + 外部 Redis 的生产部署。
- 容器内服务账号是 `root`（上游镜像未设非 root 用户），因此命令回显 `uid=0(root)`、越界写文件属主为 root；
  真实若以普通 OS 账号运行，身份/写权限随之受限。
- 两个 PoC 的越界写入都落在 nginx 静态目录（`/data/spug/spug_web/build/...`）以便通过 HTTP 读回形成
  in-band 证据；未测试写 `/etc`、`/root/.ssh` 等真实影响路径。
- 未测试 4.1.2 之前的受影响版本；未测试 SSH/发布流水线真实执行、WebSocket 终端等其他功能面。
- 扩展仅做了单跳候选检索（NVD API + CVE.org，网页搜索不可用）；其余跳过候选见候选文档，不再递归。

## 8. 安全声明

- 默认口令（`SpugAdm1nPass`、`LowPriv1Pass` 等）是实验用弱口令，**严禁将本镜像/容器暴露到公网或不可信网络**。
- 容器仅绑定宿主 `127.0.0.1`；如需 `-P`，请自行限制，并注意端口会每次变化。
