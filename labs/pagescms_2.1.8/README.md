# Pages CMS 2.1.8 漏洞复现交付（CVE-2026-159691 种子 + 3 条扩展候选）

本目录是 **Pages CMS 2.1.8**（上游 `hunvreus/pagescms` tag `2.1.8`，源码未改一行）的离线复现交付：
一个容器镜像（`role=repro`）+ 4 条漏洞的 PoC / PCAP / 报告。

## 1. 镜像与 tar

- 镜像 tag：`pagescms_lab:2.1.8`；digest `sha256:a07f9b9b4e7abfa353f08f2e7b3af12b674d254d18df61ba21047a3a72f900fa`
  （与 `MANIFEST.json` 的 `image.digest` / `cves[].verified_on` 一致）
- 镜像 tar **不在本目录**：交付人把它放在外部目录（本机为 `/home/wsl/chat/docker_tar/pagescms_2.1.8.tar`，
  1,242,863,616 字节）；校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准：

```bash
ls -l <tar 所在目录>/*.tar
sha256sum <tar 所在目录>/*.tar     # 应与 MANIFEST.json.image.tar_sha256 一致
docker load -i <tar 所在目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'pagescms_lab:2.1.8' | head -1)
```

## 2. 镜像瘦身审计

- `slimming.profile = repro-rebuild`
- `before_bytes = 1811843581`（单阶段、保留 devDependencies 与完整源码树的构建基线）
- `after_bytes = 1206893555`（-33.4%）
- methods：`multi-stage-build`、`npm-prune-omit-dev`、`drop-node-modules-docs-tests-sourcemaps`、
  `drop-source-tree-from-runtime`、`same-layer-apt-cleanup`
- `verified_digest = sha256:a07f9b9b…f900fa`（瘦身后的镜像重新跑过 4 条 `repro-verify.sh` 与 `verify-image.sh`）

## 3. 启动

```bash
# 固定宿主端口（镜像里 BASE_URL=http://127.0.0.1:18091，必须把宿主 18091 映射到容器 3000）
docker run -d --name pagescms-lab-159691 \
  -p 127.0.0.1:18091:3000 -p 127.0.0.1:18092:8080 $IMG
# 等 10-15 秒（容器 entrypoint 会初始化 postgres、跑迁移、seed 协作者、起两个离线替身）
docker logs -f pagescms-lab-159691
```

- 容器 3000 = Pages CMS（宿主 18091）；容器 8080 = lab 控制口（宿主 18092，见 §5）
- 用 `docker port <容器名>` 查看实际映射；若改用 `-P`/`-p` 随机端口，`BASE_URL` 仍是 `http://127.0.0.1:18091`，
  OAuth 回调与同源校验会失配 —— **请保持 18091:3000 映射**
- 容器内进程：postgres（`pagescms/pagescms`，库 `pagescms`，监听 127.0.0.1:5432）、
  `mock_smtp.py`（本地收信 127.0.0.1:2525）、`mock_github.py`（TLS 443 上的 GitHub/OAuth 替身 + 8080 控制口）、
  `next start -p 3000`

## 4. 默认账号与凭据（弱口令，仅本地实验）

| 用途 | 值 |
|---|---|
| Pages CMS 用户（被邀请协作者） | `collab@example.test`（**无口令**，邮箱 OTP 登录） |
| Pages CMS 用户（非协作者对照账号） | `outsider@example.test`（**无口令**，邮箱 OTP 登录） |
| 数据库 | `DATABASE_URL=postgresql://pagescms:pagescms@127.0.0.1:5432/pagescms` |
| 仓库坐标 | `acme-lab/handbook`，branch `main`（由离线 GitHub 替身提供） |
| 关联 GitHub 账号 | `collab-gh`（id 777001）/ `outsider-gh`（id 777002），**对仓库没有任何权限** |
| SMTP | 本地替身 127.0.0.1:2525（邮件落到 `/data/smtp.log`，不真的发信） |

## 5. 一键验证

```bash
# 1) Web 可用
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18091/     # 200

# 2) 抓包 + 严格验证 4 条漏洞（每条前重启容器，保证状态干净）
for spec in CVE-2026-159691 CVE-2026-159688 CVE-2026-159689 CVE-2026-159690; do
  num=${spec#CVE-2026-}
  docker rm -f pagescms-lab-159691 && docker run -d --name pagescms-lab-159691 \
    -p 127.0.0.1:18091:3000 -p 127.0.0.1:18092:8080 $IMG && sleep 12
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-$num.py \
    --target http://127.0.0.1:18091 --cve $spec \
    --capture-filter "tcp and (port 18091 or port 18092)" --iface lo \
    --update-manifest --force --timeout 240
done

# 3) 单独跑 PoC（不抓包）
REPRO_NONCE=RV-local-demo python3 poc/cve-2026-159691.py --target http://127.0.0.1:18091

# 4) 清理
docker rm -f pagescms-lab-159691
```

lab 控制口（宿主 18092，测试替身用，不是应用的一部分）：
- `GET /lab/otp?email=...` 取刚才那封验证码邮件的 OTP（模拟攻击者自己的收件箱）
- `GET /lab/repo-files` 读离线仓库的文件/commit/dispatch 快照
- `GET /lab/oauth/authorize?redirect_uri=...&state=...&mock_user=collab|outsider` 模拟 github.com 侧授权跳转

## 6. 已知现象（不是坏了）

- **离线 GitHub 替身**：容器 `/etc/hosts` 把 `api.github.com`、`github.com` 指到 127.0.0.1:443，
  由 `mock_github.py` 提供 Pages CMS 2.1.8 实际调用的那些接口（自签 CA 通过 `NODE_EXTRA_CA_CERTS` 信任）。
  没有真实 GitHub，也没有真实 Actions 执行。
- **OTP 频控**：better-auth 的邮箱 OTP 端点有速率限制（60 秒窗口内多次请求会返回 429
  `Too many requests`）。连续跑多个 PoC 前请先 `docker rm -f` + `docker run` 重启容器。
- **GitHub 账号列表为空**：替身的 `/user/installations` 返回 0 条，页面右侧账号列表可能是空的，
  不影响本交付的任何 PoC（PoC 只走 `api/...` 接口）。
- **首次请求略慢**：Next.js 首次命中路由需要现场编译，通常 <1s。
- **仓库快照在内存里**：每次 `docker run` 都是干净的 `acme-lab/handbook`（`.pages.yml` 两集合 + 一个 action），
  PoC 会修改它，验证前请重启容器。
- **`.pages.yml` 的 sha**：PoC 会根据快照当前内容算 git blob sha，不要手改容器内状态。

## 7. 安全声明

- 本镜像是**漏洞复现实验环境**：账号无口令、GitHub 替身自签证书、数据库口令 `pagescms`。
- **严禁把容器端口暴露到公网或不可信网络**；只在 `127.0.0.1` 上使用（本交付的启动命令已绑定 `127.0.0.1`）。
- 容器不需要特权，不要加 `--privileged` / `--cap-add` / `--network host`。

## 8. 这个环境不展示什么（边界）

- 不连真实 GitHub（无 GitHub App、无真实 Actions、无真实 OAuth）：替身只实现 2.1.8 源码调用到的那部分接口。
- `collaborator` 行是 `seed.sql` 直接写入的（等价于 GitHub App 安装/邀请 webhook 的落库结果），
  没有跑真实 webhook。
- 未测 3.0.0 修复版的对照行为（3.0.0 是完全重写，架构不同；报告里只把它当修复证据引用）。
- 未测 media 上传、多仓库/多分支、并发与配额等；每条漏洞的「没测部分」写在各自的 `REPORT-*.md` §7。

## 9. 交付物清单

- `MANIFEST.json` —— 交付契约（镜像 digest/tar/slimming/4 条 CVE 的 verdict、nonce、pcap 校验）
- `poc/cve-2026-159691.py`（种子）、`poc/cve-2026-159688.py`、`poc/cve-2026-159689.py`、`poc/cve-2026-159690.py`
- `evidence/CVE-2026-*.pcap`（4 个）+ `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- `REPORT-CVE-2026-*.md`（4 份报告）
- `docs/CVE-2026-159691-nvd-candidates.md`（扩展检索与候选复现结果）

## 10. 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159691 | PASS | 323 | evidence/CVE-2026-159691.pcap | poc/cve-2026-159691.py | REPORT-CVE-2026-159691.md | 被邀请协作者 collab@example.test 未关联 GitHub 时 POST/GET .pages.yml 均 403(Only GitHub users can manage/access settings)，关联任意 GitHub 账号 collab-gh（对 acme-lab/handbook 无仓库权限）后以 installation token 成功写入 .pages.yml（notes.operations.delete/rename 打开 + 新增 uploads media schema 允许 php），随后同一 DELETE content/notes/hello.md 由 403 变 200 并删除成功；匿名 401、非协作者 GitHub 用户 403；19/19 项断言通过 |
| CVE-2026-159688 | PASS | 186 | evidence/CVE-2026-159688.pcap | poc/cve-2026-159688.py | REPORT-CVE-2026-159688.md | 非协作者 outsider@example.test 读未完成 run 与 actions 列表均 403、匿名 401，但 GET /api/acme-lab/handbook/main/actions/1（status=completed）返回 200，泄露 triggeredByEmail=collab@example.test、actionName=publish、workflowRef=main、htmlUrl；遍历自增 id 可批量读取（[1]）；11/11 项断言通过 |
| CVE-2026-159689 | PASS | 154 | evidence/CVE-2026-159689.pcap | poc/cve-2026-159689.py | REPORT-CVE-2026-159689.md | .pages.yml 只配置了 publish.yml（未配置 evil-deploy.yml），但协作者 collab@example.test POST /api/acme-lab/handbook/main/actions 直接派发 evil-deploy.yml（ref=release-2026，任意 inputs）返回 200 dispatched successfully，GitHub 替身记录到该 dispatch 且 authorization=installation；匿名 401、非协作者 403；10/10 项断言通过 |
| CVE-2026-159690 | PASS | 163 | evidence/CVE-2026-159690.pcap | poc/cve-2026-159690.py | REPORT-CVE-2026-159690.md | 被限制在 content/archives（archives 集合）的协作者 collab@example.test：content/other/secret.md 正常被拒 400，但 content/archives-private/secret.md 被 startsWith 前缀放行——读到 INTERNAL-ONLY 内容(200)、改写为 TAMPERED(200)、在同前缀目录新建 injected.md(200)、改名为 renamed.md(200)、删除 secret.md(200)；8/8 项断言通过 |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
