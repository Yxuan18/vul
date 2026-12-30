# xwiki-platform 18.3.0 漏洞复现交付（CVE-2026-161903）

本目录是交付根目录，包含 XWiki Platform（XWiki Standard）18.3.0 的单容器复现镜像
（`role=repro`）和本漏洞的复现三件套（PoC / PCAP / 报告）。

| CVE | 类型 | 一句话 |
|---|---|---|
| CVE-2026-161903 | 远程代码执行（RCE） | XWiki Standard 自带模板页 `Dashboard.SpaceDashboardTemplate` 的 3 个 gadget 标题用两参数翻译调用 `$services.localization.render('platform.dashboard.space.*', [$doc.plainTitle])`（`$doc` = 当前渲染页面，攻击者可控）。该形式绕过了 `evaluateTitle` 对单参数翻译调用的特判，标题被当作 Velocity 以模板作者（`XWiki.superadmin`）权限求值，结果再按 XWiki 2.1 语法在同样特权上下文解析 → 攻击者页面的**标题**里放的 `{{groovy}}...{{/groovy}}` 在服务端执行；一旦存在该页面，匿名访客 GET 即触发（XWIKI-24262 / GHSA-wf4j-mqqr-3jm2；修复 18.4.0/17.10.9/16.10.18：标题改为按纯文本 `Syntax.PLAIN_1_0` 解析） |

- 详细报告：`REPORT-CVE-2026-161903.md`
- PoC：`poc/cve-2026-161903.py`
- 证据：`evidence/CVE-2026-161903.pcap`（718 帧；sha256 见 `evidence/SHA256SUMS`、`evidence/MAP.tsv`
  与 `MANIFEST.json`）
- 扩展检索候选：`docs/CVE-2026-161903-nvd-candidates.md`（本轮 5 条候选全部被 `claim-cve`
  拒绝/跳过的说明在该文档正文）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161903 | PASS | 718 | evidence/CVE-2026-161903.pcap | poc/cve-2026-161903.py | REPORT-CVE-2026-161903.md | regular-user created page DashProof.DashPayload (title carries {{groovy}} payload) whose content is the dashboard macro source=Dashboard.SpaceDashboardTemplate; anonymous guest GET /bin/view/DashProof/DashPayload (HTTP 200) executed the groovy macro in the gadget title under the template author (admin) rights: rendered HTML contains RCE-PWNED-42 plus real shell output (uid=..gid=..) ; baseline before creation HTTP 404 had no marker; control page DashProof.DashControl (same macro, benign title, HTTP 200) has no marker |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与镜像

交付目录内容：

```
MANIFEST.json                                交付契约（镜像 digest、tar sha256/size、CVE 证据绑定、瘦身审计）
README.md                                    本文件
REPORT-CVE-2026-161903.md                    CVE-2026-161903 复现报告
poc/cve-2026-161903.py                       PoC（纯 Python 标准库）
evidence/CVE-2026-161903.pcap                抓包证据
evidence/SHA256SUMS / MAP.tsv                证据校验和与抓包溯源
docs/CVE-2026-161903-nvd-candidates.md       NVD / CVE.org 扩展检索候选与处理结果
```

镜像（单容器，role=repro）：基于官方 `xwiki:18.3.0` 镜像，同容器内加装 MariaDB 10.11，
并在镜像里**预置了已完成 XWiki Standard Flavor 18.3.0 安装的数据库（`/var/lib/mysql`）与
permanent 目录（`/usr/local/xwiki/data`）**；首次启动约 40 秒可用，不再依赖 nexus.xwiki.org（离线可启动）。

- 最终交付镜像：`xwiki:18.3.0`（本机仓库名带私有前缀，交付文档不写死该前缀），
  `image.digest = sha256:94f514b59447a37d09fa5768acc72e66395569e8df039c95fed50ca7e04aae3a`，
  `docker image inspect .Size = 1,946,598,246` 字节（约 1.95GB）。
- 外部交付 tar：位于交付目录之外的外部 tar 目录（`docker_tar`），1,966,265,344 字节，
  `tar_sha256 = 8e7878046c44f417d79ac245b627646503b5e1ec15e56b87f62bbd2339f2adff`
  （校验和以 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 为准）。
- 导入后自发现：

```bash
docker load -i <外部tar目录>/<tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'xwiki:18\.3\.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应与 MANIFEST.json 的 image.digest 一致
```

### 镜像构建记录与瘦身

- 构建材料：`docker/`（`Dockerfile`、`configure-xwiki.sh`、`start-xwiki.sh`、`build.sh`、
  `build-baked.sh`、`flatten.py`、`oci_build.py`），由 `clean-delivery.sh` 归档到兄弟目录
  `<项目>_build/`，不随交付保留。
- 流程：官方 `xwiki:18.3.0` + `apt-get install mariadb-server` + 构建期配置（hibernate 指向
  `127.0.0.1/xwiki`、`xwiki.superadminpassword=system`、`environment.permanentDirectory=
  /usr/local/xwiki/data`、非交互 Distribution Wizard）→ 首次启动时从 nexus.xwiki.org 完成
  Flavor 18.3.0 安装（`xwikidoc` 1594 篇、distribution job 状态写入）→ 停止容器。
- 说明：`docker commit` / `docker export` 都不会带镜像 `VOLUME /usr/local/xwiki` 里的数据（匿名卷），
  因此 bake 之后做了「flatten（docker export + OCI 单层重建）」并把 baked 的 permanent 目录通过
  Dockerfile `COPY` 进镜像，最终镜像同时含有 flavor 数据库与 permanent 目录。详见报告 §3.1。
- 瘦身审计（`slimming`，`profile=repro-rebuild`）：`before_bytes=1966004112` → `after_bytes=1946598246`；
  methods 记录在 `MANIFEST.json`。最终镜像已重新跑 `verify-image.sh`（`VERIFY_IMAGE: PASS`）与
  `repro-verify.sh`（本条 PASS 绑定最终 digest）。

## 2. 启动（端口只绑 127.0.0.1）

```bash
docker run -d --name xwiki-probe -p 127.0.0.1:18184:8080 "$IMG"
# 等就绪（预置 flavor，约 40 秒；无需外网）
until curl -s -o /dev/null -w '%{http_code}' --noproxy '*' http://127.0.0.1:18184/bin/view/Main/ | grep -q 200; do sleep 3; done
```

- 容器内同时启动 MariaDB（127.0.0.1:3306，库/用户 `xwiki`/`xwiki`，root 仅 unix socket）和
  XWiki（Tomcat 8080，ROOT 上下文，URL 无 `/xwiki` 前缀）。
- 预置初始状态：XWiki Standard Flavor 18.3.0 已安装、匿名可访问 `/bin/view/Main/`；没有任何
  攻击者账号/页面（PoC 自己创建）。
- 资源：`JAVA_OPTS=-Xms512m -Xmx1400m`，整容器内存约 2.6 GB，建议给容器 ≥3 GB。
- **默认口令/危险服务声明**：本镜像仅供本地离线复现实验，启用了
  `xwiki.superadminpassword=system`（`xwiki.cfg`）且数据库口令为弱口令 `xwiki`；示例只绑定
  `127.0.0.1`。`-p 8080:8080` 会默认发布到宿主所有接口，**严禁暴露到公网或不可信网络**，
  实验结束请 `docker rm -f xwiki-probe`。

## 3. 验证方式

### 3.1 结构门禁 + 动态复现（交付方）

```bash
bash <kit>/scripts/clean-delivery.sh <项目根> --tar-dir <外部tar目录>   # 末行 CLEAN_DELIVERY: PASS
bash <kit>/scripts/repro-verify.sh poc/cve-2026-161903.py \
    --target http://127.0.0.1:18184 --cve CVE-2026-161903 \
    --capture-port 18184 --update-manifest --project .
```

### 3.2 拿到 tar 的人怎么重跑（PoC 自包含）

`poc/cve-2026-161903.py` 只依赖 Python 标准库，自己完成：

1. 等待 wiki 就绪；基线检查：匿名 GET `DashProof/DashPayload` 应为 404；
2. 先尝试匿名 REST 建页（默认 XWiki Standard 拒绝匿名建页，实测 HTTP 401）→ 通过
   `/bin/register/XWiki/XWikiRegister` 注册普通账号 `XWiki.DashAttacker`（无 script 权限、非 admin）
   并登录；
3. 以该普通用户走 XWiki REST 创建两个页面（页面 XML 含 `<title>`/`<content>`，带 CSRF
   `XWiki-Form-Token`）：
   - 攻击页 `DashProof.DashPayload`：标题
     `CANARY161903 {{groovy}}...{{/groovy}} EOM`（groovy 执行
     `sh -c "id; hostname"` 并打印 `"RCE-PWNED-"+(6*7)` 与命令输出；标记 `RCE-PWNED-42`
     是运行时算出来的，不出现在页面源码字面量里），内容
     `{{dashboard source="Dashboard.SpaceDashboardTemplate" /}}`；
   - 对照页 `DashProof.DashControl`：同样的 dashboard 宏内容、普通文本标题；
4. 用**全新匿名会话**（无 cookie）GET `/bin/view/DashProof/DashPayload` 与
   `/bin/view/DashProof/DashControl`；
5. 断言：攻击页响应 HTML 的 gadget 标题里出现 `RCE-PWNED-42` 与真实 shell 输出
   `uid=0(root) gid=0(root) ...` + 容器 hostname；对照页无该标记；基线 404。

```bash
python3 poc/cve-2026-161903.py --target http://127.0.0.1:18184
# 末行应为：REPRO_VERDICT: PASS ...
```

每条 HTTP 请求都带 `X-Repro-Nonce` 头（与 `REPRO_NONCE` 环境变量一致），用于 PCAP nonce 绑定；
抓包需要覆盖 target 端口（`--capture-port 18184`）。

## 4. 已知现象与边界

- **匿名建页**：默认 XWiki Standard 对匿名建页返回 HTTP 401；PoC 用访客可自注册的普通账号建页，
  再用匿名会话触发 RCE（公告称 guest 可利用；本轮实测路径如上，报告 §7 如实写明，未另找匿名建页绕过）。
- 修复版对照：未动态复测（18.4.0 的既有 canonical 目录不属本轮可改动范围）；修复依据公告 + commit
  `3fe4b027` 源码（标题改为 `Syntax.PLAIN_1_0`）。
- 扩展检索：`docs/CVE-2026-161903-nvd-candidates.md`（NVD API + CVE.org；5 条同产品候选在
  `claim-cve` 阶段因是队列种子或已被其他 worker 认领而跳过，未复现）。
- 其它边界见报告 §7。
