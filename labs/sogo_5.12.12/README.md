# SOGo 5.12.12 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160954 | PASS | 174 | evidence/CVE-2026-160954.pcap | poc/cve-2026-160954.py | REPORT-CVE-2026-160954.md | 未认证 cookie sessionKey 注入：UNION SELECT 伪造会话行 -> /SOGo/ 302 /SOGo/victim@example.com 并以 victim 访问 Calendar/view 200(SchedulerUI)；布尔盲注 'V'->302 / 'Z'->200 读 users.c_password；alice 同样 302；无 cookie/良性 cookie 均 200 登录页；二次注入 UPDATE 请求已发出 |
| CVE-2026-160955 | PASS | 300 | evidence/CVE-2026-160955.pcap | poc/cve-2026-160955.py | REPORT-CVE-2026-160955.md | SOGo 5.12.12 draftFolderPath 路径遍历（已认证 alice）：草稿名 newDraft..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fsogo 使 GET(Translate: t) 返回 MIME 附件 sogo.conf（解码 1000+ 字节含 SOGoProfileURL/SOGoEncryptionKey/SOGoUserSources）；同法写/读/删 /var/tmp 下 sogo_w037_written.txt（multipart save 写、GET 回显、deleteAttachment 204）与 sogo_w037_del2.txt（delete 动作 204）；对照：未认证 200 登录页、普通草稿名 200 无附件 |
| CVE-2026-127145 | PASS | 168 | evidence/CVE-2026-127145.pcap | poc/cve-2026-127145.py | REPORT-CVE-2026-127145.md | SOGo 5.12.12 Calendar SSRF（已认证 alice）：POST /SOGo/so/alice@example.com/Calendar/addWebCalendar 传 url=http://172.17.0.1:18089/RV-39f22a25eed1bbccd6e4583f/cve-2026-127145.ics 返回日历 id，GET .../Calendar/<id>/reload 让 sogod 服务端 libcurl 发起请求，宿主回调监听收到来自容器 172.17.0.2 的 GET（路径含 nonce）；对照：未认证 200 登录页、关闭端口 reload 返回 error=bad-url 且无回调 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与交付 tar

- 镜像：`sogo:5.12.12-w005`（digest `sha256:6d836a95224b1c42d2d606e65b80d619823c38a5a35d9c57c3c49ec12cba0569`，725,151,852 字节）
- 交付 tar：位于**交付目录之外**的外部目录 `/home/wsl/chat/docker_tar/`，文件名 `sogo_5.12.12_w005.tar`（不随交付目录下发）
  - sha256：`e978d3a4a627e2982ba4ad8c0c0dc112689208fa2d0afff9bb745b9d64df3e00`
  - 字节数：739,381,248（以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准）
- 导入与自发现镜像名：

```bash
docker load -i /home/wsl/chat/docker_tar/sogo_5.12.12_w005.tar
sha256sum /home/wsl/chat/docker_tar/sogo_5.12.12_w005.tar   # 对照 MANIFEST 的 tar_sha256
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'sogo:5.12.12-w005' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'     # 对照 MANIFEST 的 image.digest
```

- 瘦身审计（`profile=repro-rebuild`）：before 1,245,447,746 → after 725,151,852 字节；
  methods：`multi-stage-build`、`build-toolchain-and-sources-dropped-from-runtime`、`no-install-recommends`、
  `clean-apt-lists`、`--enable-strip`、`--disable-debug`（before 为同 Dockerfile 的 `before` 阶段：单阶段
  工具链 + 源码 + 运行时齐全的形态）。

## 启动

```bash
# 固定只监听宿主回环（推荐，避免暴露到不可信网络）
docker run -d --name sogo-w005-test -p 127.0.0.1:20080:20000 "$IMG"
# 或让 docker 随机分配宿主端口（-P 会发布到宿主所有接口，每次重新运行端口都会变，需用 docker port 现查）
docker run -itdP --name sogo-w005-test "$IMG"
docker port sogo-w005-test 20000/tcp
```

- 容器内服务：sogod（HTTP 20000）、PostgreSQL 14（127.0.0.1:5432，库 `sogo`）、memcached（127.0.0.1:11211）；
  容器内 `/entrypoint.sh` 负责起 PostgreSQL、memcached 与 sogod（`-WONoDetach YES -WOWorkersCount 1`），日志在
  `/var/log/sogo/sogo.log`、`/var/log/postgresql/pg.log`。
- 就绪判据：`docker exec sogo-w005-test grep "notified the watchdog that we are ready" /var/log/sogo/sogo.log`
  （或直接 `curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:20080/SOGo/` 返回 200）。

## 默认凭据

- SOGo 用户（SQL 源 `sogo_view`，`users` 表，明文口令算法 `plain`）：
  - `victim@example.com` / `V1ct1m-P@ssw0rd`
  - `alice@example.com` / `Al1ce-P@ssw0rd`
- PostgreSQL：库 `sogo`，用户 `sogo` / 口令 `sogo`（超级用户 `postgres` 走本地 peer 认证，`docker exec sogo-w005-test su postgres -c psql ...`）
- 以上仅为实验镜像内预置的弱默认凭据，**不是**任何真实系统凭据，也不支持用环境变量覆盖。

## 一键验证

```bash
# PoC 单独跑（任意 nonce 即可，用于人工快速复核）
REPRO_NONCE=manualcheck123 python3 poc/cve-2026-160954.py --target 127.0.0.1 --port 20080
# 期望：全部 [PASS] 且末行 REPRO_VERDICT: PASS ...（退出码 0）；无 cookie/良性 cookie 返回 200 登录页，
# 注入 UNION cookie 让 GET /SOGo/ 返回 302 Location: /SOGo/victim@example.com

# 完整取证（自动抓包 + nonce 校验 + 回写 MANIFEST；--force 覆盖已存在 pcap）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160954.py \
    --target "http://127.0.0.1:20080" --cve CVE-2026-160954 --project . \
    --capture-port 20080 --update-manifest --force
# 期望末行：REPRO_VERIFY: PASS
```

- 改库证据（可选，PoC 运行前后各查一次；本交付验证时：改前 `canary-session-a1b2c3|1700000000`，
  改后 `canary-session-a1b2c3' OR '1'='1|1798561848`）：

```bash
docker exec sogo-w005-test su postgres -c \
  "psql -At -d sogo -c \"SELECT c_id||'|'||c_lastseen FROM sogo_sessions_folder\""
```

## 已知现象（不是坏了）

- 启动时 PostgreSQL 日志/`docker logs` 有 `table 'sogo_user_profile' successfully created!` 等建表消息，
  是 SOGo 首次启动自动建表（表已存在时不再建）；`pg.log` 里 `log_statement = 'all'` 会记录全部 SQL 语句
  （这是为了复核注入 SQL，属预期）。
- 首次访问某个用户日历会在 `sogo_folder_info` 建表/建目录（如 `sogovictimex...` 表），属 SOGo 正常行为。
- 无邮件后端：`SOGoIMAPServer`/`SOGoSMTPServer` 指向 127.0.0.1 无服务，Mail 模块不可用，不影响 Web 登录与日历。
- CVE-2026-160955（草稿路径遍历）走 Mail/Draft 对象路径，需要 IMAP 连接：原样镜像的 `SOGoIMAPServer` 指向无服务端口会让对象解析返回 500。复现时在容器内 127.0.0.1:143 起一个最小 IMAP4rev1 桩（仅 `docker cp`+`docker exec`，不改镜像；命令见 `REPORT-CVE-2026-160955.md` §4，源码见 sibling `_build/work/fake_imap.pl`）。
- 单 worker（`WOWorkersCount=1`）、无 TLS；配置中 `SOGoEncryptionKey` 为实验用固定值。

## 安全声明

- 镜像内为**弱默认口令**与明文口令用户源，仅用于离线漏洞复现/教学；**严禁**将容器端口暴露到公网或不可信网络。
  `docker run -P` 会把端口发布到宿主所有接口，务必在受控网络中使用或用 `-p 127.0.0.1:<port>:20000`。
- 本镜像含已知漏洞（CVE-2026-160954、CVE-2026-160955，SOGo 5.12.12），不要当作生产服务运行。

## 这个环境不展示什么（边界）

- 只在 SOGo 5.12.12 + PostgreSQL + SQL 用户源（明文口令）形态上验证了 CVE-2026-160954/CVE-2026-160955；未覆盖
  5.12.13 修复版回归、LDAP 用户源、MySQL 后端、其他登录类型（CAS/OpenID/SAML2）、ActiveSync/DAV 全路径。
- 漏洞机理与完整证据链见 `REPORT-CVE-2026-160954.md`、`REPORT-CVE-2026-160955.md`；CVE-2026-160955 的读/写/删在 `/etc/sogo`（只读）+ `/var/tmp`（可写）条件下验证，未测 5.12.13 修复版；PoC 中的 `--container` 参数是可选的 psql 改库核对，
  正式 `repro-verify.sh` 调用不带该参数（PASS 判据是 HTTP 证据 + PCAP nonce）。
