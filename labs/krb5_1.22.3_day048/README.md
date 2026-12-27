# MIT krb5 1.22.3 漏洞复现交付（CVE-2026-144715 及 5 条扩展候选）

本目录是 MIT Kerberos 5 (krb5) 1.22.3 的漏洞复现交付：1 个种子 CVE（CVE-2026-144715）与
5 条关键词扩展候选（CVE-2026-137717、CVE-2026-144714、CVE-2026-144716、CVE-2026-131918、
CVE-2026-144713），全部 PASS。每条漏洞的三件套为 `poc/cve-<id>.py`、
`REPORT-CVE-<id>.md`、`evidence/CVE-<id>.pcap`，登记在 `MANIFEST.json`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-144715 | PASS | 91 | evidence/CVE-2026-144715.pcap | poc/cve-2026-144715.py | REPORT-CVE-2026-144715.md | krb5 1.22.3 kadmind: control setkey 32B rc=0; oversized 65536B AES256 setkey -> 16-bit key_data_length wrap (alloc 30, write clen=65564) -> kadmind died, RPC backend closed, KDC alive; victim=victim-RV-e424df200051125b53ddb47e@EXAMPLE.TEST; trigger_rc=43787528; log=malloc(): memory corruption (fast) |
| CVE-2026-137717 | PASS | 67 | evidence/CVE-2026-137717.pcap | poc/cve-2026-137717.py | REPORT-CVE-2026-137717.md | krb5 1.22.3 KDC: control AS-REQ (1 padata) -> KRB-ERROR, KDC alive; trigger AS-REQ with 60000 empty PA-ENC-TIMESTAMP padata (nonce=RV-e8a2df13045c6c203dbf5914 in pa-value) -> recursive check_padata/finish_verify_padata stack exhaustion -> krb5kdc died (docker top absent, TCP backend closed), kadmind alive |
| CVE-2026-144714 | PASS | 59 | evidence/CVE-2026-144714.pcap | poc/cve-2026-144714.py | REPORT-CVE-2026-144714.md | krb5 1.22.3 KDC: control TGS request (victim@REALM) rc=0, KDC alive; trigger TGS-REQ sname=krbtgt/<nonce>.a.a...a@EXAMPLE.TEST (len=16383, 8179 dot components, nonce=RV-940c89c47838e5c0c869c859) -> krb5_walk_realm_tree quadratic memory (find_alternate_tgs) -> krb5kdc OOM-killed (docker top absent, TCP backend closed, limit=134217728 bytes, cgroup oom_kill delta=1, memory.peak=134217728/134217728), kadmind alive |
| CVE-2026-144716 | PASS | 122 | evidence/CVE-2026-144716.pcap | poc/cve-2026-144716.py | REPORT-CVE-2026-144716.md | iprop service principal prefix check bypass: control svc 'svc-RV-a6118b4c0cc6b286877e9042@EXAMPLE.TEST' got RPC stat=7; attack svc 'k/kiprop-RV-a6118b4c0cc6b286877e9042@EXAMPLE.TEST' (first component 'k' is a prefix of 'kiprop') authenticated via RPCSEC_GSS, GET_UPDATES status=2 (UPDATE_FULL_RESYNC_NEEDED), FULL_RESYNC status=0 (UPDATE_OK); kadmind wrote 3674-byte KDB dump /var/lib/krb5kdc/replica_datatrans containing the nonce principal; nonce=RV-a6118b4c0cc6b286877e9042 |
| CVE-2026-131918 | PASS | 76 | evidence/CVE-2026-131918.pcap | poc/cve-2026-131918.py | REPORT-CVE-2026-131918.md | krb5 1.22.3 KDC: control TGS request rc=0 got=1; hooked TGS-REQ (non-minimal outer DER 0x6c 0x84 len, kdc-options \|= KDC_OPT_DISABLE_TRANSITED_CHECK after checksum = invalid authenticator checksum, hook calls=1 in=1170 out=1172) -> KDC skipped checksum validation and issued a ticket (HOOKED_GETCREDS rc=0 got=1); victim=victim-RV-ee6d36c59296ff7fb3ee9a63@EXAMPLE.TEST; KDC+kadmind alive |
| CVE-2026-144713 | PASS | 17 | evidence/CVE-2026-144713.pcap | poc/cve-2026-144713.py | REPORT-CVE-2026-144713.md | libkrb5 1.22.3 auth_to_local NUL truncation: aname_get_selstring() maps bob@TRUSTED.REALM\0x@ATTACKER.REALM -> trustedbob while the NUL-free attacker principal is rejected (rc!=0); an2ln_default() maps root\0x@EXAMPLE.TEST -> root; wire AS-REQ with cname bob@TRUSTED.REALM\0<nonce> got KRB-ERROR tag=0x7e; nonce=RV-db792a1f27de48d4559ef3da; KDC alive |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与镜像导入

- 镜像 tag：`krb5:1.22.3-day048`（`image.role = repro`）
- 镜像 digest：`sha256:a5c5b4db39b646869f4bbf2b7d8b704e09117cd724ba2aa9256878a5d61d7d2e`
- 镜像大小：90,819,916 字节
- 外部 tar（**不在交付目录内**）：`/home/wsl/chat/docker_tar/krb5_1.22.3_day048.tar`
  （自定义外部目录 `/home/wsl/chat/docker_tar/`）
  - tar sha256：`dd9f503f05d11aa608726120866c97a366dade8e2d9dbc1f592f9c1927df52ec`
  - tar 字节数：94,092,800
  - 校验和以本目录 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本交付
    不生成 `.tar.sha256` 伴生文件，也不依赖它）。

导入与校验：

```bash
# 1) 校验 tar（应与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 一致）
ls -l /home/wsl/chat/docker_tar/krb5_1.22.3_day048.tar
sha256sum /home/wsl/chat/docker_tar/krb5_1.22.3_day048.tar

# 2) 导入镜像（也可以用 *.tar 自发现：docker load -i /home/wsl/chat/docker_tar/*.tar）
docker load -i /home/wsl/chat/docker_tar/krb5_1.22.3_day048.tar
docker image inspect -f '{{.Id}} {{.Size}}' krb5:1.22.3-day048
```

导入后 `docker image inspect` 应显示 digest `sha256:a5c5b4db39b646869f4bbf2b7d8b704e09117cd724ba2aa9256878a5d61d7d2e`、
大小 90,819,916 字节。

镜像构成：`debian:bookworm-slim` 多阶段构建，builder 从上游发布包 `krb5-1.22.3.tar.gz`
（sha256 `fe90af8441ad9fa9b064b8e53077cefb782a96f8a68276b031dc54af1789ff0b`）编译安装到
`/usr/local`；runtime 阶段只保留 `/usr/local` 运行时、`/etc/krb5.conf`、
`/etc/krb5kdc/{kdc.conf,kadm5.acl}` 与 `/opt/poc/*` 辅助程序。构建材料在 `docker/`
（Dockerfile、entrypoint、配置与 4 个辅助 C 源码），构建日志在 `work/build-*.log`。

## 2. 镜像瘦身审计摘要

- `slimming.profile = repro-rebuild`（允许重建瘦身）
- `before_bytes = 491,484,793`（naive 单阶段构建，带编译工具链与源码）
- `after_bytes = 90,819,916`（最终 runtime 镜像）
- `verified_digest = sha256:a5c5b4db39b646869f4bbf2b7d8b704e09117cd724ba2aa9256878a5d61d7d2e`
- `methods`：`multi-stage-build`、`debian-bookworm-slim-runtime`、
  `drop-build-toolchain-and-source`、`apt-no-install-recommends`、`same-layer-cleanup`、
  `drop-headers-docs-static-libs`

（before/after 字节数与 digest 均由 `slim-audit.sh` 在最终验证之后实测写入 `MANIFEST.json`；
naive 镜像 `krb5:1.22.3-day048-before` 只用于前后对比，不在交付 tar 内。）

## 3. 启动容器

推荐用固定端口映射（**只绑 `127.0.0.1`**，与各 PoC 默认端口一致）：

```bash
docker rm -f krb5-kdc-day048 2>/dev/null || true
docker run -d --name krb5-kdc-day048 \
  -p 127.0.0.1:18848:88/tcp -p 127.0.0.1:18848:88/udp \
  -p 127.0.0.1:17498:749/tcp \
  -p 127.0.0.1:17464:464/tcp -p 127.0.0.1:17464:464/udp \
  -p 127.0.0.1:17750:750/tcp \
  krb5:1.22.3-day048
sleep 2
docker top krb5-kdc-day048        # 应看到 /usr/local/sbin/krb5kdc 与 /usr/local/sbin/kadmind
```

端口对照：

| 宿主端口（本交付默认） | 容器端口 | 服务 |
|---|---|---|
| 127.0.0.1:18848 | 88/tcp + 88/udp | KDC（krb5kdc） |
| 127.0.0.1:17498 | 749/tcp | kadmind（kadmin RPC） |
| 127.0.0.1:17464 | 464/tcp + 464/udp | kpasswd |
| 127.0.0.1:17750 | 750/tcp | kadmind iprop RPC（PROG=100423, VERS=1） |

- 若用 `docker run -P`：端口由 Docker **每次重新随机分配**到宿主所有接口，需用
  `docker port krb5-kdc-day048` 查看（例如 `docker port krb5-kdc-day048 88/tcp`）；本交付的
  PoC 会从 `docker port` 自动读取 88/tcp 与 750/tcp 的宿主端口，`--target` 则传入 kadmind
  的宿主端口。**不建议用 `-P`**，因为它会把端口发布到所有接口，见 §7 安全声明。
- 容器 entrypoint（`/usr/local/bin/entrypoint.sh`）后台启动 `/usr/local/sbin/krb5kdc -n`
  与 `/usr/local/sbin/kadmind -nofork`，再用 `tail -f /dev/null` 保持 PID 1 存活，因此
  某个守护进程崩溃后容器仍在运行、便于观察进程状态与日志。
- **每次触发验证前必须用全新容器**：CVE-2026-144715 会让 `kadmind` 崩溃，
  CVE-2026-137717 与 CVE-2026-144714 会让 `krb5kdc` 崩溃/被 OOM kill。
- **CVE-2026-144714 必须带内存上限**：`docker run ... --memory 128m --memory-swap 128m ...`；
  PoC 会检查 `HostConfig.Memory`（0 或 >2 GiB 时输出 `UNVERIFIED` 并拒绝触发，防止危及宿主）。

## 4. 默认凭据与配置

- realm：`EXAMPLE.TEST`；KDB：`/var/lib/krb5kdc/principal`（file/db2 后端）；key stash：
  `/var/lib/krb5kdc/.k5.EXAMPLE.TEST`；master password：`masterpw`
- 镜像内预置主体（`kadmin.local` 创建）：

| 主体 | 口令 | 说明 |
|---|---|---|
| `admin@EXAMPLE.TEST` | `adminpw` | ACL `/etc/krb5kdc/kadm5.acl`：`admin@EXAMPLE.TEST *`（全部 kadmin 权限，含 setkey） |
| `victim@EXAMPLE.TEST` | `victimpw` | 普通主体（对照用） |
| `kiprop/replica@EXAMPLE.TEST` | `-randkey`（随机） | ACL：`kiprop/replica@EXAMPLE.TEST p`（iprop 客户端主体，用于 CVE-2026-144716） |

- 配置要点：`/etc/krb5kdc/kdc.conf` 中 `kdc_ports = 88`、`kdc_tcp_ports = 88`、
  `iprop_enable = true`、`iprop_port = 750`、`master_key_type = aes256-cts-hmac-sha1-96`、
  `supported_enctypes = aes256-cts-hmac-sha1-96:normal aes128-cts-hmac-sha1-96:normal`；
  `/etc/krb5.conf` 中 `default_realm = EXAMPLE.TEST`、`udp_preference_limit = 1`（强制 TCP）。
- 环境变量（镜像内已设）：`KRB5_CONFIG=/etc/krb5.conf`、
  `KRB5_KDC_PROFILE=/etc/krb5kdc/kdc.conf`、`LD_LIBRARY_PATH=/usr/local/lib`。
  PoC 在宿主运行辅助程序时用临时目录里的 `KRB5_CONFIG` 覆盖（指定 `127.0.0.1:<宿主端口>`），
  不修改镜像内配置；不修改宿主网络/代理/路由。
- 镜像内 `/opt/poc/` 辅助程序：`setkey_bigkey`（CVE-2026-144715）、`kdc_tgs_probe`
  （CVE-2026-137717/144714/131918）、`iprop_forge`（CVE-2026-144716）、`localauth_probe`
  （CVE-2026-144713）。PoC 通过 `docker cp` 把它们和镜像内 libkrb5 1.22.3 共享库拷到临时
  目录（`~/.cache/vuln-repro-krb5-day048/`），用 `ld-linux.so --library-path` 在宿主运行，
  以连接 `127.0.0.1` 的宿主端口映射，便于 dumpcap 在 loopback 上抓到完整流量。

## 5. 一键验证

在项目根（本文件所在目录）执行。每条 PoC 的末行都是 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；
正式证据由 kit 的 `repro-verify.sh` 运行（自动抓包、校验 PCAP 含本次 nonce、回写 MANIFEST）。

逐条索引：

| CVE | 主题 | PoC | 报告 | PCAP |
|---|---|---|---|---|
| CVE-2026-144715 | KDB 超长长期密钥条目 → kadmind 堆缓冲区溢出崩溃 | `poc/cve-2026-144715.py` | `REPORT-CVE-2026-144715.md` | `evidence/CVE-2026-144715.pcap` |
| CVE-2026-137717 | KDC 大量 padata → 递归栈耗尽崩溃 | `poc/cve-2026-137717.py` | `REPORT-CVE-2026-137717.md` | `evidence/CVE-2026-137717.pcap` |
| CVE-2026-144714 | 跨 realm TGS 主体查找二次内存耗尽（OOM） | `poc/cve-2026-144714.py` | `REPORT-CVE-2026-144714.md` | `evidence/CVE-2026-144714.pcap` |
| CVE-2026-144716 | iprop 服务主体名前缀比较绕过 → KDB dump | `poc/cve-2026-144716.py` | `REPORT-CVE-2026-144716.md` | `evidence/CVE-2026-144716.pcap` |
| CVE-2026-131918 | 非最小 DER 长度使 KDC 跳过 TGS checksum 校验 | `poc/cve-2026-131918.py` | `REPORT-CVE-2026-131918.md` | `evidence/CVE-2026-131918.pcap` |
| CVE-2026-144713 | auth_to_local NUL 截断（跨 realm 规则误匹配 / root） | `poc/cve-2026-144713.py` | `REPORT-CVE-2026-144713.md` | `evidence/CVE-2026-144713.pcap` |

快速手工验证示例（种子 144715）：

```bash
# 全新容器（见 §3），然后：
python3 poc/cve-2026-144715.py --target 127.0.0.1:17498
# 期望末行：REPRO_VERDICT: PASS ... ; kadmind 消失、KDC 存活、docker logs 出现 malloc(): memory corruption
```

其他 PoC 的 `--target` 参数：137717/144714/144713 用 `127.0.0.1:18848`（KDC）；
131918/144716 用 `127.0.0.1:17498`（kadmind，PoC 自动发现 KDC/iprop 端口）。
144714 需先按 §3 用 `--memory 128m --memory-swap 128m` 启动容器。

正式验证（抓包 + nonce 校验 + MANIFEST 更新）命令见各报告 §4；示例：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-144715.py \
  --target 127.0.0.1:17498 --cve CVE-2026-144715 \
  --capture-filter 'tcp and (port 18848 or port 17498)' --iface any \
  --max-secs 60 --timeout 120 --force --update-manifest
```

扩展检索与候选文档：`docs/CVE-2026-144715-nvd-candidates.md`（关键词 `krb5`，NVD API +
CVE.org，206 命中 / 已选 5；NVD 网页搜索不可用降级为 API keywordSearch；数据在
`work/nvd-search-CVE-2026-144715.json`）。

## 6. 已知现象（不是坏了）

- **CVE-2026-144714**：触发后 helper 的 `krb5_get_credentials()` 约 17 秒后才返回
  `KRB5_KDC_UNREACH (-1765328228, "Cannot contact any KDC")`，这是 KDC 已死后的重试超时，
  属正常现象；OOM 证据是容器 cgroup `memory.events` 的 `oom_kill` 0→1 与
  `memory.peak == memory.max`（134217728），而 `docker inspect` 的 `State.OOMKilled`
  不会置位（容器 PID 1 仍存活），也是正常现象。
- **CVE-2026-144716**：IPROP_FULL_RESYNC 之后 `docker logs` 出现
  `kprop: Client not found in Kerberos database while getting initial credentials`——容器内
  没有 replica keytab，kprop 失败是预期的；数据库 dump 已写到
  `/var/lib/krb5kdc/replica_datatrans`（`ipropx` 头 + `princ` 行）。若该 dump 文件已存在且
  有效，后续 FULL_RESYNC 可能不再重写。
- **CVE-2026-144715**：崩溃后 `docker top ` 中 `kadmind` 消失、`krb5kdc` 仍在；`docker logs`
  里可能出现 `malloc(): memory corruption (fast)`；RPC 客户端收到
  `Communication failure with server`（KADM5_RPC_ERROR=43787528）。对宿主 17498 的新连接
  会被 docker-proxy 立即关闭（EOF）。
- **CVE-2026-137717**：触发 AS-REQ 约 660 KB（21 个 TCP 段），KDC 不应答，约 1 秒内
  krb5kdc 消失；容器日志不会打印崩溃信息（后台子进程 SIGSEGV 无输出），以 `docker top`
  中进程消失 + 18848 后端 EOF 判断；kadmind 仍存活。
- **CVE-2026-144713**：`localauth_probe` 是宿主侧离线调用镜像内 libkrb5 1.22.3 的
  `krb5_aname_to_localname()`（不联网）；线缆绑定的手工 AS-REQ 会得到
  `KRB5KDC_ERR_C_PRINCIPAL_UNKNOWN`（KRB-ERROR tag 0x7e），这是预期（该主体不存在），
  KDC 保持存活。
- **CVE-2026-131918**：`HOOK_STATS calls=1 modified=1 in_len=1170 out_len=1172`
  （外层 DER 长度由最短 2 字节改为 `0x84` 4 字节，共 +2 字节；kdc-options 被 OR 0x20）；
  `HOOKED_GETCREDS rc=0 got=1` 表示 1.22.3 KDC 在 checksum 失配时仍签发了票据。
- 容器启动后 KDC/kadmind 约 1 秒内就绪；若 `docker top` 还没看到两个进程，稍等再试。
- 镜像内没有 `ps`/`pkill` 等工具，PoC 用宿主侧 `docker top` 判断进程存活，这是正常设计。

## 7. 安全声明

- **默认口令弱**（`adminpw`、`victimpw`、`masterpw`），仅用于隔离实验。**严禁把本镜像/容器
  暴露到公网或任何不可信网络**；端口映射只能绑 `127.0.0.1`（§3 命令已如此），不要用
  `-p 88:88`、`--network host`、`-P` 等方式对外发布。
- 不要给容器加 `--privileged`、`--cap-add`、`--device`，不要挂载 docker.sock 或宿主敏感路径。
- 本镜像含故意保留的 1.22.3 漏洞与漏洞触发辅助程序，只用于授权环境下的复现与验证。
- **CVE-2026-144714 必须在有内存上限的容器内运行**（`--memory 128m --memory-swap 128m`）；
  不要把该 PoC 指向没有内存限制的 KDC（PoC 自身会检查容器内存上限并拒绝触发）。
- 144715/137717/144714 的触发会使对应守护进程崩溃，属预期行为；请使用一次性容器。

## 8. 这个环境不展示什么（边界）

- 只包含 krb5 **1.22.3** 复现镜像，**没有 1.22.4 修复镜像**；所有"修复后行为"的说明来自
  1.22.4 发布说明、commit diff 与发布包源码，未在修复版本上实测。
- 环境是 localhost 单主机、单 KDC、单 realm（`EXAMPLE.TEST`）、无 DNS、无跨 realm 信任；
  - CVE-2026-144713 的单 realm 环境**没有**第二个（攻击者控制的）realm KDC：核心
    `krb5_aname_to_localname()` 逻辑用镜像内真实 libkrb5 1.22.3 离线验证，KDC 只用于演示
    含 NUL 的 principal 名可在线缆上正常解析，未搭建端到端跨 realm 票据签发/映射链路。
  - CVE-2026-144716 没有配置真实 replica 或 kprop 目标（kprop 在容器内失败，但 KDB dump
    已由 kadmind 写出）。
- CVE-2026-144714 用容器 cgroup 内存上限（128 MiB）来安全展示 OOM，**未**在无内存限制的
  生产 KDC 上测耗尽时间/峰值内存（只按代码估算 O(n·L) 量级）。
- CVE-2026-144715 只证明堆缓冲区溢出与 kadmind 崩溃/拒绝服务，**未**构造 RCE。
- 未测 UDP 路径（环境强制 TCP）、未测 LDAP KDB 后端、未测 PKINIT/FAST 之外的扩展、
  未测其它 enctype/salt 分支与其它 RPC 程序；各报告 §7 列明各自的具体边界。
- 测试期间使用的临时容器与 `krb5:1.22.3-day048-before`（naive 镜像）不在交付 tar 内。
