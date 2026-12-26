# AllData (alldatacenter/alldata) 0.7.1 —— 漏洞复现交付（CVE-2026-159270 及扩展候选）

最小复现镜像（`role=repro`）：基于上游 tag `alldata-release-0.7.1` 的源码编译的 **AllData `service-data-dts`**
（data-dts 调度中心 / 内嵌 flinkx-executor，端口 9536 / 9537，Spring Boot 2.3.5 + JDK8 + MariaDB 10.11）。
镜像内 `/app/config/application.yml` 为合并自上游 config-server 的本地配置（关闭 Eureka/Config 发现，
数据库指向容器内 `127.0.0.1:3306/alldata`），`/app/init/job_tables.sql` 为上游
`database/alldata-standalone.sql` 中 `job_*` 12 张表的建表与种子数据。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159270 | PASS | 134 | evidence/CVE-2026-159270.pcap | poc/cve-2026-159270.py | REPORT-CVE-2026-159270.md | 未认证 /job/add(GLUE_SHELL, glueSource)+/job/start 触发作业执行器 bash 运行脚本，jobId=8 的任务日志含 ALLDATA-RCE-PROOF-RV-11f2e20b16cbcec5ee0db046 与 uid=0(root)/Linux 输出 |
| CVE-2026-159274 | PASS | 79 | evidence/CVE-2026-159274.pcap | poc/cve-2026-159274.py | REPORT-CVE-2026-159274.md | 未认证 /metadata/getColumnsByQuerySql(querySql) 与 /metadata/getColumns(tableName) 存在 SQL 注入：注入 SLEEP(3) 后响应耗时 3.01s/3.18s（对照 0.03s/0.10s），数据源 id=8 |
| CVE-2026-111613 | PASS | 331 | evidence/CVE-2026-111613.pcap | poc/cve-2026-111613.py | REPORT-CVE-2026-111613.md | 未认证 /jobJdbcDatasource/test 的 jdbcUrl/jdbcDriverClass 可控：攻击者 MySQL 服务器以 LOCAL INFILE 回传 data-dts 主机 /app/config/application.yml(3433B, 含 datasource.aes.key) 与 /etc/passwd(886B) |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 漏洞条目

| CVE | 简述 | 报告 |
|---|---|---|
| CVE-2026-159270（种子） | 未认证 `/job/add`（`glueType=GLUE_SHELL` + `glueSource` 任意脚本）+ `/job/start` 触发执行器 `bash` 执行 → RCE | `REPORT-CVE-2026-159270.md` |
| CVE-2026-159274（扩展候选） | 未认证 `/metadata/getColumnsByQuerySql`（`querySql`）与 `/metadata/getColumns`（`tableName`）SQL 注入 | `REPORT-CVE-2026-159274.md` |
| CVE-2026-111613（扩展候选） | 未认证 `/jobJdbcDatasource/test`（`jdbcUrl`/`jdbcDriverClass`）→ 恶意 MySQL 服务器 `LOCAL INFILE` 任意文件读取 | `REPORT-CVE-2026-111613.md` |

扩展检索记录：`docs/CVE-2026-159270-nvd-candidates.md`（通道 `api+cveorg`，关键词 `alldata`，
命中 13，候选 12，已选 2，均已复现 PASS）。

## 镜像与 tar

- 镜像：`alldata:0.7.1`（digest `sha256:08a407e052364a8ccc48a25fb7b1e66bb00e2c297d4a9c428e89cede148174fd`，
  531,227,042 字节）
- 外部 tar：位于交付目录之外的 `/home/wsl/chat/docker_tar/`（`*.tar` 自发现；sha256 / 字节数以
  `MANIFEST.json` 的 `tar_sha256`（`7b89d31a…`）/ `tar_bytes`（534,980,608）为准）
- 导入与启动：

```bash
sha256sum /home/wsl/chat/docker_tar/*alldata*.tar
docker load -i /home/wsl/chat/docker_tar/*alldata*.tar
docker images | grep alldata                 # alldata:0.7.1

# 启动（-P 随机宿主端口；readme 示例不含内部前缀）
docker run -itdP --name alldata071-repro alldata:0.7.1
docker port alldata071-repro                 # 9536/tcp -> 宿主端口（9537 为内嵌执行器 xxl-rpc，仅容器内使用）
curl -s --noproxy '*' "http://127.0.0.1:<宿主端口>/job/list"   # 启动约 10-15s 后应返回 {"code":200,...}
docker rm -f alldata071-repro
```

容器内 `/start.sh` 会初始化 MariaDB（`/var/lib/mysql`）、导入 `job_*` 表并启动
`java -jar /app/app.jar --spring.profiles.active=dev --spring.config.additional-location=file:/app/config/`。
**安全提示**：该镜像为漏洞复现用途，包含无认证的代码执行/SQL 注入/JDBC 注入接口，`-P` 默认发布到所有接口，
严禁暴露到公网或不可信网络；实验后请 `docker rm -f`。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：`1377909976`（单阶段厚镜像：JDK8 + Maven + 完整源码树 + ~/.m2 依赖缓存 + 完整 `mariadb-server`）
- after_bytes：`531227042`（多阶段：`debian:bookworm-slim` 运行时底座 + 仅解包 Temurin JRE8 deb +
  `mariadb-server-core`/`mariadb-client-core` + 仅 244MB fat jar + 配置/初始化脚本；
  `--no-install-recommends`、同层清理 apt lists/doc/man/locale）
- methods：`multi-stage-build`、`slim-debian-bookworm-base`、`extract-jre-deb-only`、
  `drop-jdk-maven-source-m2`、`mariadb-server-core-and-client-core`、
  `apt-no-install-recommends-same-layer-clean`、`drop-doc-man-locale`
- 瘦身后在最终镜像（同一 digest）上重跑了全部 3 条 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 证据与复跑

```bash
# 种子
bash $KIT/scripts/repro-verify.sh poc/cve-2026-159270.py --target http://127.0.0.1:<宿主端口> \
    --cve CVE-2026-159270 --capture-port <宿主端口> --update-manifest --project .
# 候选 1（SQL 注入）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-159274.py --target http://127.0.0.1:<宿主端口> \
    --cve CVE-2026-159274 --capture-port <宿主端口> --update-manifest --project .
# 候选 2（JDBC 注入 / LOCAL INFILE，需要宿主 38471/38472 端口与容器经 172.17.0.1 回连）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-111613.py --target http://127.0.0.1:<宿主端口> \
    --cve CVE-2026-111613 \
    --capture-filter "tcp port <宿主端口> or tcp port 38471 or tcp port 38472" \
    --update-manifest --project .
```

`evidence/SHA256SUMS` 与 `evidence/MAP.tsv` 记录每条 PCAP 的 sha256/帧数/抓包参数/nonce；
`MANIFEST.json` 是交付契约（verdict、nonce、pcap 校验、镜像 digest、瘦身审计、tar 哈希）。
