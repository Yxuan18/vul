# ccsds CFDP module 1.0.8 漏洞复现环境（CVE-2026-159629）

本交付包含 ccsds CFDP module 1.0.8（Maven `eu.dariolucia.ccsds:eu.dariolucia.ccsds.cfdp`，上游仓库
`dariol83/ccsds` git tag `v1.0.8`）的漏洞复现镜像（`role=repro`）与 CVE-2026-159629 的 PoC / 证据 / 报告：

- `CVE-2026-159629` —— `FilesystemBasedFilestore.constructTarget()` 路径穿越：未认证的远端 CFDP 实体发送
  Metadata PDU（Filestore Request TLV，或 Copy File 的目的地文件名）带 `../` 文件名，即可在 filestore
  root 之外创建/覆盖/改名/删除文件与目录。**PASS**
- 详细判定见 `REPORT-CVE-2026-159629.md`，契约见 `MANIFEST.json`。

镜像里是**从上游 v1.0.8 源码未修改编译**的 `eu.dariolucia.ccsds.cfdp` 库（jar），外加一个最小 harness
`CfdpServer`（沿用上游示例 `eu.dariolucia.ccsds.examples.cfdp.CfdpRunner` 的用法：`Mib` +
`FilesystemBasedFilestore` + `UdpLayer` + `ICfdpEntity.create`），不修改任何库代码。

## 1. 导入镜像

tar 位于**交付目录之外**的外部目录：`/home/wsl/chat/docker_tar/ccsds-1.0.8.tar`
（校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：`cd6fe0464865eb55ea5246aef31914494a5c5f2f0cef3bdee244b17c525ab678`，
64022016 字节）：

```bash
sha256sum /home/wsl/chat/docker_tar/ccsds-1.0.8.tar   # 应等于 MANIFEST image.tar_sha256
docker load -i /home/wsl/chat/docker_tar/ccsds-1.0.8.tar
docker images --format '{{.Repository}}:{{.Tag}}  {{.ID}}  {{.Size}}' | grep ccsds
```

- 镜像 digest（sha256）：`sha256:cebadd133c9454e766f92f7b58e93c1de2d4b2d2ff8b481282e2c0566ddc7dae`
- 镜像标签：`ccsds:1.0.8`（本地也可能存在带组织前缀的同 ID 标签，用上面的 `docker images` 找）
- 体积：63.6MB（63600587 字节）

## 2. 镜像瘦身审计摘要

- `slimming.profile`：`repro-rebuild`
- `before_bytes`：`600012608`（未瘦身的单阶段镜像：同一构建直接跑在完整 Maven 构建镜像上）
- `after_bytes`：`63600587`（最终镜像；`verified_digest` 等于当前镜像 digest）
- `methods`：`multi-stage-maven-build`、`jlink-minimal-jre`、`alpine-runtime`、
  `drop-test-scope-and-source-jars`

## 3. 启动容器

```bash
docker run -itdP --name ccsds-repro ccsds:1.0.8
docker port ccsds-repro        # 例：34555/udp -> 0.0.0.0:32770
```

- `-P` 每次重建都会分配**新的随机宿主端口**，必须 `docker port` 现查；容器只发布 UDP（`EXPOSE 34555/udp`）。
- 不需要任何特权（无 `--privileged` / `--cap-add` / `--device` / `--network host`），容器以 uid 1000
  （用户 `cfdp`）运行，只读的库 jar + 可写的 `/opt/cfdp`。
- MIB 把远端 entity 2 的地址配置为 `udp:172.17.0.1:23002`（docker **默认 bridge** 网关 + 宿主机 UDP
  23002），用于把 Finished PDU（含 Filestore Response TLV）回发给宿主上的 PoC。

## 4. 一键验证（PoC）

```bash
HP=$(docker port ccsds-repro 34555/udp | sed -E 's/.*:([0-9]+)$/\1/' | head -1)
python3 poc/cve-2026-159629.py --target 127.0.0.1:$HP --container ccsds-repro
# 期望：8 行 [PASS]，末行 REPRO_VERDICT: PASS ...（约 1.5 秒）
```

PoC 做 2 个对照 + 6 个触发（详见脚本头部注释）：对照为 root 内 CREATE 成功、不带 `../` 的 DELETE 返回
`FILE_DOES_NOT_EXIST`；触发为 `../` 路径的 CREATE / RENAME / Copy File 写入 / Copy File 覆盖 / DELETE /
CREATE_DIRECTORY，全部落在 `/opt/cfdp/`（filestore root 之外）并有协议回包（Finished PDU 的 Filestore
Response TLV）与容器文件系统（`docker exec` 核对）双重确认。

依赖：宿主机 `python3` 与 `docker` CLI（`--container` 默认 `ccsds-repro`）；宿主机 UDP 23002 空闲。
若 23002 被占用，可 `--reply-port` 改端口（但需 MIB 一致，镜像默认 23002）。

带抓包与 nonce 绑定的严格验证（与交付证据一致）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159629.py \
    --target 127.0.0.1:$HP --cve CVE-2026-159629 \
    --capture-filter "udp port $HP or udp port 23002" \
    --update-manifest --project .
```

结束后：`docker rm -f ccsds-repro`。

## 5. 镜像内容与关键文件

- `/opt/cfdp/jre` —— jlink 生成的最小 JRE 17（52MB；模块 java.base/java.logging/java.xml/java.desktop/java.naming/jdk.unsupported）
- `/opt/cfdp/lib` —— `eu.dariolucia.ccsds.cfdp-1.0.8.jar`、`eu.dariolucia.ccsds.tmtc-1.0.8.jar`
  与 JAXB runtime 依赖（runtime scope）
- `/opt/cfdp/classes/CfdpServer.class` —— 最小 CFDP 实体 harness（标准库用法，监听 UDP 34555）
- `/opt/cfdp/mib.xml` —— 本地 entity 1、远端 entity 2（UDP `172.17.0.1:23002`）
- `/opt/cfdp/filestore/` —— `FilesystemBasedFilestore` 的 root（越界目标）
- `/opt/cfdp/sentinel_secret.txt` —— 放在 root **之外** 的哨兵文件（RENAME/DELETE 触发目标；PoC 每次
  运行前会自动确保它存在，便于重复运行）

## 6. 默认凭据

- **无**。CFDP Class 1/2 事务本身没有认证或口令；任何能访问 UDP 34555 的对端，只要 PDU 的 destination
  entity id 为 1（且在 MIB 中登记为 remote entity 2 的源 entity id），实体就会为未知事务创建
  IncomingCfdpTransaction 并执行 Metadata PDU 里的 Filestore Request。容器内也没有登录口令。

## 7. 已知现象

- `docker logs ccsds-repro` 输出很啰嗦（每个 PDU 都会打印 INFO 与 INDICATION），正常。
- PCAP 中回包帧可能重复（`any` 接口同时看到收发两份），不影响判定。
- MIB 中远端地址写死 `172.17.0.1:23002`，请使用 docker **默认 bridge**（`docker run -itdP`）；
  若用自定义网络，回包送不到 PoC，协议层断言会失败（攻击 PDU 仍会被处理）。
- 实体在未监听远端 UDP 端口时发送失败会打印 `PortUnreachableException` 堆栈（仅日志噪声）。
- 只有 UDP 34555 被暴露；无 HTTP/TCP 端口。

## 8. 安全声明

- 该 CFDP 实体**无认证**，且漏洞允许在容器内（uid 1000 可写的 `/opt/cfdp` 下）任意增删改文件。
- 严禁把映射端口暴露到公网或不可信网络；仅在隔离的实验环境使用，用完 `docker rm -f ccsds-repro`。

## 9. 边界（这个环境不展示什么）

- 只在 v1.0.8 上实测；公告称 0.4.0–1.0.8 受影响，但未逐个版本验证；修复 commit
  （`e88167191707724b2a59c9fdf41d12734d2a1324`，增加 `checkBeneath()`）未在镜像中构建对照。
- 只演示了 root 外的创建 / 覆盖 / 改名 / 删除文件 / 建目录；`getFile()` 等读路径同样经过
  `constructTarget()`，但未通过 CFDP 网络路径验证任意文件读取。
- Windows 路径分隔符 `..\` 未测（Linux 下不是分隔符）。
- harness 是库的最小标准用法，不是完整任务 CFDP 系统（无硬件 UT 层、代理/存储转发等配置）；
  漏洞所在是库代码本身，与 harness 无关。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159629 | PASS | 28 | evidence/CVE-2026-159629.pcap | poc/cve-2026-159629.py | REPORT-CVE-2026-159629.md | ccsds CFDP 1.0.8 unauthenticated CFDP PDUs escaped filestore root /opt/cfdp/filestore: CREATE '../RV-c821cb0c627cc036574d74de_escaped.txt' SUCCESSFUL -> /opt/cfdp/RV-c821cb0c627cc036574d74de_escaped.txt created; RENAME '../sentinel_secret.txt'->'../RV-c821cb0c627cc036574d74de_renamed.txt' SUCCESSFUL; Copy File dst '../RV-c821cb0c627cc036574d74de_written.txt' wrote attacker payload at /opt/cfdp/RV-c821cb0c627cc036574d74de_written.txt and overwrote outside file; DELETE '../RV-c821cb0c627cc036574d74de_renamed.txt' SUCCESSFUL; CREATE_DIRECTORY '../RV-c821cb0c627cc036574d74de_escdir' SUCCESSFUL; controls: CREATE in-root SUCCESSFUL, DELETE 'sentinel_secret.txt' FILE_DOES_NOT_EXIST; nonce=RV-c821cb0c627cc036574d74de |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
