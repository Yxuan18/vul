# TP-Link Omada Software Controller 6.3.0.45 —— 漏洞复现环境（CVE-2026-126504、CVE-2026-126501、CVE-2026-126502）

本目录是 TP-Link Omada Software Controller 6.3.0.45 的漏洞复现交付：
- 种子 CVE-2026-126504：集群内部 gRPC 服务缺少认证
- 扩展候选 CVE-2026-126501：集群 gRPC 服务使用硬编码静态 AES 密钥（来自 CVE-2026-126504 的
  NVD/CVE.org 关键词扩展，见 `docs/CVE-2026-126504-nvd-candidates.md`）
- 种子 CVE-2026-126502（nightly rank 14）：集群协调服务 `ResolveCallCrossInstanceForLocalService`
  反射调用类名/方法名校验不足导致任意代码执行（CWE-470）

含单文件 PoC、抓包证据、复现报告与交付契约 `MANIFEST.json`。

## 交付物

| 内容 | 路径 |
|---|---|
| 交付契约 | `MANIFEST.json`（镜像 digest、tar 校验和、瘦身审计、CVE 条目与 nonce） |
| 复现报告 | `REPORT-CVE-2026-126504.md`、`REPORT-CVE-2026-126501.md`、`REPORT-CVE-2026-126502.md` |
| PoC（单文件、纯标准库） | `poc/cve-2026-126504.py`、`poc/cve-2026-126501.py`、`poc/cve-2026-126502.py` |
| 抓包证据 | `evidence/CVE-2026-126504.pcap`、`evidence/CVE-2026-126501.pcap`、`evidence/CVE-2026-126502.pcap`（+ `SHA256SUMS`、`MAP.tsv`） |
| 扩展候选文档 | `docs/CVE-2026-126504-nvd-candidates.md` |
| 外部镜像 tar | `/home/wsl/chat/docker_tar/omada-controller_6.3.0.45.tar`（**不在交付目录内**） |

镜像 tar 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
（sha256 `657b56dfe9a97f2b6fbf641ed8bf27a01fc16265e3964cb7c96a7625f2af512f`，736,235,520 字节）。

## 镜像

- tag：`omada-controller:6.3.0.45`
- digest：`sha256:5ddd4f1c89777f5d0a9ca122dea4d286e07ecdccc51acd52291e4f70987add53`
- role：`repro`（单容器复现镜像，非固件镜像）
- 大小：731,252,454 字节（瘦身自 1,665,305,565 字节的 fat 构建，见下「瘦身审计」）
- 内容：Ubuntu 22.04 + mongod 6.0.28（来自 mongo:6.0 的 `/usr/bin/mongod`）+ Temurin 17 JRE
  + 官方 Omada Software Controller 6.3.0.45 Linux x64 应用（`/opt/tplink/EAPController`）
- 入口：`/usr/local/bin/entrypoint.sh`（`/usr/bin/tpeap start`，然后 `tail -F startup.log`）

### 导入与启动

```bash
docker load -i /home/wsl/chat/docker_tar/omada-controller_6.3.0.45.tar
docker images        # 确认镜像名 omada-controller:6.3.0.45

docker run -d --name omada-repro \
  -p 127.0.0.1:29098:9098 -p 127.0.0.1:28088:8088 -p 127.0.0.1:28043:8043 \
  omada-controller:6.3.0.45
```

- 端口（容器内 → 宿主机示例；如用 `-P` 则每次重新分配，需 `docker port omada-repro` 现查）：
  - `9098/tcp` —— 集群内部 gRPC（明文 h2c；CVE-2026-126504 / CVE-2026-126501 / CVE-2026-126502 的攻击面），示例映射到 `29098`
  - `8088/tcp` —— HTTP（302 跳转到 8043），示例映射到 `28088`
  - `8043/tcp` —— HTTPS Web 管理界面（Omada 登录页），示例映射到 `28043`
  - 容器内另有 MongoDB（`127.0.0.1:27217`，仅容器内）与内部端口，不需对外暴露
- 就绪：容器启动后约 40–60 秒可用（`GET http://127.0.0.1:28088/actuator/linux/check` 返回 200；
  gRPC `Dispatch /api/v2/anon/info` 返回 Success）。启动中内部接口会返回 `-1611`。

### 默认凭据

- Web 管理界面（8043）首次访问需向导创建管理员账号，**无默认账号/口令**（本镜像未做初始化）。
- MongoDB（容器内 `127.0.0.1:27217`）无认证，仅容器内可达。
- 集群 gRPC 端口 9098 **无任何认证**（即本漏洞）：任何能访问该端口的人都可以调用集群内部接口。

## 一键验证

```bash
# 1) 服务就绪
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28088/actuator/linux/check   # 200

# 2) 直接跑 PoC（PoC 只用 Python 标准库）
REPRO_NONCE=manual-check-0001 python3 poc/cve-2026-126504.py --target 127.0.0.1:29098
# 末行应为: REPRO_VERDICT: PASS ...

# 3) 完整验证器（使用既有 PCAP + nonce 复核）
bash scripts/repro-verify.sh poc/cve-2026-126504.py --project . --cve CVE-2026-126504 \
  --target 127.0.0.1:29098 --nonce RV-1f92ef83913961a3865fd883
bash scripts/repro-verify.sh poc/cve-2026-126501.py --project . --cve CVE-2026-126501 \
  --target 127.0.0.1:29098 --nonce RV-abf7c32d4b7399f2b3647a02
# CVE-2026-126502（gRPC 9098 反射调用 RCE；本次复现映射到宿主 29099）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-126502.py --project . \
  --cve CVE-2026-126502 --target 127.0.0.1:29099 \
  --nonce RV-8071b0283655bec0ff88bd89 --pcap evidence/CVE-2026-126502.pcap
```

CVE-2026-126504 的 PoC 5 个步骤：对照 A（`Dispatch` 匿名路径成功）→ 对照 B（`Dispatch` 受保护路径
`-1200` 需登录）→ 未认证 `ClusterInternalApiService/Hello` → 未认证
`RestoreOperateClusterInternalApiService/updateEncryptionKeyForOtherNode` 返回明文
`{"errorCode":0,"msg":"Success."}` 并改写集群 AES 密钥 → 再次 `Hello` 的 `v2#` 响应用攻击者密钥
解密得 `sysTime`。

CVE-2026-126501 的 PoC：离线由 jar 内常量推导硬编码静态密钥（seedE → TEA → `N7RIFMH4` → SHA1PRNG
→ `18f54b22d2b624aae592394d354ef79f`）→（前置：用未认证 `updateEncryptionKeyForOtherNode` 设已知
响应密钥）→ 对照：用随机密钥加密的 `Hello` 请求被拒（`errorCode=-1`）→ 触发：用静态常量推导密钥
加密的 `Hello` 请求被接受（`errorCode=0` + `sysTime`）。

CVE-2026-126502 的 PoC：对照 A（`Dispatch` 匿名路径成功）→ 对照 B（`Dispatch` 受保护路径 `-1200`）
→ 对照 C（`ResolveStaticCall` 不存在的类名 → gRPC `grpc-status:2`）→（helper：未认证
`updateEncryptionKeyForOtherNode` 设已知响应密钥，仅用于解密响应）→ 对照 D1/D2（`java.lang.System.currentTimeMillis`
返回合法时间戳 / 不存在方法名返回 `null`）→ 触发：未认证
`ResolveCallCrossInstanceForLocalService/ResolveStaticCall` 反射调用 `com.tplink.smb.omada.common.util.W.a`
执行 `bash -c "id; echo <nonce>"`，解密响应得 `uid=0(root) gid=0(root) groups=0(root)` + nonce →
第二反射入口 `ResolveSpringBeanCall` 调 bean 方法返回 `v2#` 密文。

## 已知现象（不是坏了）

- **启动慢**：约 40–60 秒才就绪；期间 Web/actuator 可连但业务接口返回 `-1611 "Omada Controller is starting up, please wait."`。
- **内存占用高**：Java 控制器 + MongoDB，单实例约占 1 GB 以上内存；启动/运行较吃 CPU。
- **PoC 会改运行中控制器的全局集群 AES 密钥**（通过 `updateEncryptionKeyForOtherNode`，PoC 固定使用
  `00112233445566778899aabbccddeeff` ×3 的 96 hex 字符串）——这是漏洞利用的真实效果，请在一次性
  容器里执行。PoC 可重复运行（同样会把密钥设成同一值）。CVE-2026-126502 的 PoC 也用同一未认证接口设置
  已知响应密钥（仅用于解密 `ResolveStaticCall` 的 `v2#` 响应）。
- **数据落盘**：首次启动会在容器内 `/opt/tplink/EAPController/data` 生成 MongoDB 数据与日志
  （`logs/server.log`、`logs/startup.log` 等）；容器删除即丢，如需保留请挂卷。
- **抓包提示**：本机 `dumpcap` 启动后需约 2 秒稳定期，PoC 结束后也应等约 2 秒再 `stop`，否则 PCAP
  可能缺末尾的流（自动抓包一次就因此只抓到前 2 条流；`evidence/CVE-2026-126504.pcap` 是手工抓包
  得到的 160 帧/5 条流完整版本）。
- **宿主 HTTP 代理**：本机若配置了 `http_proxy`，对 `127.0.0.1` 的 curl 需加 `--noproxy '*'` 或先
  `unset` 代理变量。

## 安全声明

- 本镜像**故意**暴露无认证的集群 gRPC 端口（9098），仅用于漏洞复现；**严禁暴露到公网或不可信网络**，
  示例命令已把端口绑定到 `127.0.0.1`。
- 镜像内 Web 管理界面未初始化、MongoDB 无认证；不要将本镜像用于生产。

## 瘦身审计（slimming，见 `MANIFEST.json` 的 `image.slimming`）

- profile：`repro-rebuild`
- before_bytes：1,665,305,565（fat 构建：mongo:6.0 底座 + 全量 mongo 客户端工具 + 重复 app 层）
- after_bytes：731,252,454（**-56.1%**）
- methods：
  - `multi-stage-build` —— 换用干净的 `ubuntu:22.04` 底座，避免继承 716 MB 的 mongo:6.0 层
  - `slim-base-ubuntu2204` —— Ubuntu 22.04 基础层（78 MB）
  - `drop-mongosh-mongos-mongo-tools` —— 只保留 `/usr/bin/mongod`，去掉 mongosh(187 MB)、mongos(100 MB)、
    mongodump/mongorestore/mongoimport 等客户端工具（约 -380 MB）
  - `drop-duplicate-app-layer` —— 直接 `COPY app /opt/tplink/EAPController`，不再出现 343 MB 的中间拷贝层
  - `apt-no-install-recommends-nodoc-noman-nolocale` —— 只装运行所需库并在同层清理 apt lists/doc/man/locale
- 瘦身后重新跑了 `verify-image.sh`（`VERIFY_IMAGE: PASS`）与 `repro-verify.sh`（`REPRO_VERIFY: PASS`，
  `verified_on` = 当前 digest），再由 `slim-audit.sh` 写入 `verified_digest`。

## 边界（这个环境不展示什么）

- CVE-2026-126504 只验证了 `ClusterInternalApiService/Hello` 与
  `RestoreOperateClusterInternalApiService/updateEncryptionKeyForOtherNode` 两个未认证调用；其余
  11 个集群 gRPC 服务未逐一验证。
- CVE-2026-126502 只验证了 `ResolveCallCrossInstanceForLocalService` 的 `ResolveStaticCall`
  （反射调用 `com.tplink.smb.omada.common.util.W.a` 执行 `bash -c`）与 `ResolveSpringBeanCall`
  入口可达，未枚举其它可利用类/bean 方法；PoC 为读取 `ResolveStaticCall` 的 `v2#` 响应，借用了同端口
  未认证的 `updateEncryptionKeyForOtherNode`（CVE-2026-126504）设已知密钥（仅解密用途，非触发必要条件）。
- 未测多节点集群模式；未测硬件控制器（OC220/OC300/OC400）固件；未对修复版本 6.3.0.111 做差分验证。
- 容器环境是官方 Linux x64 软件控制器的单容器化部署（与官方安装包文件一致），不是整机/设备仿真。
- CVE-2026-126501 只验证了"用静态密钥伪造请求"方向（PoC 需借助 CVE-2026-126504 的未认证密钥重置
  接口设置已知响应密钥才能回读响应）；"解密服务间通信"方向未验证（响应走 per-install 的 `v2#` 密钥）。
- 扩展候选（`docs/CVE-2026-126504-nvd-candidates.md`）：CVE-2026-126505 / 126506 仍是队列里其它
  worker 的待处理种子（按规则跳过）；CVE-2026-126503（管理员口令哈希未加盐）未尝试（需先初始化管理员
  账号并直连容器内 MongoDB）；CVE-2026-126502 已作为 rank 14 种子由 w014 复用本目录单独复现（PASS）。
  已复现 CVE-2026-126501。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-126504 | PASS | 160 | evidence/CVE-2026-126504.pcap | poc/cve-2026-126504.py | REPORT-CVE-2026-126504.md | 未认证 gRPC:29098 Hello 与 updateEncryptionKeyForOtherNode 均执行成功；后者明文返回 {"errorCode":0,"msg":"Success."} 并设置集群 AES 密钥；随后 Hello 的 v2# 响应用攻击者密钥解密得 sysTime=1798643509645 |
| CVE-2026-126501 | PASS | 96 | evidence/CVE-2026-126501.pcap | poc/cve-2026-126501.py | REPORT-CVE-2026-126501.md | 静态常量推导的 AES 密钥 18f54b22d2b624aae592394d354ef79f 伪造的 Hello 请求被接受（errorCode=0,sysTime=1798643854282），随机密钥对照被拒（errorCode=-1） |
| CVE-2026-126502 | PASS | 256 | evidence/CVE-2026-126502.pcap | poc/cve-2026-126502.py | REPORT-CVE-2026-126502.md | 未认证 gRPC:29099 ResolveCallCrossInstanceForLocalService/ResolveStaticCall 反射执行 com.tplink.smb.omada.common.util.W.a → bash -c 'id; echo w014-RV-8071b0283655bec0ff88bd89' 返回根命令输出 uid=0(root) gid=0(root) groups=0(root) \| w014-RV-8071b0283655bec0ff88bd89；control 不存在类 gRPC 错误 / 不存在方法 null；ResolveSpringBeanCall 亦可达 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
