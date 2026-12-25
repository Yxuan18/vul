# NASA F Prime 4.4.2 漏洞复现环境 —— CVE-2026-158339

本目录是 **CVE-2026-158339**（NASA F Prime 4.3.0–4.4.2，`Svc::Ccsds::CfdpManager` CFDP 接收路径
**CWE-22 路径遍历**：Metadata PDU 的 destination filename 可含 `../` 或绝对路径，在飞控软件进程可写范围内
创建或覆盖任意文件；CVSS 3.1 9.1 CRITICAL）的可复现 Docker 环境与证据交付。
详细结论、证据、边界见 `REPORT-CVE-2026-158339.md`。

镜像里是一个真实的 F´（fprime v4.4.2）部署 `CfdpDemo`：`Drv::TcpServer`（TCP 上行 50000）→
`Svc::ComStub` → `Svc::Ccsds::SpacePacketDeframer` → `Svc::FprimeRouter` →
`Svc::Ccsds::Cfdp::CfdpManager`（v4.4.2 原始 C++ 组件，未做任何改动）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158339 | PASS | 137 | evidence/CVE-2026-158339.pcap | poc/cve-2026-158339.py | REPORT-CVE-2026-158339.md | F Prime 4.4.2 CfdpManager class-1 CFDP RX created files outside the intended receive dir rx/ via the Metadata PDU destination filename: '../escaped_rel_RV-14148546b34c07db1681b499.txt' -> share/escaped_rel_RV-14148546b34c07db1681b499.txt, '/share/escaped_abs_RV-14148546b34c07db1681b499.txt' -> share/escaped_abs_RV-14148546b34c07db1681b499.txt, and overwrote pre-existing share/victim_RV-14148546b34c07db1681b499.txt with attacker content; control name rx_legend_RV-14148546b34c07db1681b499.txt stayed in rx/; downlink reaction events carry the traversal names |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定）
- `REPORT-CVE-2026-158339.md` —— 复现报告（结论：**PASS**）
- `poc/cve-2026-158339.py` —— PoC（真实 CFDP PDU 发送器；末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-158339.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 抓包证据与校验
- `docs/CVE-2026-158339-nvd-candidates.md` —— 单跳扩展检索（NVD + CVE.org）候选文档（本次 0 条入选）
- `fprime-cfdp-4.4.2.tar` —— 导出镜像（`MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为校验和）

构建材料（Dockerfile、F´ 部署工程、fprime v4.4.2 源码 tarball、扩展检索 JSON）在归档目录
`../fprime_4.4.2_build/`（由 `clean-delivery.sh` 移出，未删除）：
`../fprime_4.4.2_build/docker/`（`Dockerfile`、`entrypoint.sh`、`project/`、`fprime-v4.4.2.tar.gz`）、
`../fprime_4.4.2_build/work/`。

## 导入与校验

```bash
# 镜像 tar（校验和以 MANIFEST.json 的 image.tar_sha256 为准）
sha256sum fprime-cfdp-4.4.2.tar              # = 4c22015f...446052c，84481024 字节
docker load -i fprime-cfdp-4.4.2.tar
docker image inspect --format '{{.Id}}' fprime-cfdp:4.4.2    # = MANIFEST.json image.digest
```

## 一键启动

```bash
SHARE=/tmp/fprime_share
mkdir -p "$SHARE/rx"          # 预期接收目录（先由宿主建好，便于清理）
docker run -d --name fprime-repro -p 50000:50000 -v "$SHARE":/share fprime-cfdp:4.4.2
docker logs fprime-repro | tail -3     # "Listening for single client at 0.0.0.0:50000"
```

- 容器 `/share/rx` 是飞行软件的 cwd（预期 CFDP 接收目录）；`/share` 是宿主 `$SHARE` 的绑定挂载。
- 上行端口 50000/tcp 是 `Drv::TcpServer`（CFDP 的 FW_PACKET_FILE 空间包通道）。
- 若想用随机宿主端口：`docker run -d --name fprime-repro -P -v "$SHARE":/share fprime-cfdp:4.4.2`，
  再用 `docker port fprime-repro` 查端口。

## 一键验证（漏洞复现）

```bash
# 不抓包，直接看 PoC 判定（末行应为 REPRO_VERDICT: PASS ...）
CFDP_SHARE_DIR="$SHARE" python3 poc/cve-2026-158339.py --target 127.0.0.1:50000

# 带抓包 + nonce 绑定 + 回写 MANIFEST（需要 vul kit 的 repro-verify.sh）
CFDP_SHARE_DIR="$SHARE" bash <kit>/scripts/repro-verify.sh poc/cve-2026-158339.py \
    --target 127.0.0.1:50000 --cve CVE-2026-158339 \
    --capture-port 50000 --project . --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

PoC 做的事：向 FSW 的 TCP 上行发送 4 个 CFDP Class 1 接收事务（每个事务 = Metadata PDU + File Data PDU +
EOF PDU，封装在 CCSDS Space Packet 的数据字段里，前 2 字节 `0x00 0x03` 是 `FW_PACKET_FILE` 描述符）：

| 事务 | Metadata PDU 的 destination filename | 预期（实测） |
|---|---|---|
| 对照 | `rx_legend_<tag>.txt` | 只落在 `<share>/rx/`（预期接收目录） |
| 触发 1 | `../escaped_rel_<tag>.txt` | `<share>/escaped_rel_<tag>.txt`（`rx/` 之外） |
| 触发 2 | `/share/escaped_abs_<tag>.txt` | `<share>/escaped_abs_<tag>.txt`（绝对路径，`rx/` 之外） |
| 触发 3 | `/share/victim_<tag>.txt` | 覆盖宿主已有的受害者文件内容 |

PoC 在宿主侧检查这些文件（内容 = `FPRIME-CFDP-PWN:<kind>:<tag>`，其中 `<tag>` 即 `REPRO_NONCE`），
并在 FSW 下行字节流里核对自己发出的 `RxFileTransferCompleted` 事件携带了 `../` / 绝对路径目标名。

环境变量：`CFDP_SHARE_DIR`（宿主共享目录，默认 `/tmp/fprime_share`）、`CFDP_CONTAINER_SHARE`（容器侧挂载点，
默认 `/share`）、`REPRO_NONCE`（由 repro-verify.sh 注入，写进 File Data PDU 载荷，用于 PCAP 绑定）。

## 默认凭据与配置

- 无需任何凭据：CFDP Class 1 接收（无确认模式）由上行 PDU 直接触发；PoC 只需要知道 FSW 的本地 CFDP
  entity id（v4.4.2 默认 `LocalEid = 42`，见 `Svc/Ccsds/CfdpManager/Parameters.fppi`）。
- CFDP 参数均为 v4.4.2 默认值（`tmp_dir=/tmp`、`move_dir=""`、`MaxFilePathSize=200` 等）。
- FSW 进程以容器 root 运行，故可写 `/share` 下任意路径；真实部署中限制为飞控进程用户权限。
- fprime 源码：v4.4.2 tag tarball（sha256 `190e9a3f1783bdeb96ed1f04625cdd3fe64b5d1db71bbc2092fc1dbfb71ff732`）。

## 安全声明

- 这是**漏洞复现靶机**，不是生产系统；镜像内的 FSW 会把上行 CFDP Metadata PDU 的文件名当作本地路径直接
  落盘，无任何路径限制。
- 运行容器时请只绑定端口到本机回环（例如 `-p 127.0.0.1:50000:50000`），**严禁暴露到公网或不可信网络**。
- 该镜像不申请 `--privileged` / `--cap-add` / `--device` / `--network host`，仅使用普通 TCP 端口与一个
  宿主绑定挂载目录；实验结束后请 `docker rm -f fprime-repro`。

## 已知现象 / 边界

- FSW 启动日志会有 `PrmDb` 的 `PrmFileReadError` / `PrmIdNotFound` 警告（无 `PrmDb.dat`，参数使用编译期默认值），
  以及 `insufficient permissions to create a task with priority` 提示（容器内无 `CAP_SYS_NICE`，任务以默认
  优先级运行）——均不影响 CFDP 接收功能。
- 客户端断开时 FSW 日志出现 `ReceiveTask failed to recv from port with status -8`（对端关闭，属正常）。
- `CdhCore.version` 事件显示 `v4.3.0`：这是 fprime 仓库 `default/config/VersionCfg.fpp` 内写死的常量，
  实际源码是 **v4.4.2 tag**。
- 仅动态验证了 CFDP **Class 1** 接收路径（`TransactionRx.cpp:368` 直接 `open`）；Class 2 接收路径的
  `Os::FileSystem::moveFile`（`TransactionRx.cpp:1098` 附近）只做代码级确认，未动态触发。
- 上行用的是 `ComCcsds.SpacePacket` 元件集（空间包直收），未经过 CCSDS TC 传输帧层（`TcDeframer`/CRC16）。
- 截至复现时（2026-12-23）fprime 最新 tag 仍是 `v4.4.2`，上游暂无修复版本，因此交付不含修复版对照实例。
- 单跳扩展检索（NVD + CVE.org，关键词 `fprime`）命中 19 条候选，筛选后 0 条入选（expand 0 selected），
  详见 `docs/CVE-2026-158339-nvd-candidates.md`。
