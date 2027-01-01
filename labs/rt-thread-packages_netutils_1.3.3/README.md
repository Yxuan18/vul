# RT-Thread-packages netutils 1.3.3 TFTP 服务器漏洞复现环境

本目录是 **RT-Thread-packages/netutils 1.3.3**（上游 `RT-Thread-packages/netutils`，tag `1.3.3`）
中 TFTP 服务端（`tftp/tftp_server.c` → `tftp_server_request_handle()`）的可一键启动 Docker 复现环境 +
证据链，用于复现 **CVE-2026-162752**（CWE-22：TFTP RRQ/WRQ 的 `filename` 未做 `..` 检查/规范化，
直接拼到配置根目录后，导致远程未认证越界读/写根目录外的文件）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、CVE 条目、证据哈希、tar 校验和、瘦身审计） |
| `REPORT-CVE-2026-162752.md` | 漏洞复现报告（结论、对照、证据、边界） |
| `poc/cve-2026-162752.py` | 单文件可独立运行的 PoC（仅标准库，真实 TFTP/UDP 报文） |
| `evidence/CVE-2026-162752.pcap` | 本次验证运行的真实抓包（42 帧） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据哈希与抓包溯源（iface/filter/nonce） |
| `docs/CVE-2026-162752-nvd-candidates.md` | 同种子扩展候选检索记录（NVD + CVE.org） |

镜像 tar **不在本目录内**，放在交付目录之外的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/`，
文件名以 `*.tar` 自发现）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`
为准（`sha256sum *.tar` 与 `stat -c%s` 对照即可）。

## 导入镜像并启动

```bash
# 1) 在外部 tar 所在目录导入（用 sha256/bytes 与 MANIFEST 核对是哪个 tar）
docker load -i *.tar
docker images | grep netutils             # 看到 netutils:1.3.3

# 2) 启动（仅绑本地回环发布端口；不需要特权）
docker run -d --name netutils-tftp-lab -p 127.0.0.1:16969:69/udp netutils:1.3.3
docker logs netutils-tftp-lab             # tftp server: root='/srv/tftproot' write=1, listening on UDP 69
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' netutils-tftp-lab)
echo "$CIP"                               # 例如 172.17.0.3
```

镜像 digest（`docker image inspect netutils:1.3.3 --format '{{.Id}}'`）：
`sha256:dd35e66758a6d6fc38a27a39f7b7128f8c2e1ffa3accbc61bb28c8fbf5301a36`。

> **重要（非直觉的坑）**：netutils TFTP 服务端对每个客户端请求都会**新建一个临时 UDP 端口**回包。
> Docker 的 `-p 16969:69/udp` 只转发 69，所以「发到发布端口」的请求能进容器，但服务端从临时端口发出
> 的响应不会被转发回宿主——客户端表现为超时。因此**请始终把 PoC 指向容器网络 IP 的 69 端口**
> （`--target $CIP`），而不是发布端口。（若在容器同网络上用另一个客户端容器，直接按容器名访问 69 亦可。）

## 默认凭据

- TFTP 协议本身**无认证**，没有账号/口令；服务端按文档 `tftp -s <root>` 语义在 UDP 69 监听并
  **默认开启写支持**（`tftp_server_write_set(server, 1)`）。
- 镜像内预置（用于演示越界读/写）：
  - `/srv/tftproot/inside.txt` —— 根目录内正常文件：`ALLOWED_INSIDE_ROOT`
  - `/srv/secret_cfg.txt` —— 根目录外敏感文件：`TOP_SECRET_ORIGINAL_VALUE_1234567890`
  - `/srv/victim.bin` —— 根目录外写目标（初始值 `OUTSIDE_VICTIM_ORIGINAL_VALUE`）

## 一键验证

```bash
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' netutils-tftp-lab)
python3 poc/cve-2026-162752.py --target "$CIP"
# 末行应为：REPRO_VERDICT: PASS ...
```

PoC 会依次：RRQ `inside.txt`（对照）→ RRQ `../secret_cfg.txt`（越界读）→ RRQ `../../etc/passwd`
（越界读）→ RRQ `../victim.bin`（写前对照）→ WRQ `../victim.bin`（越界写）→ RRQ `../victim.bin`
（读回验证）。带 `REPRO_NONCE` 环境变量运行时，nonce 会被放进每个请求包（未知选项 token）和写入载荷。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（两阶段构建：builder 装 gcc/libc6-dev 编译上游 `tftp_server.c` + `tftp_xfer.c`
  + POSIX 适配层；运行阶段只拷入 `/usr/local/bin/tftp_server`，不含编译工具链与源码树；
  `apt-get --no-install-recommends` + 同层清理 apt lists）
- 体积：before 286,278,701 B（单阶段含编译工具链）→ after 74,888,456 B（最终镜像），
  详细 `methods` 见 `MANIFEST.json` 的 `image.slimming`（由 `slim-audit.sh` 实测写入）。

## 已知现象

- 启动日志 `tftp server: root='/srv/tftproot' write=1, listening on UDP 69` + `tftp server start!`
  即就绪；服务端实际固定绑定 69/udp（1.3.3 的 `tftp_server_run()` 内硬编码
  `tftp_xfer_create("0.0.0.0", 69)`，`tftp_server_create()` 的 port 参数在该版本被忽略）。
- 服务端写文件用 `O_WRONLY | O_CREAT`（无 `O_TRUNC`，来自 `tftp_port.c` 默认实现语义），
  覆写比原文件短的内容时文件尾部会保留旧字节；因此读回校验用「以本次标记开头」而不是全等。
- 本机抓包（`dumpcap -i any`）会把同一报文在两个接口视图各记一次，证据 PCAP 42 帧 = 21 个唯一报文 ×2。
- 本机 `repro-verify.sh --capture-filter` 一体化抓包模式实测抓到 0 帧（Python 父进程拉起 dumpcap 后
  立即跑 PoC 的时序问题，同环境其它项目也记录过）；复现报告用的是手册的「手工抓包」路径：
  `capture-pcap.sh start` → 跑 PoC（同一 nonce）→ `stop` → `archive` → `repro-verify.sh --nonce`。
- TFTP 协议本身不重传 ACK 之外的任何东西；PoC 对每个 DATA 立即 ACK。

## 安全声明

- **本镜像的 TFTP 服务端无认证且写支持开启**：任何能访问 69/udp 的主机都可越界读写容器文件系统
  （示例中已预置根目录外的敏感文件与写目标）。**仅供离线复现，严禁暴露到公网或不可信网络**；
  建议只绑本地回环（如上面的 `-p 127.0.0.1:16969:69/udp`）并在用完后 `docker rm -f`。
- 容器内以 root 运行（绑定 69 端口需要；未申请任何额外特权，无 `--privileged`/`--cap-add`/`--device`）。

## 本环境不展示什么（边界）

- 这是**最小 POSIX 适配复现容器**，不是 RT-Thread 设备/固件：`tftp_server.c` / `tftp_xfer.c` 为上游
  1.3.3 原样代码，但 RT-Thread 内核 API 由最小兼容层映射到 libc，文件 IO 由按 `tftp_port.c` 默认
  `RT_WEAK` 语义实现的 hook 提供；RT-Thread DFS 文件系统、真实设备网络栈、内存约束等未体现。
- 只动态验证了 1.3.3；1.2.0/1.3.0/1.3.1/1.3.2 仅做过源码静态比对（含同一段未校验拼接），未逐个构建。
- 只覆盖 `octet` 传输模式与默认（写开启）配置；未测试写关闭、并发多客户端、`blksize` 选项等路径。
- 构建材料（Dockerfile、适配层源码）不随本交付目录保留，已由 `clean-delivery.sh` 归档到兄弟目录
  `rt-thread-packages_netutils_1.3.3_build/`；交付契约与证据以本目录 `MANIFEST.json` 为准。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162752 | PASS | 42 | evidence/CVE-2026-162752.pcap | poc/cve-2026-162752.py | REPORT-CVE-2026-162752.md | RRQ ../secret_cfg.txt returned 37 bytes containing TOP_SECRET_ORIGINAL_VALUE; RRQ ../../etc/passwd returned 839 bytes containing root:; WRQ ../victim.bin overwrote file outside root with marker containing nonce RV-c508789a7d357016f81a1e73; control RRQ inside.txt returned ALLOWED_INSIDE_ROOT |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
