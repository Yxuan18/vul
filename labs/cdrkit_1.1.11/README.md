# cdrkit 1.1.11 漏洞复现环境（icedax CDDBP DTITLE 堆缓冲区溢出）

本交付包含 cdrkit 1.1.11 `icedax` 的漏洞复现镜像（`role=repro`）与两条 CVE 的 PoC/证据/报告：

- `CVE-2026-158269` —— `process_cddb_titles()` 对带 ` / ` 分隔符的续行 DTITLE 右半段做无界
  `strcat`，越过 `global.disctitle` 堆块写入攻击者数据。**PASS**
- `CVE-2026-158268` —— 同一函数对 `global.creator` 的 `realloc(strlen+clen-1)` 少分配 2 字节，
  不带 ` / ` 分隔符的续行 DTITLE 行触发堆块越界写。**PASS**（NVD/CVE.org 关键词扩展发现，
  种子 `CVE-2026-158269`，候选文档 `docs/CVE-2026-158269-nvd-candidates.md`）

镜像里是**未修改的 Debian bookworm `icedax` 包 9:1.1.11-3.4**；漏洞路径为 `icedax/toc.c` 的
`request_titles()` → `process_cddb_titles()`（CDDBP 明文 TCP 客户端）。容器内没有物理光驱，
用 `LD_PRELOAD=/usr/local/lib/libfakecd.so` 模拟 Linux cooked CDROM ioctl 提供模拟 CD 的 TOC，
CDDBP 流量走真实 TCP。

## 1. 导入镜像

```bash
docker load -i cdrkit-1.1.11.tar
docker images --format '{{.Repository}}:{{.Tag}}  {{.ID}}' | grep cdrkit
```

镜像 digest（sha256）与 tar 校验和（`tar_sha256` / `tar_bytes`）以 `MANIFEST.json` 的
`image.digest`、`image.tar_sha256`、`image.tar_bytes` 为准（本目录不保留 `.tar.sha256` 伴生文件）：

- `cdrkit-1.1.11.tar`：sha256 `dd4a732e35b3d84eb77d564e0c8f05e86e4c5632b5b191f11c1ab8221f2a1798`，387113984 字节
- 镜像 digest：`sha256:2a6fbadae4ab603c76e1512244eeab4d90c31b5f5c5644bd5dc7eba8c2e35bd9`

本地镜像同时带 `cdrkit:1.1.11` 与 `<image_prefix>/cdrkit:1.1.11` 两个标签（同一镜像 ID；
`image_prefix` 见插件配置）。

## 2. 启动容器

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '(^|/)cdrkit:1\.1\.11$' | head -1)
docker run -d --name cdrkit-repro "$IMG"
```

- 容器只运行 `sleep infinity` 常驻；**不需要端口映射、不需要任何特权**
  （无 `--privileged` / `--cap-add` / `--device` / `--network host`）。
- 镜像内无监听端口（`EXPOSE 8880` 只是文档性说明）；`docker port` 不会映射任何端口。
- 复现时由 PoC 在**宿主机**启动 mock CDDBP 服务器（TCP `0.0.0.0:8880`），容器内 `icedax`
  通过容器网关 IP（`docker inspect` 可查，默认 bridge 下通常为 `172.17.0.1`）连接它。
  PoC 自动读取容器网关地址，不需要手工指定。

## 3. 一键验证（PoC）

```bash
python3 poc/cve-2026-158269.py --target cdrkit-repro    # 末行 REPRO_VERDICT: PASS ...
python3 poc/cve-2026-158268.py --target cdrkit-repro    # 末行 REPRO_VERDICT: PASS ...
```

PoC 会通过 `docker exec` 在容器内运行未修改的 `/usr/bin/icedax`（`-J -H -L 1 -I cooked_ioctl
-D /dev/null`），做对照（短 DTITLE，rc=0，打印 `CDDBP titles: resolved`）与触发（长 DTITLE，
rc=134 SIGABRT，glibc 堆检查报错），并用 gdb 取崩溃回溯。全过程约 2–4 秒。

带抓包与 nonce 绑定的严格验证（需要本机 `dumpcap`/`tshark`，见 `preflight.sh --profile repro`）：

```bash
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-158269.py \
    --target cdrkit-repro --cve CVE-2026-158269 --capture-port 8880 --update-manifest
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-158268.py \
    --target cdrkit-repro --cve CVE-2026-158268 --capture-port 8880 --update-manifest
```

结束后清理：`docker rm -f cdrkit-repro`。

> 若 8880 端口被占用，PoC 会以 UNVERIFIED 失败；请先释放该端口（`--capture-port` 与 PoC 的
> `--port` 需一致）。

## 4. 镜像内容与关键文件

- `/usr/bin/icedax` —— Debian `icedax 9:1.1.11-3.4`（sha256
  `b3e77f9a71279d107914e6d76ea17f84e3d49272d9dd00e38f51698fcdabc5c8`）
- `/usr/local/lib/libfakecd.so`、`/opt/cdrkit/fake_cd.c` —— 仅模拟 cooked CDROM ioctl 的
  `LD_PRELOAD` shim（`CDROMREADTOCHDR`/`CDROMREADTOCENTRY`/`CDROMSUBCHNL`/`CDROM_GET_MCN`），
  让无光驱容器能走到 icedax 的 CDDBP 取标题流程
- `/opt/cdrkit/mock_cddbp.py` —— 独立版 mock CDDBP 服务器（与 PoC 内嵌逻辑相同，便于手工调试）
- `MALLOC_CHECK_=3` 为镜像默认环境变量（glibc 堆检查）

手工调试示例（宿主机先起 mock CDDBP，再在容器里跑 icedax）：

```bash
# 1) 把镜像里的 mock 服务器脚本拷到宿主机并启动（--mode control 或 trigger）
docker cp cdrkit-repro:/opt/cdrkit/mock_cddbp.py ./mock_cddbp.py
python3 ./mock_cddbp.py --host 0.0.0.0 --port 8880 --mode control --nonce manual

# 2) 另开终端：容器里的 icedax 连接宿主机网关（地址用 docker inspect 查，默认 bridge 通常为 172.17.0.1）
docker exec -e CDDBP_SERVER=172.17.0.1 -e CDDBP_PORT=8880 -e CDDA_DEVICE=/dev/null \
  -e LD_PRELOAD=/usr/local/lib/libfakecd.so cdrkit-repro \
  icedax -J -H -L 1 -I cooked_ioctl -D /dev/null
```

（`CDDBP_SERVER/CDDBP_PORT` 也可用 `-cddbp-server`/`-cddbp-port` 或 `/etc/services` 默认值。）

## 5. 已知现象（不影响结论）

- 启动时 stderr 会打印若干 `Inappropriate ioctl for device` 与
  `EnableCdda_cooked (CDIOCSETCDDA) is not available...`：这是模拟光驱不实现
  `CDROMREADSUBCHANNEL`/`CDIOCSETCDDA`（Linux 无此 ioctl）所致，icedax 继续执行，最终正常返回。
- 对照运行时可能出现 `Driver and/or firmware bug detected! Drive cannot play the very last
  sector (19999)!`，属 icedax 对模拟 TOC 的提示，rc 仍为 0。
- 模拟 TOC 固定为 2 条音频轨（轨 1 LBA 0–9999、轨 2 LBA 10000–19999、lead-out 20000）；
  CDDB discid 恒为 `0x0b010a02`。
- 触发运行在 `process_cddb_titles()` 中 SIGABRT（rc=134），stderr 出现
  `realloc(): invalid next size`（158269）或 `malloc(): invalid next size (unsorted)`（158268）。

## 6. 安全声明

- 镜像仅用于本地隔离实验环境内的漏洞复现；容器内无凭据、无服务监听。**不要在公网/不可信网络
  或生产主机上运行**；PoC 会临时在宿主机 `0.0.0.0:8880` 起一个明文 mock CDDBP 服务器，用完即停。
- mock CDDBP 是明文协议（CDDBP 本身就是明文），PoC 输出的日志可能包含 nonce，但不含任何真实
  凭据。
- 本环境不改宿主机网络/代理/iptables，不注册 binfmt，不使用特权容器。

## 7. 这个环境不证明什么（边界）

- 只验证了 Debian bookworm 的 `9:1.1.11-3.4` 二进制（源码与上游 1.1.11 `orig.tar.gz` 的
  `icedax/toc.c` 一致，Debian 补丁不涉及该函数）；其他发行版/编译器/glibc 版本的触发临界
  长度可能不同（CVE-2026-158268 依赖堆布局，PoC 固定为 首行 40 + 续行 200 × 25）。
- 用 `LD_PRELOAD` 模拟光驱 ioctl，未测试真实光驱的 generic SCSI 路径；未测 `-L 0` 交互选择、
  未测 CDDB 表单写盘（`-H` 关闭），未测 IPv6。
- 未使用 ASAN：崩溃证据来自 glibc 堆一致性检查 + gdb 回溯；未证明可利用的代码执行
  （仅堆破坏/崩溃与攻击者数据越界写）。
- 详见 `REPORT-CVE-2026-158269.md`、`REPORT-CVE-2026-158268.md` 的 §7。

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158269 | PASS | 182 | evidence/CVE-2026-158269.pcap | poc/cve-2026-158269.py | REPORT-CVE-2026-158269.md | Debian icedax 1.1.11 (9:1.1.11-3.4) 处理 mock CDDBP 服务器多条超长 DTITLE 行时，process_cddb_titles() 无界 strcat 越过 global.disctitle 堆块触发堆破坏：trigger icedax rc=134 (realloc(): invalid next size)，gdb 栈 process_cddb_titles<-request_titles<-FixupTOC；对照短 DTITLE rc=0 且 'CDDBP titles: resolved'、Album title 'Short Artist'（nonce=RV-6d222b497e8b5ac24890232f） |
| CVE-2026-158268 | PASS | 122 | evidence/CVE-2026-158268.pcap | poc/cve-2026-158268.py | REPORT-CVE-2026-158268.md | Debian icedax 1.1.11 (9:1.1.11-3.4) 处理 mock CDDBP 服务器连续无分隔符 DTITLE 续行时，process_cddb_titles() 对 global.creator realloc(strlen+clen-1) 少分配 2 字节，strcat 越界写坏相邻堆块：trigger icedax rc=134 (malloc(): invalid next size)，gdb 栈 realloc<-process_cddb_titles<-request_titles<-FixupTOC；对照短 DTITLE rc=0 且 'CDDBP titles: resolved'、Album title 'Short Artist'（nonce=RV-d76fc74d8574f5f0c4687113） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
