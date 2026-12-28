# NASA Trick 25.2.0 —— Monte Carlo slave 缺失认证漏洞复现环境

CVE-2026-160177（NASA Trick 25.2.0 `Trick::MonteCarlo::execute_as_slave()` 缺失认证）的可重跑复现环境。
镜像内是源码编译的真实 Trick 25.2.0 Monte Carlo slave（未打补丁，漏洞版）与合入上游修复提交
`67b1f06ccd80829e08bb9c137cc785ec55818574` 的补丁版 slave（对照），由最小 fake master 完成 slave 注册。

- 镜像：`trick:25.2.0_w020`
- 镜像 digest：`sha256:339e97d1514ee39bc15809e2c162564e472397ad037d6b1731cbff80635da1bb`
- 漏洞报告：`REPORT-CVE-2026-160177.md`
- 逐条结论与证据路径：`MANIFEST.json` 与下方「复现状态」区块

## 1. 交付物与外部 tar 的获取/导入

交付目录里不放镜像 tar。镜像 tar 放在交付目录之外的外部目录（本交付人为 `/home/wsl/chat/docker_tar/`），
文件名以 `*.tar` 自发现，校验值以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

```bash
# 外部 tar 目录（交付人放置位置；可按实际路径替换）
TAR_DIR=/home/wsl/chat/docker_tar
ls -la "$TAR_DIR"/*.tar
python3 - <<'PY'
import json
m = json.load(open("MANIFEST.json"))
print("expected sha256:", m["image"]["tar_sha256"])
print("expected bytes :", m["image"]["tar_bytes"])
PY
sha256sum "$TAR_DIR"/*.tar          # 与 MANIFEST.json 的 image.tar_sha256 逐字比对
stat -c '%s' "$TAR_DIR"/*.tar       # 与 MANIFEST.json 的 image.tar_bytes 比对
docker load -i "$TAR_DIR"/*.tar
docker image inspect trick:25.2.0_w020 --format '{{.Id}} {{.Size}}'
# 期望 Id: sha256:339e97d1514ee39bc15809e2c162564e472397ad037d6b1731cbff80635da1bb（与 MANIFEST image.digest 一致）
```

## 2. 镜像瘦身审计摘要（MANIFEST `image.slimming`）

| 项 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | 2056308477（朴素未裁剪的单镜像基线：保留 Dockerfile 的 builder 阶段全部工具链/源码树/中间产物，另加最终运行层；该基线镜像仅本机测量用，不随交付） |
| after_bytes | 150154917（最终交付镜像，`docker image inspect` 实测） |
| 缩小 | 约 92.7% |
| methods | multi-stage-build, no-install-recommends, apt-lists-cleanup-same-layer, only-copy-runtime-sim-artifacts, drop-build-toolchain-and-source-tree, dockerignore-source-tarball-and-logs |
| verified_digest | `sha256:339e97d1514ee39bc15809e2c162564e472397ad037d6b1731cbff80635da1bb` |

说明：最终镜像只在 `ubuntu:22.04` 上装 `python3`/`libpython3.10`/`libudunits2-0`（`--no-install-recommends`，
同层清 apt lists），并只从 builder 阶段 COPY 编译好的两个仿真的运行文件与 `share/trick`；编译器、源码树、
构建中间产物全部留在 builder 阶段（不进入交付镜像）。

## 3. 启动方式

端口映射只绑定宿主机 `127.0.0.1`（**不要**改绑 `0.0.0.0` 或暴露到不可信网络，见 §6）：

```bash
mkdir -p ./markers
docker run -d --name trick-repro-w020 \
  -p 127.0.0.1:28080:25555 \
  -p 127.0.0.1:28081:25556 \
  -v "$PWD/markers:/share:rw" \
  trick:25.2.0_w020
docker port trick-repro-w020          # 用 docker port 现查实际宿主端口
```

- 容器内服务：`entrypoint.sh` 起 fake master（`127.0.0.1:25554`）与两个真实 Trick Monte Carlo slave：
  - `sim_vuln`（`--monte_client_id 1`）：容器 **25555/tcp** —— Trick 25.2.0 未打补丁（漏洞版），宿主机示例映射 `127.0.0.1:28080`
  - `sim_fixed`（`--monte_client_id 2`）：容器 **25556/tcp** —— 已合入修复提交 67b1f06（对照），宿主机示例映射 `127.0.0.1:28081`
- `/share` 绑定挂载到宿主机 `./markers`：payload 执行后写出的 marker 会出现在 `./markers/`（仅取证用）。
- 容器没有对外依赖、不需要外网。
- 若用 `docker run -P`，每次会重新分配随机宿主端口（不固定为 28080/28081），请用 `docker port` 现查；
  本交付推荐上面的显式 `-p 127.0.0.1:...` 写法。

## 4. 默认凭据与认证

- **无默认账号/口令**：本环境没有登录界面或凭据；Trick Monte Carlo slave 的运行派发端口本身
  **没有任何认证**（这正是 CVE-2026-160177 的漏洞点）。任何能连上 25555/28080 的对端都能下发 Python。
- 因此本环境仅用于本地漏洞复现，必须只绑定 loopback（见 §6）。
- 容器以 root 运行（`entrypoint.sh` 启动两个 sim 与 fake master），未安装 ssh/其它服务。

## 5. 一键验证（应该看到什么）

启动后等待约 2-3 秒（slave 先向 fake master 注册），然后任选一种：

```bash
# (a) 看容器日志：两个 slave 都已注册并等待派发
docker exec trick-repro-w020 tail -n 5 /run/trick/slave_vuln.log
docker exec trick-repro-w020 tail -n 5 /run/trick/slave_fixed.log
#    期望都出现 "Monte [65febf2cfb6d:1/2] Waiting for new run."（机器名可能不同）

# (b) 跑完整验证（抓包 + nonce 绑定；KIT = vul 插件 kit 目录）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160177.py --project . --cve CVE-2026-160177 \
  --target 127.0.0.1:28080 \
  --capture-filter "tcp and host 127.0.0.1 and (port 28080 or port 28081)" --iface lo --update-manifest
#    期望末行 REPRO_VERIFY: PASS，退出码 0；./markers/ 下出现以 nonce 命名的文件（触发）而无 .ctrl 文件（对照）
```

- 触发（vuln 端口 28080）：`./markers/<nonce>`（Python 写）与 `./markers/<nonce>.os`（`os.system` 写）出现；
  `docker exec trick-repro-w020 cat /run/trick/out_vuln/stdout` 可见 `Sending run exit status to master: 1`。
- 对照（patched 端口 28081）：`docker exec trick-repro-w020 tail -n 10 /run/trick/slave_fixed.log` 出现
  `Monte [..:2] Rejected connection from 172.17.0.1: not the Master.`，`./markers/` 无 `<nonce>.ctrl*` 文件。
- 只在容器内以 master 地址发派发时补丁版才会执行：
  `docker exec trick-repro-w020 python3 /opt/repro/selfcheck.py 25556 /tmp/selfcheck_marker`
  期望输出 `SELFCHECK: ACCEPTED 25556 fixed-master-accepted`。

## 6. 已知现象与安全声明

- 启动后约 1-2 秒内 slave 还没注册完，此时连 28080/28081 会连接失败或被拒，等日志出现 `Waiting for new run.` 再发请求。
- **不要在目标端口做"裸 connect 后立即关闭"的探活**：Trick slave 把对端不发数据视为 master 失联并
  `slave_shutdown()`，之后端口虽可能还被映射但不再服务；需要重启容器恢复。
- 抓包用 `capture-pcap.sh start` 后 dumpcap 有约 0.5-1 秒启动时间。PoC 开头默认等待 1.5 秒（`--startup-wait`）、
  末尾等待 0.8 秒（`--settle`），避免 `--iface lo` 下 0 帧丢包；手工抓包时请在 start 与 PoC 之间留出这点时间。
- 容器内日志带 ANSI 颜色码；`slave_*.log` 时间戳是容器 UTC。单次 run 的 `out_vuln`/`out_fixed` 每次被覆盖。
- 漏洞版 slave 被派发后会把一次 run 跑完（最小仿真 terminate_time=0.05s），期间 CPU 短暂占用约 2 秒；这是正常现象。
- **安全声明**：本镜像暴露的 Trick Monte Carlo slave 派发端口**无任何认证**，任何能连上它的对端都可以
  以容器内 root 执行 Python/命令。因此：
  - 只允许绑定宿主机 loopback（`-p 127.0.0.1:...`），**严禁**暴露到公网或任何不可信网络；
  - 不要在生产/共享宿主机上长期运行；复现完成后 `docker rm -f trick-repro-w020`。
- 本环境不含默认口令/凭据（无登录面）。

## 7. 这个环境不展示什么（边界）

- 只包含 Trick 25.2.0 源码编译的两个最小 Monte Carlo slave（vuln / patched）与一个最小 fake master
  （只接受注册、不发派发）；不含真实蒙特卡洛调度（SSH 拉起 slave、多 slave、跨主机网络）、Trick 的图形/变量服务等其它组件。
- 仿真输入是裁剪过的最小 `S_define`/`input.py`（`terminate_time=0.05`），只用来走到
  `execute_as_slave()` → `slave_process_run()` → `ip_parse()` → `PyRun_SimpleString()`；
  不代表真实用户仿真模型或性能。
- 未覆盖 `trick.mc_set_verify_master_addr(False)` 开关、其它 MonteCarlo 命令（`MC_SHUTDOWN`/`MC_DIE`）、
  其它 Trick 版本/架构；也不代表对真实 Trick 发行包的全面审计。
- 详细证据与复现步骤见 `REPORT-CVE-2026-160177.md`、`REPORT-CVE-2026-160179.md`；扩展检索候选见
  `docs/CVE-2026-160177-nvd-candidates.md`。

## 8. 扩展候选环境（CVE-2026-160179，同一镜像）

扩展检索选中的候选 CVE-2026-160179（Trick Variable Server `stageValue` 堆缓冲区溢出）在**同一镜像**上
验证 PASS。它不使用默认 entrypoint，而是用镜像内同一份 Trick 25.2.0 二进制
（`/opt/repro/sim_vuln/S_main_Linux_11.4_x86_64.exe`）跑一个普通仿真并打开 Variable Server（25.2.0
默认 `allow_connections=false`，需 input 文件显式开启）：

```bash
mkdir -p cand
cat > cand/input_vs.py <<'EOF'
trick.var_server_set_port(28585)
trick.var_allow_all_connections()
trick.real_time_enable()
trick.exec_set_software_frame(0.01)
trick.exec_set_terminate_time(3600.0)
EOF
docker run -d --name trick-varsrv-w020 --entrypoint /bin/bash \
  -p 127.0.0.1:28085:28585 -v "$PWD/cand:/cand:ro" trick:25.2.0_w020 \
  -c 'cd /opt/repro/sim_vuln && exec ./S_main_Linux_11.4_x86_64.exe /cand/input_vs.py -O /tmp/out'

# 验证（KIT = vul 插件 kit 目录）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160179.py --project . --cve CVE-2026-160179 \
  --target 127.0.0.1:28085 --capture-filter "tcp and host 127.0.0.1 and port 28085" \
  --iface lo --update-manifest
# 预期 REPRO_VERIFY: PASS；随后容器内仿真被触发 SIGABRT 退出（ExitCode=6），复跑前需重新启动容器
docker rm -f trick-varsrv-w020
```

说明：`trick.var_allow_all_connections()` 会打印 `BYPASSING IP SECURITY CHECK` 告警并允许任意对端连接
Variable Server（该端口可执行 Trick 输入处理器 Python 语句），与 §6 的安全声明一致：只绑 loopback、
严禁暴露到公网/不可信网络。详见 `REPORT-CVE-2026-160179.md`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160177 | PASS | 16 | evidence/CVE-2026-160177.pcap | poc/cve-2026-160177.py | REPORT-CVE-2026-160177.md | Trick 25.2.0 Monte Carlo slave execute_as_slave accepted dispatch from non-master peer; ip_parse/PyRun_SimpleString executed Python+OS command (marker /home/wsl/chat/trick_25.2.0/markers/RV-fc613d27464dfbcfe3098c9d='RV-fc613d27464dfbcfe3098c9d', os marker='RV-fc613d27464dfbcfe3098c9d-os'); control patched slave (67b1f06) rejected same dispatch (no marker at /home/wsl/chat/trick_25.2.0/markers/RV-fc613d27464dfbcfe3098c9d.ctrl) |
| CVE-2026-160179 | PASS | 68 | evidence/CVE-2026-160179.pcap | poc/cve-2026-160179.py | REPORT-CVE-2026-160179.md | Trick 25.2.0 Variable Server stageValue heap overflow: short-string control registered+echoed and oversized unregistered value left the server alive, while trick.var_add(trick_cmd_args.cmd_args.input_file) followed by trick.var_set(trick_cmd_args.cmd_args.input_file, 5028 bytes incl nonce RV-51a4c84ffe8c26b8108c0d1d) killed the server (connection_closed=True port_refused=True; docker: exited exit_code=6 heap_error=True) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
