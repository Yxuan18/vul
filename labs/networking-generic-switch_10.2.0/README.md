# Networking-Generic-Switch 10.2.0 —— CVE-2026-131919 复现环境

最小复现镜像（`role=repro`）：**上游 Networking-Generic-Switch 10.2.0（PyPI 未打补丁）** +
mock Neutron 端口绑定 API（直接调用原版 `GenericSwitchDriver.update_port_postcommit()`）+
mock Cumulus Linux SSH 交换机（`netmiko_cumulus` / netmiko `linux` 驱动）。认证用户提交带
恶意 `binding:profile.local_link_information[].port_id` 的绑定
（`swp1;net add vlan 777;id>/var/tmp/ngs_pwned_<tag>;#`）后，NGS 将其拼入模板
`net add interface {port} bridge access {segmentation_id}`，在交换机 bash shell 中执行
注入的任意 `net` CLI 命令与 OS 命令（CWE-78）。

漏洞报告见 `REPORT-CVE-2026-131919.md`；扩展候选检索记录见
`docs/CVE-2026-131919-nvd-candidates.md`（本轮检索无其他同产品候选）。

## 镜像与 tar

- 镜像：`networking-generic-switch:10.2.0-day029`（digest
  `sha256:3b17527100e3241138b955045059dfb4710531fd066df1ac90704b52cf4494a3`，体积 261622625 字节）
- 外部 tar（**不在交付目录内**，由交付人放在外部 tar 目录）：
  `/home/wsl/chat/docker_tar/networking-generic-switch_10.2.0_day029.tar`
  - sha256 `b7373b2c42a0f6346ed346da6dd131407ce31ac83f93d1a34c2aadb27f971b16`，273873920 字节
  - 以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准校验：
    ```bash
    sha256sum *.tar        # 与 MANIFEST 的 tar_sha256 比对
    docker load -i *.tar
    docker images | grep '10.2.0-day029'
    ```
- 镜像构建来源：PyPI `networking-generic-switch==10.2.0`（sdist sha256
  `e7ec5ebd5a1f47f230020351cc5941272ffff38bc32fe6b17555b7d8ce3beb44`，wheel sha256
  `ea884c362202e07c3d59bc3c336f44c65f471ea64dcaa1e7f733992ebca081ad`）、
  `neutron==29.0.0`、`netmiko==4.8.0`、`eventlet==0.41.4`；`python:3.12-slim` 多阶段构建，
  运行镜像只含 `/opt/venv`（已清理 pip/setuptools/wheel、`__pycache__`、各包 `tests/`）与
  `/app` 测试床脚本。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：487385843（单阶段未瘦身基线：`python:3.12-slim` + pip 默认缓存 + 保留
  pip/setuptools/`__pycache__`/包内 `tests/`）
- after_bytes：261622625（最终镜像；多阶段构建，仅把清理后的 `/opt/venv` COPY 到运行阶段）
- methods：`multi-stage-build`、`python-slim-base`、`pip-no-cache-dir`、
  `builder-stage-prune-pip-setuptools`、`builder-stage-drop-pycache`、
  `builder-stage-drop-package-tests`
- 瘦身后在最终镜像（同一 digest）上重跑过 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 启动

```bash
# 只绑 127.0.0.1（每次重新运行端口都会变，必须用 docker port 现查）
docker run -d --name ngs-repro-day029 -p 127.0.0.1::8080 networking-generic-switch:10.2.0-day029
HP=$(docker port ngs-repro-day029 8080/tcp | cut -d: -f2)
docker port ngs-repro-day029            # 8080/tcp -> 127.0.0.1:<HP>
curl --noproxy '*' "http://127.0.0.1:$HP/health"
```

- **不要用 `-P`**：默认 `-P` 会把端口发布到宿主所有接口；本环境只应绑 `127.0.0.1`。
- 容器内有两个进程（`/app/supervisor.py` 以非 root 用户拉起）：
  - `127.0.0.1:2222`：mock Cumulus Linux 交换机（paramiko SSH server，仅容器内可见，
    **未发布到宿主**）。模拟 bash shell：登录 `$` 提示符、`sudo -s` 询问口令后进 `#`；
    每条 shell 行由 `/bin/bash -c` 以 `switchsim`（uid 1001）身份执行；`/usr/local/bin/net`
    为记录参数的 mock `net` CLI。
  - `0.0.0.0:8080`（容器内，宿主仅 `127.0.0.1`）：mock Neutron 端口绑定 API（`ngs` uid 1002）。
    `POST /v2.0/ports/bind` 需 `X-Auth-Token`，构造 baremetal 端口
    `binding:profile.local_link_information` 并调用原版 NGS
    `GenericSwitchDriver.update_port_postcommit()`；`GET /v2.0/switch-state` 返回交换机
    shell 记录、net CLI 记录与 `/var/tmp/ngs_pwned_*` canary。
- 默认凭据（**均为实验用弱口令，仅限本地隔离环境**）：
  - mock Neutron API token：`X-Auth-Token: lab-manager-token-day029`（可用环境变量
    `MOCK_AUTH_TOKEN` 覆盖；`docker run -e MOCK_AUTH_TOKEN=...`）
  - mock 交换机 SSH：用户 `cumulus` / 口令 `day029-switch-pass` / sudo `secret`
    `day029-enable-secret`（可用 `SWITCH_PASSWORD` / `SWITCH_SECRET` 覆盖）
- 配置：`/etc/ngs/ngs.conf`（`[genericswitch:mock-cumulus]`，`device_type = netmiko_cumulus`，
  `ip = 127.0.0.1`，`port = 2222`，`ngs_physical_networks = physnet1`，
  `ngs_save_configuration = False`）。

## 一键验证

```bash
cd /home/wsl/chat/networking-generic-switch_10.2.0
KIT=/home/wsl/yixuan_skills/vul/kit
HP=$(docker port ngs-repro-day029 8080/tcp | cut -d: -f2)

# 直接跑 PoC（不抓包；REPRO_NONCE 用于派生本次 canary 文件名并放入 X-Repro-Nonce 头）
REPRO_NONCE=RV-localcheck python3 poc/cve-2026-131919.py --target "http://127.0.0.1:$HP"
# 末行应为：REPRO_VERDICT: PASS ...

# 完整抓包验证（自动起停 dumpcap、校验 PCAP 含本次 nonce、回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-131919.py \
  --target "http://127.0.0.1:$HP" --cve CVE-2026-131919 \
  --capture-port "$HP" --project . --update-manifest --force
# 末行应为：REPRO_VERIFY: PASS
```

PoC 行为：`GET /health`（确认 `ngs_version=10.2.0`）→ 对照 1：无 token 的恶意绑定应 HTTP 401
且 switch-state 无变化 → 对照 2：带 token、`port_id=swp1` 仅执行预期
`net add interface swp1 bridge access 100`、无 canary → 触发：带 token、恶意 `port_id`，交换机
shell 收到拼接后的整行命令并执行，`net_cli` 记录 `net add vlan 777`，canary 文件内容
`uid=1001(switchsim) ...` → 等待 1.5s 让抓包涵盖末次响应后输出协议行。

## 已知现象（不是坏了）

- **API 需要几秒才就绪**：导入 neutron/oslo 依赖耗时数秒，`/health` 返回 200 后再跑 PoC。
- **每次 bind 耗时约 3–5 秒**：netmiko `send_config_set(cmd_verify=False)` 用
  `read_channel_timing` 等待 2s 空闲确认；属正常现象。
- **容器日志有依赖警告**：`CryptographyDeprecationWarning: DSA is deprecated`、
  `EventletDeprecationWarning` 等来自 neutron 依赖导入，无害。
- **`id` 显示 `uid=1001(switchsim)` 而不是 root**：mock 交换机以容器内非特权用户模拟交换机
  OS 上下文；`sudo -s` 仅模拟提示符状态，不真实提权。证据是「恶意 `port_id` 进入交换机 shell
  并被解释执行」。
- **canary 文件在容器 `/var/tmp/ngs_pwned_<sha256(nonce)[:16]>`**：同一 nonce 重复运行会复用
  同名文件；`repro-verify.sh` 每次生成新随机 nonce。
- **`evidence/MAP.tsv` 的 `nonce` 列是抓包工具（capture-pcap）自己的 tag nonce**；判定用的
  运行 nonce 以 `MANIFEST.json` 的 `nonce` 字段为准（它在 PCAP 原始字节中可检索到）。
- 容器 `docker port` 的宿主端口每次重建都不同，不要硬编码。

## 安全声明

- 本镜像故意包含有漏洞的 Networking-Generic-Switch 10.2.0 并配置了 mock 交换机，仅用于离线
  复现与验证。mock API 使用固定 lab token，mock 交换机使用弱口令且无真实访问控制，
  **严禁暴露公网或不可信网络**；启动时只用 `-p 127.0.0.1::8080` 绑定回环地址。
- 容器不需要 `--privileged` / `--cap-add` / `--device` / `--network host` / docker.sock；
  两个子进程均以非 root 用户运行。

## 这个环境不展示什么（边界）

- 未部署真实 Neutron server / ML2 / Keystone / Ironic / MySQL / RabbitMQ：
  `provisioning_blocks.provisioning_complete` 在 harness 中打桩；认证与
  `local_link_information` 提交由 mock API 模拟，不验证真实 OpenStack RBAC（如 Ironic
  `baremetal:port:update` 策略）或 Neutron 前置校验。
- 只在 `netmiko_cumulus`（netmiko `linux` 驱动，`{port}` 直接进入 bash 命令行）上做了动态
  验证；其它厂商驱动/`delete_port`/trunk subport/security group 等 `port_id` 使用点未动态
  测试（源码与补丁分析见报告 §5.2/§7）。
- mock `net` CLI 只记录参数，不改变真实交换机转发状态；未在真实 Cumulus 硬件/VM 上验证。
- 未在镜像内验证修复版本 10.3.0 的拒绝行为；修复对比为构建期独立容器检查（记录归档在
  兄弟 `networking-generic-switch_10.2.0_build/work/fixed-version-check.txt`）与上游补丁
  静态核对。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-131919 | PASS | 68 | evidence/CVE-2026-131919.pcap | poc/cve-2026-131919.py | REPORT-CVE-2026-131919.md | NGS 10.2.0 认证绑定注入 port_id='swp1;net add vlan 777;id>/var/tmp/ngs_pwned_752a75157d590690;#' 被拼为 'net add interface swp1;net add vlan 777;id>/var/tmp/ngs_pwned_752a75157d590690;# bridge access 100' 经 netmiko 在 mock Cumulus shell 执行: net_cli 记录 net add vlan 777，OS `id` 写入 /var/tmp/ngs_pwned_752a75157d590690 (uid=1001, uid=1001(switchsim) gid=1001(ngssim) groups=1001(ngssim))；未认证 401/正常 swp1 无注入 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
