# Little Backup Box 1.0.0 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160872 | PASS | 188 | evidence/CVE-2026-160872.pcap | poc/cve-2026-160872.py | REPORT-CVE-2026-160872.md | 未认证 GET /cmd.php?CMD=fsck&PARAM2=$(sudo install -m 644 /etc/shadow /var/www/little-backup-box/shadow-proof.txt) 触发 sh -c 双引号内 $() 命令替换，经 www-data 免密 sudo 以 root 复制 /etc/shadow；随后 GET /shadow-proof.txt 200 返回 root: 开头的 shadow 内容；对照：repair 需口令表单、PARAM2=check 免密执行但不写文件、触发前该路径 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与交付 tar

- 镜像：`little-backup-box:1.0.0-w010`
  - digest：`sha256:583b0c60bccc195279df87c078b19cf38346e3075bf1493ee560ace7bda1f343`
  - 字节数：230,352,448
  - role：`repro`（仅用于漏洞复现的最小环境，不是完整固件/设备镜像）
- 交付 tar：位于**交付目录之外**的外部目录 `/home/wsl/chat/docker_tar/`，文件名 `little-backup-box_1.0.0_w010.tar`（不随交付目录下发）
  - sha256：`d7360a470f1cdca56ce1ac1b19091bad1e32b24189b90c3657a8672082637761`
  - 字节数：236,345,344（以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准）
- 导入与自发现镜像名：

```bash
docker load -i /home/wsl/chat/docker_tar/little-backup-box_1.0.0_w010.tar
sha256sum /home/wsl/chat/docker_tar/little-backup-box_1.0.0_w010.tar   # 对照 MANIFEST 的 tar_sha256
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'little-backup-box:1.0.0-w010' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'    # 对照 MANIFEST 的 image.digest
```

- 瘦身审计（`profile=repro-rebuild`）：before 551,116,147 → after 230,352,448 字节；
  methods：`multi-stage-build`、`slim-base:debian-bookworm-slim+distro-apache2+libapache2-mod-php8.2-replaces-php8.2-apache-PHPIZE_DEPS-toolchain`、
  `no-install-recommends+same-layer-apt-lists-doc-man-locale-cleanup`、`build-only-python3-configobj-stage`、`documentroot-only-little-backup-box`。
  before 是同一应用的未瘦身基线镜像（单阶段 `php:8.2-apache` + 同一份应用代码）。

## 启动

```bash
# 固定只监听宿主回环（推荐，避免暴露到不可信网络）
docker run -d --name lbb-test -p 127.0.0.1:18080:80 "$IMG"
# 或让 docker 随机分配宿主端口（-P 会把端口发布到宿主所有接口，且每次运行端口都会变，需用 docker port 现查）
docker run -itdP --name lbb-test "$IMG"
docker port lbb-test 80/tcp
```

- 容器内服务：Apache2 + `mod_php8.2`，DocumentRoot `/var/www/little-backup-box`（与上游安装脚本一致：仓库 `scripts/*` 复制到该目录，因此 URL 是 `/`、`/cmd.php`、`/setup.php` 等，而不是 `/scripts/cmd.php`）。
- 就绪判据：`curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/` 返回 `200`，页面含 `<title>Little Backup Box</title>`。
- 容器内 `www-data` 有免密 sudo（`/etc/sudoers.d/www-data` 内容为上游 `etc/sudoers_d_www-data`：`www-data ALL=(ALL) NOPASSWD:ALL`），这是上游项目的原始安装配置，也是本漏洞能以 root 执行的前提，**请勿在真实环境照搬**。

## 默认凭据

- 应用全局口令：**默认未设置**（`config.cfg` 中 `conf_PASSWORD=''`，由上游 `lib_setup.py` 生成默认配置）。
- 容器系统账号：`www-data` 通过 sudo 免密可执行任意命令（见上）；root 口令在容器内为 `*`（锁定），**没有**可用于登录的默认系统口令。
- 没有 SMTP / 数据库等外部依赖或默认凭据。

## 一键验证

```bash
# PoC 单独跑（任意 nonce 即可，用于人工快速复核）
python3 poc/cve-2026-160872.py --target http://127.0.0.1:18080

# 带抓包与 manifest 回写的完整验证（需 dumpcap 可用）
scripts/repro-verify.sh poc/cve-2026-160872.py --target http://127.0.0.1:18080 \
    --cve CVE-2026-160872 --capture-port 18080 --force --update-manifest
```

预期：PoC 最后一行 `REPRO_VERDICT: PASS ...`；`evidence/CVE-2026-160872.pcap` 中可见 6 个 HTTP 请求（含触发请求和读回 `/shadow-proof.txt` 的响应）。

## 已知现象

- 镜像没有安装 `python3`、`fsck.*`、`lsblk` 等系统工具：`cmd.php` 在执行命令时会顺带调用 `sudo python3 .../lib_display.py ...` 等辅助命令，这些命令会失败（容器内 `tmp/cmd.log` 出现 `sudo: python3: command not found`），**不影响**漏洞触发与注入命令的执行。
- 本机（WSL2）上 dumpcap 对 `any` 接口的投递约有 1 秒延迟：PoC 在最后一批请求后等待 2 秒才退出，保证验证器 stop 抓包前把含触发请求的流量落盘（这是抓包可靠性处理，与漏洞本身无关）。
- Apache 启动日志会有 `AH00558: Could not reliably determine the server's fully qualified domain name...` 警告，属于容器内无 FQDN 的正常现象，不影响功能。
- `config.cfg` 等 `.cfg` 文件被 Apache 的 `FilesMatch` 规则拒绝外部访问（与上游一致）。

## 安全声明

- 本镜像按上游原始配置保留了 `www-data ALL=(ALL) NOPASSWD:ALL` 的免密 sudo 和未认证命令注入路径，**极度危险**。
- 只能在本机回环/隔离实验网络中使用；**严禁暴露到公网或任何不可信网络**。
- 默认用 `-P` 启动会把端口发布到宿主所有网卡，请优先使用 `-p 127.0.0.1:<port>:80` 只绑定回环。

## 边界（这个环境不展示什么）

- 这是最小复现环境（`role=repro`），不是完整固件/设备镜像：没有 Raspberry Pi 硬件、真实块设备、`lsblk`/`fsck`/`mkfs`、摄像头/备份/Samba/FTP 等业务功能，也没有上游安装脚本里的 `php-fpm`/SSL/反向代理配置（本镜像用 `mod_php8.2`，PHP 代码与漏洞路径相同）。
- 只验证了 CVE-2026-160872 的 `CMD=fsck` + `PARAM2` 注入路径（未认证）；`PARAM1` 注入、`format`/`f3` 等需口令分支未在本环境验证。
- 扩展检索（CVE.org 通道）未命中可复现候选（`docs/CVE-2026-160872-nvd-candidates.md`），所以本目录只有种子 CVE 一条记录。
- 默认配置下应用未设全局口令；即使管理员设置了全局口令，该注入路径仍不校验口令（补充测试见 `REPORT-CVE-2026-160872.md` §7）。
