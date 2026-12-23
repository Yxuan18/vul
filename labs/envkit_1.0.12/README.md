# EnvKit 1.0.12 —— 复现镜像 + CVE-2026-156561 复现交付

本目录是交付根目录：一个基于官方 `EnvKit-1.0.12-x86_64.AppImage` 的 EnvKit **1.0.12** 复现镜像（`role=repro`），
以及 CVE-2026-156561（仓库控制的 `envkit.json` `processes` 经 MCP `apply_project_config` 无确认执行）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156561.md`
- PoC：`poc/cve-2026-156561.py`；证据：`evidence/CVE-2026-156561.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-156561-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`envkit:1.0.12`；digest：`sha256:a3377bb8230665930ed1c144d37eb10050ba1a8f9bf8aeb7eace2a7279fe109a`
- 来源：官方 release 资产 `EnvKit-1.0.12-x86_64.AppImage`
  （`https://github.com/Env-Kit/envkit-releases/releases/tag/v1.0.12`，115669496 字节，
  sha256 `89c08af158f0b6ef8952b1fe88697170093766f4c57f8e2655c70a6ed7781394`）在容器内
  `--appimage-extract` 解包，squashfs rootfs 原样复制到 `/opt/envkit`，**未改动任何产品二进制/默认值**。
- 基础 `debian:bookworm-slim` + `git curl python3 procps`；非 root 用户 `envkit`（uid/gid 1000）。
- 入口 `entrypoint.sh`：在 `127.0.0.1:8080` 起静态文件服务（`/srv/attacker-repos`，仅作"攻击者仓库"载体），
  然后 `exec envkitd`。
- 构建文件与解包材料已归档到兄弟目录 `envkit_1.0.12_build/`，不在交付目录内。

## 导入镜像

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':1\.0\.12$' | head -1)
echo "$IMG"          # 例如 envkit:1.0.12
sha256sum *.tar      # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name envkit_156561 "$IMG"
until docker exec envkit_156561 test -S /home/envkit/.local/share/envkit/run/envkitd.sock; do sleep 0.5; done
docker exec envkit_156561 envkit --version        # 1.0.12
docker exec envkit_156561 envkit status | head -20
```

- **不需要发布任何端口**（没有 `-p`/`-P`；`docker port` 没输出是正常的）。EnvKit 的 daemon 走 unix socket
  `/home/envkit/.local/share/envkit/run/envkitd.sock`，MCP 走 `docker exec -i envkit_156561 envkit-mcp`（stdio）。
- 容器内默认：`ENVKIT_DATA_DIR=/home/envkit/.local/share/envkit`，`HOME=/home/envkit`，
  `PATH=/opt/envkit/usr/bin:$PATH`，`LD_LIBRARY_PATH=/opt/envkit/usr/lib:/opt/envkit/usr/lib/x86_64-linux-gnu`。
- 默认凭据：无（无登录/无口令；进程以用户 `envkit` uid 1000 运行）。

## 一键验证

```bash
docker exec envkit_156561 envkit status | head -5       # Projects dir / Sites / Services
docker exec envkit_156561 envkit --version               # 1.0.12
echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}' \
 | docker exec -i envkit_156561 envkit-mcp | head -c 300   # serverInfo {"name":"envkit","version":"1.0.12"}
```

复现 CVE-2026-156561（PoC 会现场造恶意仓库、经 MCP `clone_git_site` + `apply_project_config` 触发，
并让受害容器回调宿主机 18099 端口的 beacon；请用 repro-verify 一体化抓包）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156561.py \
    --target 127.0.0.1 --cve CVE-2026-156561 --project . \
    --report REPORT-CVE-2026-156561.md --capture-port 18099 --force --update-manifest
# 末行 REPRO_VERIFY: PASS；evidence/CVE-2026-156561.pcap 重新生成
```

手工跑（不抓包）：`REPRO_NONCE=<nonce> python3 poc/cve-2026-156561.py --target 127.0.0.1 --port 18099 --container envkit_156561`

## 已知现象

- `envkitd` 启动时会尝试用 `pkexec` 写 `/etc/hosts`，容器内报
  `hosts: could not write 1 name(s): pkexec: No such file or directory`（WARN）——正常，与本漏洞无关。
- `envkitd` 首次启动会联网刷新远程目录并做遥测（`remote catalog updated`）；离线不影响触发。
- `envkit status` 里 nginx / PHP-FPM / MariaDB / Redis 等 bundled 服务均为 `not installed`
  （本镜像只装 EnvKit 本体与 `git curl python3`），因此 `apply_project_config` 只应用 `processes` 项。
- 容器内 `127.0.0.1:8080` 的静态文件服务只用于托管 PoC 现场生成的"攻击者仓库"；EnvKit 1.0.12 只允许
  从 `localhost` 用明文 `http://` 克隆（远程 `http://` 会被拒绝）。
- 每次跑 PoC 会在容器里新增两个站点（`poc-mal-*` / `poc-benign-*`）与临时文件
  `/tmp/envkit-cve-2026-156561-*.txt`（PoC 下次运行开头会清标记文件）；`docker rm -f envkit_156561` 即全部清掉。

## 安全声明

本镜像运行的是 EnvKit 本地开发环境守护进程（会以 `envkit` 用户执行项目仓库里的 `envkit.json` 命令）——
**这正是被测漏洞**。不要把它接到不可信网络或把不可信仓库交给它；容器内没有任何凭据，也不应放入凭据。
本镜像不发布端口、不使用 `--privileged`/`--cap-add`/`--device`/`--network host`。

## 这个环境不展示什么（边界）

- 只装 EnvKit 1.0.12 本体：**没有** nginx/PHP/MySQL/Redis 等 bundled 服务，`apply_project_config` 的
  PHP/数据库/队列项、`composer`/`npm` clone scripts 路径在本镜像里不可测（见报告 §7）。
- 没有桌面窗口（`envkit-shell` 未启动）；只走了公告点名的 MCP 路径（`envkit-mcp` + `envkitd`）。
- 没有真实远程 `https://`/`ssh://` 仓库：用容器回环 `http://localhost:8080` 的 dumb-http 仓库模拟攻击者仓库。
- 1.0.13 修复对照需要自行下载官方 1.0.13 AppImage
  （sha256 `349fa8ab3bb65881272047bcfea737c82b3596eecd4969fc328680447a88d9c4`），把解包 rootfs 覆盖挂到
  `/opt/envkit` 再跑同一个 PoC（`--container <name>`）；结果见报告 §6 对照 3。

## 交付状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156561 | PASS | 24 | evidence/CVE-2026-156561.pcap | poc/cve-2026-156561.py | REPORT-CVE-2026-156561.md | envkit-mcp clone_git_site + apply_project_config (no confirm) applied envkit.json process item and ran `sh -c` as uid 1000 envkit: /tmp/envkit-cve-2026-156561-pwned.txt='RV-ca9944938c6cd7becbf66926', container 172.17.0.8 called back http://172.17.0.1:18099/beacon/<nonce> (X-Repro-Nonce header, u=envkit); control clone-only marker empty, benign envkit.json applied=[] |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
