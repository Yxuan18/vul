# JoomCCK 6.4.8 漏洞复现交付

JoomCCK（Joomla 扩展）**6.4.8**（免费版 `com_joomcck_v6.4.8_j4.zip`，Joomla 5.4.12 / PHP 8.2 /
Apache 2.4 / MariaDB 10.11）未认证漏洞的复现环境与证据包。

- 种子漏洞：**CVE-2026-155578**（Image 字段未认证任意文件删除，CWE-73）
- 候选扩展（本轮开启，详见 `docs/CVE-2026-155578-nvd-candidates.md` 与种子报告 §9）：
  **CVE-2026-155579**（Video 字段目录遍历任意文件读取）、**CVE-2026-155577**（Video 字段 embed
  存储型 XSS）、**CVE-2026-155576**（记录复制任务未认证 RCE）

## 镜像与外部 tar

- 镜像：`joomcck:6.4.8_r3`，digest
  `sha256:40b91be6ca97d305c95a21dab9585112bb7b2432fdcd389d56851bd75eb19f3e`
  （role=`repro`，`docker images` 可查；与 `MANIFEST.json` 的 `image.digest` 一致）
- 外部 tar 不在本交付目录内：位于外部 tar 目录（默认 sibling `../joomcck_6.4.8_r3_artifacts/`，
  本次实际导出在 `/home/wsl/chat/docker_tar/`，文件名 `joomcck_6.4.8_r3.tar`）。
  校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准
  （`tar_sha256 = c9a23f70a86567e1dacea3291728d3084771316d23ca9a80f407512ba81ed011`，
  `tar_bytes = 1131236864`，`sha256sum <tar> ` 应得同一值）。
- 导入：

  ```bash
  docker load -i /home/wsl/chat/docker_tar/joomcck_6.4.8_r3.tar
  docker images --digests | grep joomcck        # 查镜像名与 digest
  ```

## 镜像瘦身审计摘要（`MANIFEST.json` 的 `image.slimming`）

- `profile`: `repro-rebuild`
- `before_bytes`: 1685658093；`after_bytes`: 1099739413（`docker image inspect` 实测）
- `methods`: `purge-unused-ffmpeg-dep-chain`、`apt-cache-doc-cleanup`、`flatten-export-import-single-layer`
- `verified_digest`: `sha256:40b91be6ca97d305c95a21dab9585112bb7b2432fdcd389d56851bd75eb19f3e`
- 说明：本镜像是同队列同产品已交付精简镜像 `joomcck:6.4.8`
  （886,279,486 字节）之上**追加一层数据库配置**（两个站点的 Video 字段 `core.show_full=1`、
  `core.show_intro=1`，见下）得到的新镜像（1,099,739,413 字节，比底座大 213 MB，主要是 MariaDB
  数据文件在提交层里的改动；Joomla/JoomCCK 文件未改）。ffmpeg 已从底座移除（Video 字段
  `enable_ffmpeg=0`，本交付四个漏洞都不需要 ffmpeg）。

## 启动与访问

```bash
docker run -d --name joomcck-repro \
    -p 127.0.0.1:18578:80 -p 127.0.0.1:18579:8080 joomcck:6.4.8_r3
# 等 5–10 秒（entrypoint 先起 MariaDB 并等就绪，再起 Apache；健康检查打 /）

docker port joomcck-repro     # 查宿主端口
```

| 容器端口 | DocumentRoot | JoomCCK | 用途 |
|---|---|---|---|
| 80 | `/var/www/html` | **6.4.8** | 受害目标 |
| 8080 | `/var/www/html-fixed` | **6.4.9** | 修复版对照 |

- 上面用固定端口 `-p 127.0.0.1:...`；若用 `-P` **每次会重新分配宿主端口**，请用 `docker port` 现查。
- **只把端口发布到 127.0.0.1**；不要加 `--privileged` / `--network host` / 额外 `--cap-add` / docker.sock。
- PoC 与 `repro-verify.sh` 的默认端口是 18578（目标）/ 18579（对照）；用别的宿主端口时传
  `--target http://127.0.0.1:<target端口>`，PoC 再传 `--control http://127.0.0.1:<control端口>`。

## 默认凭据（实验用，弱口令）

- Joomla 管理员：`admin` / `JoomlaAdmin#2026`（本次四个漏洞的 PoC 都**不需要**登录，未使用该账号）
- 数据库：`joomla`（对照站 `joomla_fixed`），用户 `joomla` / `JoomlaLab2026`（仅容器内/本机 127.0.0.1）
- **安全声明：默认口令很弱，仅用于本机隔离实验环境；严禁把端口暴露到公网或不可信网络。**
  如确需暴露，请先改掉上述口令。

## 一键验证

```bash
# 1) 站点可达（两站都应 200）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18578/index.php
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18579/index.php

# 2) 逐条跑 PoC（每条都会改动容器状态：删文件 / 建记录 / 落 .php；重跑前重启容器）
cd <本交付目录>
REPRO_NONCE=manual01 python3 poc/cve-2026-155578.py --target http://127.0.0.1:18578 --control http://127.0.0.1:18579
REPRO_NONCE=manual01 python3 poc/cve-2026-155579.py --target http://127.0.0.1:18578 --control http://127.0.0.1:18579
REPRO_NONCE=manual01 python3 poc/cve-2026-155577.py --target http://127.0.0.1:18578 --control http://127.0.0.1:18579
REPRO_NONCE=manual01 python3 poc/cve-2026-155576.py --target http://127.0.0.1:18578 --control http://127.0.0.1:18579
#  每条末行应为：REPRO_VERDICT: PASS <证据>
```

- 需要打补丁对照时，看 8080 站点（6.4.9）：同样的请求应被拒/不再删除/不再执行/不再带 onload。
- 手动看记录页可用 `http://127.0.0.1:18578/index.php?option=com_joomcck&view=record&id=<记录id>`。

## 已知现象（不是坏了）

- 容器启动后 **5–10 秒**内可能连不上（MariaDB 先起）；`docker ps` 的 health 从 `starting` 变 `healthy`。
- `curl` 未加 `--noproxy '*'` 时可能被宿主代理劫持（本机有 http_proxy 时），访问 127.0.0.1 请带 `--noproxy '*'`。
- PoC 需要表单 CSRF token，脚本自动取；因此每一步会有 GET 表单 + POST 两次请求，属正常。
- 6.4.8 站点提交带 `image` 或 `embed` 的记录后，页面可能出现 `Addapter is not selected` 之类的提示
  （Video 字段 link 适配器的正常提示，与本交付漏洞无关）。
- 抓包在 `lo` 上做，2 MiB 上传突发时 dumpcap 偶有丢包（见各报告 §5.1 的注）。
- **种子镜像底座缺少 Video 字段的 `show_full/show_intro` 键**，`joomcck:6.4.8_r3` 已把它们置 1
  （等价于后台新建字段的默认显示设置），否则记录页不渲染 Video 字段（只影响 CVE-2026-155577 的可见性）。

## 这个环境不展示什么（边界）

- 只覆盖 JoomCCK **6.4.8 免费包** + Joomla 5.4.12 + PHP 8.2 mod_php + Apache 2.4 + MariaDB 10.11
  的单容器环境；未覆盖 Joomla 4.x、Nginx/PHP-FPM、其它 PHP/MariaDB 版本、Windows 安装、
  `general_upload` 移到 Web 根外、以及 1.0–6.4.7 等更早版本。
- 镜像只绑 127.0.0.1，无 HTTPS/WAF/安全插件；未测试 mod_security 等拦截下的表现。
- CVE-2026-155577 的 PoC 断言的是服务器把带 `onload` 的 iframe 原样输出到记录页（存储型 XSS 成立），
  **没有用真实浏览器执行 JS**；事件处理器是否在特定浏览器触发取决于 iframe 的加载结果。
- CVE-2026-155578 的「任意文件」删除在本环境演示了 Joomla 根目录下 www-data 可写的两类文件
  （非图片 `robots.txt` 走上传失败绕过、图片 `images/joomla_black.png` 走白名单）；未测试 Joomla 根
  目录之外或 www-data 不可写的文件。
- 四个漏洞都需要「访客可提交记录的 Section+Type + 相应字段对访客开放」这一站点配置前提
  （镜像已预置；不是所有默认站点都满足）；CVE-2026-155578 的第二次保存走访客编辑链接
  （`submission.public_edit=1`）。
- 未做扩展检索的候选（13 条同产品候选里除上述 3 条外的 10 条）只写在
  `docs/CVE-2026-155578-nvd-candidates.md` 正文，未创建文件；它们的 CNA 受影响范围（如 `1.0-6.4.4`）
  不包含 6.4.8，或属其它产品/版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155578 | PASS | 534 | evidence/CVE-2026-155578.pcap | poc/cve-2026-155578.py | REPORT-CVE-2026-155578.md | unauthenticated guest deleted robots.txt (GET 200->404) via the Image field stored path and an oversized-upload validation bypass (6.4.8), plus deleted images/joomla_black.png (200->404) through the plain allowed-extension path; control: extension whitelist rejects plain robots.txt, sibling htaccess.txt stays 200, patched 6.4.9 rejects the failed upload and keeps both files 200 |
| CVE-2026-155579 | PASS | 217 | evidence/CVE-2026-155579.pcap | poc/cve-2026-155579.py | REPORT-CVE-2026-155579.md | unauthenticated guest stored unknown video-field keys via POST task=form.save and GET task=files.download&fid=7&rid=2 returned a ZIP containing etc_passwd_RV-9c28df3d8cc80ec29c885471.txt (/etc/passwd, 895 bytes) and etc_hostname_RV-9c28df3d8cc80ec29c885471.txt (/etc/hostname=2c03004fce5a); controls: direct HTTP GET of /etc/passwd is 404, a record without the keys gives 303 'No file in storage', and patched 6.4.9 drops the keys and gives the same 303 |
| CVE-2026-155577 | PASS | 188 | evidence/CVE-2026-155577.pcap | poc/cve-2026-155577.py | REPORT-CVE-2026-155577.md | unauthenticated guest stored a Video-field embed in JoomCCK 6.4.8 (record id 2) and the public record page echoed <iframe ... onload="document.title='PWNXSS-RV-cc6d02d0e396d8f8c2a0bdc4'" ...> unescaped (stored XSS); controls: link-only record renders no iframe, marker not reflected in the form, patched 6.4.9 rebuilds the iframe from src/width/height only (no onload, marker absent) |
| CVE-2026-155576 | PASS | 241 | evidence/CVE-2026-155576.pcap | poc/cve-2026-155576.py | REPORT-CVE-2026-155576.md | unauthenticated guest placed uploads/video/2026-12/1798248283_shell.php by POSTing task=form.save2copy (record copy) and GET ?c=<nonce> echoed 'RCE-RV-46a98d6b47e0e9afbea4a665' (HTTP 200); control: the source .jpg is not executed and patched 6.4.9 answers HTTP 403 on the same request |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
<!-- STATUS:END -->

> 状态表由 `scripts/status.sh --write-readme` 从 `MANIFEST.json` 生成，不要手改该区块。
> 每条漏洞的结论、边界与证据细节见 `REPORT-CVE-<id>.md`。
