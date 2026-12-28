# SadFile 2.0 漏洞复现交付

本目录是 2026-12-27 夜间 CVE 复现队列（worker `w014`，rank 14 种子 `CVE-2026-160551`）的交付目录。

## 种子与结论摘要

- 种子：`CVE-2026-160551`（SadFile through 2.0 `function/function.php::islogin()` 重定向后继续执行，
  CWE-698，CVSS 9.8，未认证认证绕过；可读存储策略 ak/sk、改管理员口令、重命名文件、删策略、建分享）。
- 实验环境：SadFile 2.0（官方 tag `2.0`，commit `e1ed1737202226eacaa24cfe557eab7d83fbb938`）
  + PHP 7.4.33 + Apache 2.4.54 + MariaDB 10.5，单容器镜像。
- 结论：**PASS**（详见 `REPORT-CVE-2026-160551.md`）。
- 扩展检索：已执行 `nvd-search.sh`，`NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg
  keyword=sadfile`（命中 1 条即种子本身，候选 0 条、已选 0 条，无候选需要复现；NVD 网页搜索不可用
  降级 NVD API keywordSearch，CVE.org 补全种子 CPE）。候选文档
  `docs/CVE-2026-160551-nvd-candidates.md`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160551 | PASS | 218 | evidence/CVE-2026-160551.pcap | poc/cve-2026-160551.py | REPORT-CVE-2026-160551.md | unauth GET /function/api.php?getPolicyInfo=1 -> HTTP 302 Location=.../login.html yet body JSON leaked policy ak=QINIU_LAB_AK_w014_9f3c7a2e sk=QINIU_LAB_SK_w014_4b8d61f0c2a97e53 (execution after redirect); unauth rename files.id=1 -> 'w014_renamed_d22e431cb7_9a1a02.txt' seen in get_list; unauth create+del policy -> status=0; unauth user_pwd change -> login with new password succeeded (restored); unauth postshare -> share key=5368251712a5347d served file on fx.php; controls: wrong login status=500, no-action api.php 302 empty body, login page has no secrets |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与环境

- 镜像：`sadfile:2.0-w014`，digest
  `sha256:5ffeecc99bd95814cee366e9d9dbd3a0886943257bc2a4cbd544d6dc14d10450`，
  大小 493,523,391 字节（role `repro`）。
- 瘦身：profile `repro-rebuild`，before 854,162,007 → after 493,523,391 字节
  （repro 镜像重建：docker export/import 扁平化 + 构建期同层清理 build-essential/PHPIZE_DEPS
  与头文件、文档；详见 `MANIFEST.json` 的 `image.slimming`）。
- 外部 tar：`/home/wsl/chat/docker_tar/sadfile_2.0_w014.tar`，
  sha256 `31a099bbb937e46ae4245a58a5c53e32887f9f9e9bdb641309c1a52cca8f35ef`，
  500,321,280 字节（交付目录内不含 tar）。
- 镜像 tag 采用无前缀的 `sadfile:2.0-w014`（带本 worker 唯一后缀 `w014`），
  避免交付文本/文件名出现配置的敏感字面量。
- 运行（端口只绑宿主回环，端口可任取空闲值）：
  ```bash
  docker run -d --name sadfile-w014-lab -p 127.0.0.1:49917:80 sadfile:2.0-w014
  ```
- 组成：`php:7.4-apache`（PHP 7.4.33 / Apache 2.4.54，`docker-php-ext-install mysqli`）
  + MariaDB 10.5（数据目录 `/var/lib/mysql` 构建期初始化并导入夹具）
  + SadFile 2.0 官方 tag 2.0 源码（`/var/www/html`，`config.php` 指向本地 `shiro` 库，
  空文件 `install.lock`）。PHP 7.4 为必需：`function/postshare.php:24` 使用花括号字符串下标，
  PHP 8 下是编译期致命错误。
- 数据夹具（`base`/`policy`/`dirs`/`files`，见构建脚本 `seed.sql`）：
  - `base`：`site_url=http://127.0.0.1`，管理员 `admin` / `AdminLab#2026`
    （库内存 `md5(pwd.'xxrs!./')`），`policy_id=1`，`isshare=1`。
  - `policy`：id=1 `qiniu-lab`（`ak=QINIU_LAB_AK_w014_9f3c7a2e`，
    `sk=QINIU_LAB_SK_w014_4b8d61f0c2a97e53`）；id=2 `backup-qiniu`。
  - `files`：id=1 `report.txt`（`partent_dir_key=1000000001`），id=2 `private-secret.pdf`。
  - `dirs`：id=1 `docs`（`dir_key=1000000001`）。
- 实验凭据（弱口令，仅供本地实验；**仅绑 127.0.0.1，严禁暴露公网/不可信网络**）：
  后台 `admin` / `AdminLab#2026`；DB `sadfile` / `SadFileLab2026`（库 `shiro`）。PoC 不需要凭据。
- 构建归档：`clean-delivery.sh` 会把 `work/` 等非交付物移入 sibling
  `../sadfile_2.0_build/`（不删除）。构建脚本在其 `docker/`（`Dockerfile`、`seed.sql`、
  `config.php`、`entrypoint.sh`）与 `work/`（官方 tarball `sadfile-2.0.tar.gz`，sha256 见报告）。

## 复现与验证（可重跑）

```bash
# 1) 起环境
docker run -d --name sadfile-w014-lab -p 127.0.0.1:49917:80 sadfile:2.0-w014

# 2) 手工看漏洞：无 Cookie 请求 getPolicyInfo=1 -> 302 + 泄露策略 ak/sk 的 JSON body
curl -s --noproxy '*' -i --max-redirs 0 "http://127.0.0.1:49917/function/api.php?getPolicyInfo=1"

# 3) 验证器跑 PoC + 自动抓包（WSL2 上 dumpcap 需 --iface lo，见报告 §7）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160551.py \
    --target http://127.0.0.1:49917 --cve CVE-2026-160551 --project "$PWD" \
    --capture-port 49917 --iface lo --force --update-manifest

# 4) 单跑 PoC（无抓包）
REPRO_NONCE=manual python3 poc/cve-2026-160551.py --target http://127.0.0.1:49917

# 5) 清理容器
docker rm -f sadfile-w014-lab
```

PoC 为**未认证**请求（不带会话 Cookie）：先做 3 个对照（公开登录页无密钥 / 错误口令被拒 /
无动作参数只返回 302 空 body），再触发 6 类动作（泄露策略 ak/sk、渲染后台首页、重命名文件、
新建+删除存储策略、修改管理员口令并验证新口令可登录后恢复、创建分享并用 `fx.php` 打开分享页），
全部请求带 `X-Repro-Nonce: $REPRO_NONCE`。

## 扩展检索

`nvd-search.sh --seed CVE-2026-160551` → `NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg
keyword=sadfile`。数据源 `nvd-api` + `cveorg`；`source_errors: nvd-web`（网页搜索未解析出 CVE 链接，降级
NVD API keywordSearch），`warnings` 含「使用 CVE.org 种子详情补全 CPE」。命中 1 条即种子本身，
候选 0 条、已选 0 条，**没有候选需要复现**，未创建任何候选文件；候选文档为
`docs/CVE-2026-160551-nvd-candidates.md`。

## 边界与未做事项

- 未测试真实七牛/远程存储的上传下载与文件内容读取（只验证数据库层密钥泄露与数据库层写操作）。
- 未测试 SadFile 1.x；只验证公告指向的 tag 2.0（与 issue #8 中 tag 2.0/master 文件哈希一致）。
- 公告称存储为 S3/MinIO，实际源码只有 qiniu/remote/本地策略，`policy.ak/sk` 为七牛 AccessKey/SecretKey。
- WSL2 的 `dumpcap -i any` 只抓到最前面十几毫秒的包，故交付抓包使用 `--iface lo`；
  dumpcap 收到 SIGINT 时会丢未落盘缓冲，PoC 末尾 `sleep(0.8s)` 让抓包落盘。
- 详细边界见 `REPORT-CVE-2026-160551.md` §7。
