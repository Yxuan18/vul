# ThinkCMF 8.0.1 漏洞复现交付（种子 CVE-2026-160076 + 3 条同产品扩展候选）

本目录是针对 **ThinkCMF 8.0.1**（`thinkcmf/thinkcmf` tag `v8.0.1`，内含 `thinkcmf/cmf-install`
v8.0.2、`thinkcmf/cmf-api`）的可复现环境与证据：种子 `CVE-2026-160076`（安装向导 dbprefix 代码注入
→ RCE）以及由其 NVD/CVE.org 关键词扩展选中的 3 条同产品候选（均复现成功）。详见各
`REPORT-CVE-*.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、4 条 CVE 的结论/证据/nonce/PCAP 绑定） |
| `REPORT-CVE-2026-160076.md` | 种子：安装向导 `dbprefix` 代码注入 → RCE（PASS） |
| `REPORT-CVE-2026-111352.md` | 扩展候选：cmf-api 后台 REST API 权限校验 fail-open（PASS） |
| `REPORT-CVE-2026-160075.md` | 扩展候选：`__TABLE__.user_type` 越权改自身 user_type（PASS） |
| `REPORT-CVE-2026-102771.md` | 扩展候选：邮件模板 `templatePut` → `View::display` SSTI → RCE（PASS） |
| `poc/cve-2026-*.py` | 4 条独立 PoC（末行 `REPRO_VERDICT: PASS ...`；均含对照组） |
| `evidence/CVE-2026-*.pcap` | 4 份本次验证抓包（nonce 绑定本次运行） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-160076-nvd-candidates.md` | 扩展检索候选文档（19 命中 / 18 候选 / 3 selected） |
| `README.md` | 本文件 |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机 `/home/wsl/chat/docker_tar/`，文件名
`*.tar` 自发现，本文档不写具体文件名）；校验和以 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 为准（没有 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag：`thinkcmf:8.0.1-night008`；镜像 digest：
  `sha256:0c853211a6fdd2d7dd7877a789bead775b3a3a2282fc27208d76fb5c6a40d3c2`
  （`docker image inspect thinkcmf:8.0.1-night008 --format '{{.Id}}'`）。
- 大小：324,872,610 bytes；外部 tar：332,684,800 bytes，
  sha256 `e6b3b89b2aa5a4952b89ca7105262452e60895da284eb729cf0665e4d12c8045`。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 导入后镜像名：thinkcmf:8.0.1-night008
  ```

- 内容：Debian 13.8 (`trixie-slim`) + Apache 2.4.72（`DocumentRoot /var/www/html/public`，
  启用 rewrite/headers/setenvif、`AllowOverride All`）+ mod_php **PHP 8.2.37**
  （pdo_mysql / mysqli / gd / zip / mbstring / curl）+ **MariaDB 11.8.9**（仅监听 127.0.0.1:3306）
  + ThinkPHP 8.0.4 + ThinkCMF **8.0.1 上游源码原样**（tag `v8.0.1`，commit
  `a7cd8873af2c9f3083319ad738fc6aea11f89cb0`，`vendor/` 含 `cmf-install` **v8.0.2**）。
  应用源码未改一行；只有 Apache/PHP 运行配置与 MySQL lab 账号是构建时加的。
- 容器以 root 运行 `entrypoint`（后台起 MariaDB、前台 Apache），web 进程为 `www-data`；
  不需要任何特权（无 `--privileged` / `--cap-add` / `--device` / docker.sock 挂载）。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 917,616,211 bytes（同 Dockerfile 的单阶段基线变体，`SLIM=0`）→ after 324,872,610 bytes
  （**-64.6%**）；方法：多阶段构建（builder 编译 PHP 扩展，运行镜像换成 debian-trixie-slim，
  只 COPY php 二进制/libphp.so/扩展及其 ldd 依赖库）、`--no-install-recommends` + 同层清 apt
  lists/缓存、删 docs/man/info/locale、`COPY --chown` 不产生额外层、清 MariaDB 初始数据目录
  （entrypoint 运行时初始化）。
- 初始状态：**未安装态**（无 `data/install.lock`、无 `data/config/database.php`）。镜像里只预建了
  一个空库 `cmf` 与 lab DB 账号；Web 安装向导可用。PoC 首次运行会通过安装向导把站点装好
  （数据写在容器内，`docker rm` 即丢）。

## 启动与访问

```bash
docker run -d --name thinkcmf-lab -p 127.0.0.1::80 thinkcmf:8.0.1-night008
PORT=$(docker port thinkcmf-lab 80/tcp | head -1 | sed 's/.*://')   # 例如 127.0.0.1:32828
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' \
     "http://127.0.0.1:$PORT/install/index/index"     # 未安装态 200（页面标题 ThinkCMF安装）
```

- 每次重新创建容器端口都会变，端口请用 `docker port <容器名> 80/tcp` 现查。
  `docker run -d -P` 会把 80 端口发布到宿主**所有**接口；本机实验建议像上面这样只绑 `127.0.0.1`。
- 容器健康检查也是 `GET /install/index/index`（未安装态 200；安装完成后该 URL 变成
  “网站已经安装”的跳转页，仍返回 200）。

## 默认凭据（lab）

| 用途 | 值 | 说明 |
|---|---|---|
| 安装向导管理员（站点建好后） | `admin` / `Passw0rd!123` / `admin@example.com` | 安装向导 `step4` 表单里填的管理员；PoC 的 Web 安装流程就是用它 |
| MariaDB 用户 | `cmf` / `CmfLabPass2026` | 仅监听 127.0.0.1:3306；`GRANT ALL ON *.* WITH GRANT OPTION`（安装向导要 CREATE DATABASE） |
| MariaDB root | 无口令，仅 unix socket | 容器内 `mariadb --socket=/run/mysqld/mysqld.sock -u root` |

PoC 可用环境变量覆盖 lab 值：`CMF_DB_HOST/CMF_DB_PORT/CMF_DB_USER/CMF_DB_PASS`、
`CMF_ADMIN_PASS`（默认与上表一致）。

## 一键验证

```bash
# 种子（未安装态直接跑；会注入 dbprefix 并在 webroot 写探针后回读）
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-160076.py --target "http://127.0.0.1:$PORT"
# 扩展候选（首跑会自动走完 Web 安装向导；之后重复跑也没问题）
REPRO_NONCE=RV-manual02 python3 poc/cve-2026-111352.py --target "http://127.0.0.1:$PORT"
REPRO_NONCE=RV-manual03 python3 poc/cve-2026-160075.py --target "http://127.0.0.1:$PORT"
REPRO_NONCE=RV-manual04 python3 poc/cve-2026-102771.py --target "http://127.0.0.1:$PORT"
```

每条最后一行应为 `REPRO_VERDICT: PASS <证据>`（退出码 0）。受控验证（抓包 + nonce 绑定 + 回写
MANIFEST）用 `<kit>/scripts/repro-verify.sh`，**注意抓包过滤参数**（见下）：

```bash
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' thinkcmf-lab)
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160076.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-160076 --capture-filter "host $CIP and tcp port 80" --iface any \
    --project . --update-manifest --force
```

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160076 | PASS | 296 | evidence/CVE-2026-160076.pcap | poc/cve-2026-160076.py | REPORT-CVE-2026-160076.md | ThinkCMF 8.0.1 安装流程 step4→setDbConfig 将 dbprefix 注入 data/config/database.php，GET / 触发 shell_exec('id') 并经 /rce_probe_RV-bb94d0a2f06271796933ff77_5b1205.txt 回读 uid=33(www-data) gid=33(www-data); 对照（dbprefix=cmf_）探针保持 404、注入前 404 |
| CVE-2026-111352 | PASS | 1394 | evidence/CVE-2026-111352.pcap | poc/cve-2026-111352.py | REPORT-CVE-2026-111352.md | ThinkCMF 8.0.1 cmf-api 受限管理员(uid=3, user_type=1, 角色2权限=0)通过 Auth::check fail-open 调用 GET /api/admin/users 成功并读到 admin@example.com，再 PUT /api/admin/roles/2/authorize 把角色2授权 0->156 条；对照：无 token/普通用户均 10001 登录已失效、触发前角色2权限=0 |
| CVE-2026-160075 | PASS | 264 | evidence/CVE-2026-160075.pcap | poc/cve-2026-160075.py | REPORT-CVE-2026-160075.md | ThinkCMF 8.0.1 普通用户(uid=7, user_type=2) 经 POST /api/user/profile/userInfo 提交 {"__TABLE__.user_type":"1"} 绕过 field() 白名单把自身 user_type 2->1，随后同一 token GET /api/admin/users 由 10001 登录已失效变为 success；对照：裸 user_type 字段被拒(user_type 仍 2)、白名单字段 user_nickname 可改 |
| CVE-2026-102771 | PASS | 30 | evidence/CVE-2026-102771.pcap | poc/cve-2026-102771.py | REPORT-CVE-2026-102771.md | ThinkCMF 8.0.1 管理员 token 经 PUT /api/admin/mail/template 写入 {:file_put_contents(...shell_exec('id'))} 模板，POST /api/user/verification_code/send 触发 View::display 渲染并执行，/rce_probe_RV-08ba72e40e37e3b1dafb3631_49fa5e.txt 回读 uid=33(www-data) gid=33(www-data); 对照良性模板探针仍 404、无 token 被拒 10001 |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 已知现象 / 容易踩的坑

1. **抓包过滤不能按宿主端口**：本机 Docker 的端口发布是内核 DNAT 到 `docker0` 桥
   （`127.0.0.1:<宿主端口>` → `<容器IP>:80`），在 `lo` 上或按宿主端口过滤实测 **0 帧**；必须用
   `--capture-filter "host $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' <容器>) and tcp port 80" --iface any`。
2. **dumpcap 在 `any` 上启动后约 2–3 秒才稳定收包**：很短的 PoC 直接跑容易抓 0 帧（`repro-verify`
   报“抓包停止/校验失败（0 帧）”）。PoC 里已加启动等待（`time.sleep`）；若仍报 0 帧，重试即可。
3. **安装向导 `step4` 的 dbname 不能填已存在的库**：entrypoint 预建了空库 `cmf`，填 `cmf` 会让
   `CREATE DATABASE IF NOT EXISTS` 返回 0 而被判失败（提示“数据库安装完成!”界面上其实表现为失败）；
   PoC 用 `cmf_<随机token>`。
4. **安装向导 4 号页面要求 `manager_pwd` 6–32 位**（PoC 用 `Passw0rd!123`）。
5. 未安装态访问 `/` 会 302 到 `/?s=install`；装好后 `/` 200（门户首页）。
6. 验证码邮件发送 `POST /api/user/verification_code/send` 因镜像**未配置 SMTP** 最终返回 HTTP 500
   （发信阶段报错）；`CVE-2026-102771` 的模板渲染/代码执行发生在发信之前，不影响验证。
7. `GET /api/user/profile/userInfo?field=user_type`（单字段）在 PHP 8 下会 500
   （框架 `value()` 收到数组 TypeError），与漏洞无关，PoC 不使用它。
8. `php -l` 可用来核对被污染的 `data/config/database.php` 仍是合法 PHP：
   `docker exec thinkcmf-lab php -l /var/www/html/data/config/database.php`。
9. 安装完成会写 `data/install.lock`，此后安装向导报“网站已经安装”（种子漏洞面随之关闭）。
10. 重新 `docker run` 得到的是干净未安装镜像；`docker rm` 后数据全部丢失。

## 安全声明

- 镜像内置**弱默认口令**（`admin` / `Passw0rd!123`、数据库 `cmf` / `CmfLabPass2026`、root
  unix-socket 免密），且 `docker run -P` 默认把 80 端口发布到宿主所有接口。
  **严禁把该容器暴露到公网或任何不可信网络**；只在本机 `127.0.0.1` 绑定端口做验证。
- 本环境仅用于漏洞复现与验证，勿用于生产。

## 这个环境不展示什么（边界）

- 只搭了 **ThinkCMF 8.0.1**（cmf-install v8.0.2 / cmf-api 同仓库 vendor 版本）。公告里同列的
  5.1.5、6.0.8 分支以及 8.0.7 等**未搭环境、未实测**。
- 3 条扩展候选的 PoC 中，“超管账号创建受限管理员/测试用户”、“清空角色 2 权限”属于**环境准备**
  （全新安装只有 uid=1 超管），不是漏洞利用链的一部分；各报告 §2 有明确说明。其中
  `CVE-2026-160075` 的“提权后调用 admin REST”还叠加依赖 `CVE-2026-111352` 的 fail-open。
- 未配置 SMTP：`CVE-2026-102771` 只证明了模板渲染阶段的代码执行与探针回读，未验证邮件正文投递。
- 种子 `CVE-2026-160076` 只走到 `install/index/setDbConfig` 即触发 RCE，未跑完安装向导的
  `migrate/setSite/installTheme/...` 后续步骤（扩展候选的 PoC 里才走完整安装向导）。
- 镜像初始未安装：所有 PoC 都会在首次运行时改变容器状态（写 `data/config/database.php`、
  写 `data/install.lock`、建用户/授权等）。需要干净状态请重新 `docker run`。
- 构建材料（Dockerfile、entrypoint、上游源码树、work/ 下的探索脚本与 nvd-search 原始 JSON）不在
  本交付目录，归档在兄弟目录 `thinkcmf_8.0.1_build/`（由 `clean-delivery.sh` 移出）。
