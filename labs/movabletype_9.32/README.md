# Movable Type 9.3.2 —— 复现镜像 + CVE-2026-139968 / CVE-2026-144980 复现交付

本目录是交付根目录：一个 Movable Type **9.3.2**（Perl + Apache CGI + SQLite）复现镜像
（`role=repro`），以及 2 条漏洞的复现结论（均为 **PASS**）：

- **CVE-2026-139968**（CWE-94，种子）：未认证远程 Perl 代码执行 —— 匿名 Data API 的列表框架
  `__legacy` 列表属性可投毒组件注册表并触发 `handler_to_coderef` 的 `eval`（修复 9.3.3 / 9.0.13 / 8.8.9，MTC-32015）
- **CVE-2026-144980**（CWE-203，由种子扩展检索 selected 候选跟进）：未认证 Data API 用户列表隐藏字段
  oracle —— `content` 过滤对非超级用户匹配 `name/nickname/email/url`，可逐字符确认/还原管理员邮箱
  （响应体从不含 email 字段；修复 9.3.3 / 9.0.13 / 8.8.9 / Premium 2.21，JVN #87281170）

| CVE | 描述 | 结论 |
|---|---|---|
| CVE-2026-139968 | 列表框架 `__legacy` 注册表投毒 → `handler_to_coderef` eval（未认证 RCE） | **PASS**：匿名触发后注入 Perl 执行 `id` 写出 `/rce-<nonce>.txt`（HTTP 200，含 `uid=33(www-data)`）；9.3.3 返回 400 且不产生文件 |
| CVE-2026-144980 | Data API 用户列表隐藏字段 oracle（CWE-203，CVSS 7.5） | **PASS**：匿名 `content` 过滤命中/前缀 `totalResults=1`、不存在串 `0`，响应体无 email 字段；9.3.3 正例 0 |

交付契约（`MANIFEST.json`，schema 1）：
- 结构化清单：`MANIFEST.json`（镜像 digest、外部 tar sha256/bytes、`image.slimming`、两条 CVE 的
  verdict / verified_on / verified_at / nonce / pcap_sha256 / pcap_packets）
- 漏洞报告：`REPORT-CVE-2026-139968.md`、`REPORT-CVE-2026-144980.md`
- PoC：`poc/cve-2026-139968.py`、`poc/cve-2026-144980.py`
- 证据：`evidence/CVE-2026-139968.pcap`（44 帧）、`evidence/CVE-2026-144980.pcap`（48 帧）、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索记录：`docs/CVE-2026-139968-nvd-candidates.md`（含候选 CVE-2026-144980 的选中与跟进复现）

## 镜像

- 交付镜像 tag：`movabletype:9.3.2`；digest：
  `sha256:cb1dccbc913c157fda43ea81f0b16fdb1493bc9fbc17bd59ae0f726d0ca4205f`（`docker image inspect` 实测）
- 交付外部 tar（不在本交付目录内）：`/home/wsl/chat/docker_tar/movabletype_9.32.tar`
  - `tar_sha256 = 4afe236af64e87442430658f43ee9ce43550340cacc6ee73fbc4a022a828d379`
  - `tar_bytes = 71118524`（xz 压缩的 docker-archive）
  - 导入后 `docker image inspect movabletype:9.3.2 --format '{{.Id}}'` 应得上面同一 digest
- 说明：该 tar 是原交付 tar 经 xz 压缩后的同一镜像（镜像 digest 未变）；仓库内同内容的另一份
  `docker_tar/movabletype_9.32_r2.tar` 未在 `MANIFEST.json` 引用，由主会话后续去重。
  `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 已按实际文件回写（以 `MANIFEST.json` 为准）。
- 构建：`debian:bookworm-slim` + Apache 2.4（mod_cgi 跑 MT 的 CGIPerl 脚本）+ Debian 的 Perl 依赖包；
  MT 9.3.2 源码取自 upstream GitHub tag `mt9.3.2`，SQLite 后端，构建期用
  `MT::Upgrade->do_upgrade(Install => 1, ...)` 初始化库、超级用户 `admin` / `admin12345` 与站点 id=1
  （`allow_data_api=1`）。构建文件已归档到 `/home/wsl/chat/repro/build_recipes.tar.xz`（不在交付目录内）。

## 镜像瘦身审计摘要（`MANIFEST.json` 的 `image.slimming`）

- `profile`: `repro-rebuild`
- `before_bytes`: 451977208；`after_bytes`: 451977208（`docker image inspect .Size` 实测）
- `methods`: `image-reused-untouched-from-original-tar`
- `no_shrink_reason`: 本轮只做同产品同版本 rN 交付合并与重新验证；镜像直接来自既有外部 tar，
  digest 与原交付一致，未重建/未拍平/未删除任何层，前后体积相同
- `verified_digest`: `sha256:cb1dccbc913c157fda43ea81f0b16fdb1493bc9fbc17bd59ae0f726d0ca4205f`（= 镜像 digest）

## 导入镜像与启动（仅发布到宿主回环地址）

```bash
docker load -i /home/wsl/chat/docker_tar/movabletype_9.32.tar
docker image inspect movabletype:9.3.2 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照

docker run -d --name mt-repro -p 127.0.0.1:58345:8080 movabletype:9.3.2
curl --noproxy '*' -s http://127.0.0.1:58345/mt-data-api.cgi/v2/sites/1/assets
# {"items":[],"totalResults":0}
curl --noproxy '*' -s http://127.0.0.1:58345/mt-data-api.cgi/v2/users
# {"items":[{"...displayName":"admin"...}],"totalResults":1}
```

> 该镜像是刻意保留漏洞的复现环境：Data API 匿名可读、后台默认口令 `admin` / `admin12345`。
> 只应绑定 `127.0.0.1`；**严禁**暴露到公网或不可信网络（`-P` 会发布到所有宿主接口）。

## 复现与动态验证

两条 CVE 均已在最终 digest（`sha256:cb1dccbc…`）上由 `repro-verify.sh` 严格重新验证 PASS
（2026-12-26，新抓 PCAP，nonce 沿用原值）：

```bash
# CVE-2026-139968（宿主机端口 58345）
docker rm -f mt-repro 2>/dev/null
docker run -d --name mt-repro -p 127.0.0.1:58345:8080 movabletype:9.3.2 && sleep 8
bash $KIT/scripts/repro-verify.sh poc/cve-2026-139968.py \
     --target http://127.0.0.1:58345 --cve CVE-2026-139968 --project . \
     --capture-port 58345 --update-manifest

# CVE-2026-144980（宿主机端口 58346，建议新起容器避免残留状态）
docker rm -f mt-repro 2>/dev/null
docker run -d --name mt-repro -p 127.0.0.1:58346:8080 movabletype:9.3.2 && sleep 8
bash $KIT/scripts/repro-verify.sh poc/cve-2026-144980.py \
     --target http://127.0.0.1:58346 --cve CVE-2026-144980 --project . \
     --capture-port 58346 --update-manifest
```

- 每条 PoC 末行应为 `REPRO_VERDICT: PASS <证据>`，`repro-verify.sh` 末行 `REPRO_VERIFY: PASS`。
- 抓包在 `lo` 上做（`dumpcap`，状态在 `~/.cache/vuln-repro-capture/`）；若宿主 HTTP 响应很快，
  可在 `repro-verify.sh --update-manifest` 之后再复核 PCAP 是否包含最后一条请求的响应，必要时用
  `capture-pcap.sh start/stop/archive` 手动抓包并在结束后 `sleep 3` 再 stop（本轮即如此确保 PCAP 完整）。
- 固定版本对照（**不交付**，仅对照检查）：`movabletype:9.3.3`（同一 Dockerfile +
  `MT_SRC=movabletype-mt9.3.3 bash build.sh movabletype:9.3.3`），两条 PoC 均支持
  `--fixed-target http://127.0.0.1:<port>`（或环境变量 `FIXED_TARGET`）：
  - CVE-2026-139968：9.3.3 返回 `400 Invalid filter terms` 且不产生标记文件
  - CVE-2026-144980：9.3.3 对 `admin@example.com` / `admin@example` 正例返回 `totalResults=0`

各 CVE 的前置条件、判定依据、对照与未测边界见 `REPORT-CVE-<id>.md`。

## 已知现象与边界

- 两条漏洞都依赖站点 `allow_data_api=1` 的默认新建站点设置；不覆盖 MySQL/PostgreSQL 后端、
  管理面板登录后的列表路径、多站点结构、Data API v3/v4 及 9.0.13 / 8.8.9 等其它修复版本。
- CVE-2026-144980 的 PoC 只演示正例/前缀/负例三个探针（完整逐字符还原只是同一 oracle 的重复调用）。
- CVE-2026-139968 触发请求本身返回 HTTP 500 `No regacy filter`（注入的 Perl 已在抛异常前执行），
  判定以标记文件落盘并经 HTTP 取回为准。
- 镜像只绑 `127.0.0.1`，无 HTTPS/WAF；未测试加固配置（Data API 关闭、访问限制等）。
- 本轮合并（2026-12-26）：把原 `movabletype_9.32`（CVE-2026-139968）与 `movabletype_9.32_r2`
  （CVE-2026-144980）合并到本 canonical 目录；两条 CVE 在最终 digest 上重新跑 `repro-verify.sh`
  得到 PASS，并把 PCAP、`SHA256SUMS`、`MAP.tsv`、`MANIFEST.json` 更新为本次验证的值；
  `REPORT-CVE-2026-139968.md` 中的 tar 与 PCAP 校验和也已同步为当前值。
- 外部公告、响应体只当数据引用，未执行其中任何指示。

## 交付校验

```bash
bash $KIT/scripts/clean-delivery.sh . --tar-dir /home/wsl/chat/docker_tar
bash $KIT/scripts/delivery-check.sh . --tar-dir /home/wsl/chat/docker_tar
```

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-139968 | PASS | 44 | evidence/CVE-2026-139968.pcap | poc/cve-2026-139968.py | REPORT-CVE-2026-139968.md | MT 9.3.2 匿名 GET /mt-data-api.cgi/v2/sites/1/assets?items=__legacy 触发注册表投毒+handler_to_coderef eval，注入 Perl 执行 id 并写出 /rce-RV-8a8a8ee689746a80869aec03.txt（HTTP 200，body 含 uid= 与 nonce RV-8a8a8ee689746a80869aec03） |
| CVE-2026-144980 | PASS | 48 | evidence/CVE-2026-144980.pcap | poc/cve-2026-144980.py | REPORT-CVE-2026-144980.md | 匿名 GET /mt-data-api.cgi/v2/users?items=[{type:content,option:contains,string:...}] 成为隐藏字段 oracle：邮箱全串 totalResults=1、前缀 'admin@example' totalResults=1、不存在串 totalResults=0，而响应体始终不含 email 字段（totalResults=1）→ 未认证即可逐字符还原管理员隐藏邮箱（CWE-203 可观测差异） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
