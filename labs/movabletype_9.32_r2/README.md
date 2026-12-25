# Movable Type 9.3.2 —— CVE-2026-144980 复现交付（扩展候选）

本目录是交付根目录：一个 Movable Type **9.3.2**（Perl + Apache CGI + SQLite）复现镜像
（`role=repro`）与 1 条扩展候选 CVE 的复现结论（**PASS**）。候选来自上一轮种子 CVE 的扩展检索
（`movable-type` 关键词，见上一轮交付的候选文档），本轮为**跟进候选任务**：
**expand 0 selected (follow-up candidate task)** —— 本轮不再触发新的扩展检索，只复现已选候选。

| CVE | 描述 | 结论 |
|---|---|---|
| CVE-2026-144980 | Data API 用户列表隐藏字段 oracle（CWE-203，CVSS 7.5） | **PASS**：匿名 `content` 过滤成为隐藏邮箱 oracle（正例/前缀 1 条、负例 0 条，响应体无 email 字段）；9.3.3 修复版正例 0 条 |

交付契约（`MANIFEST.json`）：
- 结构化清单：`MANIFEST.json`（schema 1，镜像 digest、tar_sha256/tar_bytes、CVE 的 verdict/证据）
- 漏洞报告：`REPORT-CVE-2026-144980.md`
- PoC：`poc/cve-2026-144980.py`
- 证据：`evidence/CVE-2026-144980.pcap`（PASS 的抓包，含本次 nonce）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`

## 镜像

- 交付镜像 tag：`movabletype:9.3.2`；digest 与 tar 校验和见 `MANIFEST.json`（`image.digest`、
  `image.tar_sha256`、`image.tar_bytes`）。
- 交付 tar：项目根 `movabletype_9.32.tar`。
- 构建（与上一轮同一套配方，可复现）：`debian:bookworm-slim` + Apache 2.4（mod_cgi 跑 MT 的
  CGIPerl 脚本）+ Debian 的 Perl 依赖包；MT 9.3.2 源码取自 upstream GitHub tag `mt9.3.2`，
  SQLite 后端，构建期用 `MT::Upgrade->do_upgrade(Install => 1, ...)` 初始化库、超级用户
  `admin` / `admin12345` 与站点 id=1（`allow_data_api=1`）。构建文件（`Dockerfile`、
  `init-mt.pl`、`mt-config.cgi`、`cgi.conf`、`build.sh`）归档在兄弟目录
  `movabletype_9.32_r2_build/docker/`（不在交付目录内）。
- 固定版本对照（**不交付**，仅用于对照检查）：`movabletype:9.3.3`（同一 Dockerfile +
  `MT_SRC=movabletype-mt9.3.3`），对应 `poc/cve-2026-144980.py --fixed-target`。

## 导入镜像与启动（仅发布到宿主回环地址）

```bash
docker load -i movabletype_9.32.tar
docker image inspect movabletype:9.3.2 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照

docker run -d --name mt-repro -p 127.0.0.1:58346:8080 movabletype:9.3.2
curl --noproxy '*' -sS http://127.0.0.1:58346/mt-data-api.cgi/v2/users
# {"items":[{"...displayName":"admin"...}],"totalResults":1}
```

> 该镜像是刻意保留漏洞的复现环境：Data API 匿名可读、后台默认口令 `admin` / `admin12345`。
> 只应绑定 `127.0.0.1`；**严禁**暴露到公网或不可信网络（`-P` 会发布到所有宿主接口）。

## 复现

```bash
# 动态验证（生成 nonce、抓包、跑 PoC、校验 nonce、回写 MANIFEST）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-144980.py --target http://127.0.0.1:58346 \
     --cve CVE-2026-144980 --project . --capture-port 58346 --update-manifest
```

各 CVE 的前置条件、判定依据、对照与未测部分见对应 `REPORT-CVE-<id>.md`。

## 交付校验

```bash
bash $KIT/scripts/delivery-check.sh .
```

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-144980 | PASS | 48 | evidence/CVE-2026-144980.pcap | poc/cve-2026-144980.py | REPORT-CVE-2026-144980.md | 匿名 GET /mt-data-api.cgi/v2/users?items=[{type:content,option:contains,string:...}] 成为隐藏邮箱 oracle：正例/前缀 totalResults=1、负例 0，响应体无 email 字段；9.3.3 正例 0 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
