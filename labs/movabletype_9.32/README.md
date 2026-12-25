# Movable Type 9.3.2 —— 复现镜像 + CVE-2026-139968 复现交付

本目录是交付根目录：一个 Movable Type **9.3.2**（Perl + Apache CGI + SQLite）复现镜像
（`role=repro`），以及 CVE-2026-139968（CWE-94：未认证远程攻击者可通过列表框架的
`__legacy` 列表属性投毒组件注册表并触发 `handler_to_coderef` 的 `eval`，执行任意 Perl 代码；
修复见 9.3.3 / 9.0.13 / 8.8.9，MTC-32015）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-139968.md`
- PoC：`poc/cve-2026-139968.py`；证据：`evidence/CVE-2026-139968.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-139968-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`movabletype:9.3.2`；digest：`sha256:cb1dccbc913c157fda43ea81f0b16fdb1493bc9fbc17bd59ae0f726d0ca4205f`
- 交付 tar：项目根 `movabletype_9.32.tar`（`tar_bytes=471626752`，`tar_sha256=96d7d7c5a48e1ca55ea79db28adb1b4b088b8aee910d2b26873cf744a5b0ff52`）
- 构建：`debian:bookworm-slim` + Apache 2.4（mod_cgi 跑 MT 的 CGIPerl 脚本）+ Debian 的 Perl 依赖包；
  MT 9.3.2 源码取自 upstream GitHub tag `mt9.3.2`，SQLite 后端，构建期用
  `MT::Upgrade->do_upgrade(Install => 1, ...)` 初始化库、超级用户 `admin` / `admin12345` 与站点 id=1
  （`allow_data_api=1`）
- 构建文件（`Dockerfile`、`init-mt.pl`、`mt-config.cgi`、`cgi.conf`、`build.sh` 及 9.3.2/9.3.3 源码）已归档到
  兄弟目录 `movabletype_9.32_build/docker/`（不在交付目录内）

## 导入镜像与启动（仅发布到宿主回环地址）

```bash
docker load -i movabletype_9.32.tar
docker image inspect movabletype:9.3.2 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照

docker run -d --name mt-repro -p 127.0.0.1:58345:8080 movabletype:9.3.2
curl --noproxy '*' -s http://127.0.0.1:58345/mt-data-api.cgi/v2/sites/1/assets
# {"items":[],"totalResults":0}
```

> 该镜像是刻意保留漏洞的复现环境：Data API 匿名可读、后台默认口令 `admin` / `admin12345`。
> 只应绑定 `127.0.0.1`；**严禁**暴露到公网或不可信网络（`-P` 会发布到所有宿主接口）。

## 复现

```bash
# 抓包一体化校验（生成 nonce、抓包、跑 PoC、校验 nonce、回写 MANIFEST）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-139968.py \
     --target http://127.0.0.1:58345 --cve CVE-2026-139968 --project . \
     --capture-port 58345 --update-manifest
```

对照版为 9.3.3（同一 Dockerfile，`MT_SRC=movabletype-mt9.3.3 bash build.sh movabletype:9.3.3`），
PoC 用 `--fixed-target http://127.0.0.1:<port>`（或环境变量 `FIXED_TARGET`）验证其返回
`400 Invalid filter terms` 且不产生文件。

## 交付校验

```bash
bash $KIT/scripts/delivery-check.sh .
```

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-139968 | PASS | 44 | evidence/CVE-2026-139968.pcap | poc/cve-2026-139968.py | REPORT-CVE-2026-139968.md | MT 9.3.2 匿名 GET /mt-data-api.cgi/v2/sites/1/assets?items=__legacy 触发注册表投毒+handler_to_coderef eval，注入 Perl 执行 id 并写出 /rce-RV-8a8a8ee689746a80869aec03.txt（HTTP 200，body 含 uid= 与 nonce RV-8a8a8ee689746a80869aec03） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
