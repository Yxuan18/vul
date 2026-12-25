# nltk 3.10.0-rc1 —— 7 条 CVE（CVSS 7.5 HIGH）一键复现交付

本目录是 nltk（Python Natural Language Toolkit）7 条 2026 年 CVE 的复现交付：1 个可一键构建的
Docker 复现镜像（角色 `repro`）+ 7 套 PoC / PCAP / 报告 + `MANIFEST.json` 交付契约。

- 交付目录：`/home/wsl/chat/nltk_3.10.0_r3`
- 镜像：`nltk:3.10.0-rc1-r3`（role=`repro`，digest
  `sha256:fdcb16c81af4c7c38e50301ef361e5f8de9ae92fc074ac06670bc2f87072d9fc`）
- 镜像 tar（项目根）：`nltk_3.10.0-rc1-r3.tar`
  （sha256 `829c5c227dacc581199dd4817f09d0e7aee2a11d78c58f89419365a55b1bb2d5`，
  231579648 字节；校验和以 `MANIFEST.json` 为准，不保留 `.tar.sha256` 伴生文件）
- 镜像名按配置约定可加注册表命名空间前缀后推送；交付文件里只记录不带前缀的 tag（敏感字面量不落盘）。
- 构建脚本与构建上下文：工作区兄弟目录 `nltk_3.10.0_r3_build/docker/`
  （`build.sh`、`Dockerfile`、`app/server.py`、`app/runner.py`、`nltk-vuln/`、`nltk-fixed/`）。
  按交付契约，非交付物不留在交付目录，`clean-delivery.sh` 已把它们归档到该兄弟目录。

## 快速开始

```bash
# 1) 载入镜像（或由构建脚本重新构建，见下）
docker load -i nltk_3.10.0-rc1-r3.tar

# 2) 起复现服务（只绑本机回环端口，限 1 CPU / 2GB 内存）
docker run -d --name nltk-r3-svc --cpus 1 --memory 2g --memory-swap 2g \
    -p 127.0.0.1:18431:8080 nltk:3.10.0-rc1-r3
curl --noproxy '*' -sS http://127.0.0.1:18431/health
# -> {"status": "ok", "service": "nltk-api-gateway", "nltk": {"vuln": "3.10.0", "fixed": "3.10.4"}}

# 3) 跑任一条 PoC（断言原文；末行 REPRO_VERDICT: PASS/FAIL/UNVERIFIED）
python3 poc/cve-2026-14599.py --target http://127.0.0.1:18431

# 4) 抓包一体化验证（生成 nonce、抓 18431、归档 evidence/<CVE>.pcap、回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-14599.py \
    --project /home/wsl/chat/nltk_3.10.0_r3 --target http://127.0.0.1:18431 \
    --cve CVE-2026-14599 --capture-port 18431 --update-manifest --timeout 150

# 5) 收尾
docker rm -f nltk-r3-svc
```

`<kit>` = vul 插件的 `kit/` 目录（脚本目录 `kit/scripts/`）。

### 重新构建镜像

```bash
bash /home/wsl/chat/nltk_3.10.0_r3_build/docker/build.sh
# = docker build -t nltk:3.10.0-rc1-r3 + verify-image.sh + export-image.sh（回写 MANIFEST digest/tar）
```

## 漏洞清单（7 条，全部 PASS）

| CVE | 漏洞摘要（组件） | 服务入口 op | 触发要点 | 修复 commit（首次进 tag） |
|---|---|---|---|---|
| CVE-2026-14599 | `sem.logic.Expression.simplify` 嵌套重复 lambda 指数级 beta 归约（CWE-400） | `sem_simplify` | `(\Y.(Y & Y))^24(P(a))` → 2^24 份 | `834f806b`（v3.10.0） |
| CVE-2026-14590 | `corpus.reader.nombank.NombankInstance.parse` 不校验字段，畸形行泄漏内部异常并中止语料迭代（CWE-248） | `nombank_parse` | sentnum=`X` / 参数缺 `-` | `3127e192`（v3.10.0） |
| CVE-2026-14589 | `corpus.reader.propbank.PropbankInstance.parse` 不校验字段，畸形行泄漏内部异常并中止语料迭代（CWE-248） | `propbank_parse` | sentnum=`X` / inflection=`xxxxx` / 参数缺 `-` | `21e5219e`（v3.10.0） |
| CVE-2026-14577 | `metrics.aline.align` 语音对齐 O(n*m) 相似度矩阵 + 无深度上限递归（CWE-674/407） | `aline_align` | `"a"*520` 对 `"a"*520` | `375841ce`（v3.10.3） |
| CVE-2026-12837 | `translate.api.Alignment.fromstring` 按最大左下标稠密分配（CWE-770） | `alignment_parse` | `0-0 100000000-1` | `f455b85a`（v3.10.0） |
| CVE-2026-12829 | `sentiment.vader.polarity_scores` 的 `list.index` 二次扫描（CWE-407/828） | `vader_polarity` | 213KB 互异词文本 | `c04f6d88`（v3.10.0） |
| CVE-2026-12637 | `tokenize.texttiling.TextTilingTokenizer.tokenize` 段落分隔 regex 二次回溯（CWE-1333） | `texttiling_tokenize` | `intro` + 80000 空格 + 单 `\n` | `b0d8588f`（v3.10.4） |

每条 CVE 一条记录：`MANIFEST.json` → `cves[]`；三件套为 `poc/cve-<id>.py`、`evidence/CVE-<id>.pcap`、
`REPORT-CVE-<id>.md`（报告含 §对照/触发、PCAP 摘要、PoC 断言原文、未测边界）。

## 复现环境

- 基础镜像 `docker.1ms.run/library/python:3.12-slim`；`/opt/venv` 装 click / joblib / regex / tqdm /
  defusedxml / numpy。
- 两套 NLTK **源码树**并列安装（逐字节取自 git tag，未打补丁）：
  - `/opt/nltk-vuln` = tag `v3.10.0-rc1`（受影响；该 tag 的 `nltk/VERSION` 为 `3.10.0`，所以 `/health`
    里 `vuln` 报 `3.10.0`）
  - `/opt/nltk-fixed` = tag `v3.10.4`（含全部 7 条修复）
- 服务 `/opt/app/server.py`（标准库 `http.server`，容器端口 8080）暴露：
  - `GET /health` → 服务状态 + 两套 nltk 版本
  - `POST /api/v1/nltk` → body `{"op":"...","version":"vuln"|"fixed","params":{...},"timeout":<秒>}`；
    每个请求 fork 一个子进程 `/opt/app/runner.py`（`RLIMIT_AS=1536MiB` + `start_new_session`），
    超时用 `SIGKILL` 杀子进程组，响应带 `timed_out` / `elapsed_secs` / `error` / `traceback_tail`。
    无界循环表现为「到期限未返回」，无界分配表现为 `MemoryError`，不会拖垮服务进程。
- 不依赖 `nltk_data` 下载：语料/词典文件都在容器内临时目录逐次生成，并把该目录 `append` 到
  `nltk.data.path`（3.10.4 的 `nltk.pathsec` 沙箱要求）。
- 容器启动必须限制资源并只绑回环：`--cpus 1 --memory 2g --memory-swap 2g -p 127.0.0.1:18431:8080`。
  **禁止 `--network host`、禁止发布到公网/不可信网络**（镜像无鉴权、故意包含 DoS 触发面）。

## 版本与修复边界

| 修复 commit | 进 tag 情况（`git tag --contains`） |
|---|---|
| 834f806b（14599）、3127e192（14590）、21e5219e（14589）、c04f6d88（12829）、f455b85a（12837） | v3.10.0 及之后所有 3.10.x |
| 375841ce（14577 aline） | v3.10.3、v3.10.4（3.10.0–3.10.2 仍受影响） |
| b0d8588f（12637 texttiling） | 仅 v3.10.4 |

- 公告把前 6 条标为 `3.10.0-rc1`，第 7 条（12637）标为 `3.10.0`。本批统一用 tag `v3.10.0-rc1`
  作为受影响树（该 regex 在 rc1 是普通 `re` 版本，3.10.0 换成 possessive 量词后仍 O(n^2)），
  用 tag `v3.10.4` 作为含全部修复的对照树。
- 每条 CVE 的详情与公告/实测差异见对应 `REPORT-CVE-<id>.md`（尤其 14589/14590：修复把内部异常统一为
  文档化的 `Badly formatted ... line` ValueError，**未**让 `instances()` 跳过畸形行）。

## 扩展复现（expand）

**expand 0 selected (multi-CVE seed)** —— 本轮是同一产品的多 CVE 种子（7 条），按流程不触发
NVD / CVE.org 关键词扩展，因此没有候选文档（`docs/` 为空）。

## 交付与门禁

- 结构门禁：`bash <kit>/scripts/delivery-check.sh /home/wsl/chat/nltk_3.10.0_r3`
- 归档清理（先归档到兄弟 `nltk_3.10.0_r3_build/`，不删除）：`bash <kit>/scripts/clean-delivery.sh /home/wsl/chat/nltk_3.10.0_r3`
- 动态验证：每条 CVE 均已用 `repro-verify.sh`（`--capture-port 18431 --update-manifest`）跑过，
  末行 `REPRO_VERIFY: PASS`；PCAP 原始字节包含本次 nonce（`MANIFEST.json` 的 `nonce` 字段）。

## 验证环境记录（本次）

- 容器：`nltk-r3-svc`（`--cpus 1 --memory 2g --memory-swap 2g -p 127.0.0.1:18431:8080`），
  验证完成后已 `docker rm -f`。
- 抓包：`dumpcap`（iface `any`，filter `tcp port 18431`），元数据见 `evidence/MAP.tsv`，
  校验和见 `evidence/SHA256SUMS`。
- 注意：`evidence/MAP.tsv` 的 `nonce` 列记录的是抓包助手 `capture-pcap.sh start` 生成的 nonce；
  与本次 PoC 运行绑定、写进 `MANIFEST.json` 且在 PCAP 中可检索到的是 `cves[].nonce`
  （`RV-...`，PoC 通过 `REPRO_NONCE` 放进每个请求的 `X-Repro-Nonce` 头）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-14599 | PASS | 81 | evidence/CVE-2026-14599.pcap | poc/cve-2026-14599.py | REPORT-CVE-2026-14599.md | nltk 3.10.0-rc1 Expression.simplify 对嵌套重复 lambda (\Y.(Y & Y))^24(P(a)) 指数级 beta 归约：8s 期限未返回被终止（timed_out）；3.10.4 同一表达式立即抛 ValueError MAX_SIMPLIFY_SIZE(10000) 拒绝；对照普通归约与 depth=5 两版本一致 |
| CVE-2026-14590 | PASS | 129 | evidence/CVE-2026-14590.pcap | poc/cve-2026-14590.py | REPORT-CVE-2026-14590.md | nltk 3.10.0-rc1 NomBank 解析器不校验字段：非数字 sentnum 抛内部 ValueError invalid literal for int()、无 '-' 参数抛 not enough values to unpack，NombankCorpusReader.instances() 遇单行畸形整份迭代中止；3.10.4 同一输入统一为 ValueError: Badly formatted nombank line；合法行与 2 条合法语料两版本一致 |
| CVE-2026-14589 | PASS | 162 | evidence/CVE-2026-14589.pcap | poc/cve-2026-14589.py | REPORT-CVE-2026-14589.md | nltk 3.10.0-rc1 PropBank 解析器不校验字段：非数字 sentnum 抛内部 ValueError invalid literal for int()、畸形 inflection 抛 Bad propbank inflection string、无 '-' 参数抛 not enough values to unpack，PropbankCorpusReader.instances() 遇单行畸形整份迭代中止；3.10.4 同一输入统一为 ValueError: Badly formatted propbank line；合法行与 2 条合法语料两版本一致 |
| CVE-2026-14577 | PASS | 77 | evidence/CVE-2026-14577.pcap | poc/cve-2026-14577.py | REPORT-CVE-2026-14577.md | nltk 3.10.0-rc1 nltk.metrics.aline.align 相似度矩阵二次耗时（n=96 0.565s -> n=192 1.726s，比值 3.05），n=520 在 8s 期限未返回被终止（timed_out）；3.10.4 同一输入立即抛 ValueError MAX_ALIGN_INPUT_LEN(512)；对照 pata/bata 两版本对齐一致 |
| CVE-2026-12837 | PASS | 62 | evidence/CVE-2026-12837.pcap | poc/cve-2026-12837.py | REPORT-CVE-2026-12837.md | nltk 3.10.0-rc1 Alignment.fromstring('0-0 100000000-1') 首次 __getitem__ 时 _build_index 按最大左下标分配稠密列表 -> MemoryError（约 8.7s，RLIMIT_AS 截断）；3.10.4 稀疏索引同一输入 2 个 pair、range=[0,1]、索引 0.000s；对照 0-0 1-1 两版本一致 |
| CVE-2026-12829 | PASS | 69 | evidence/CVE-2026-12829.pcap | poc/cve-2026-12829.py | REPORT-CVE-2026-12829.md | nltk 3.10.0-rc1 VADER polarity_scores 对互异词文本二次耗时（n=16000 1.81s -> n=32000 7.44s，212889 字节，比值 4.10），单请求即可占满一个 CPU 核数秒；3.10.4 同一输入 0.826s（提速 9.0 倍）；对照小文本两版本分数一致 |
| CVE-2026-12637 | PASS | 79 | evidence/CVE-2026-12637.pcap | poc/cve-2026-12637.py | REPORT-CVE-2026-12637.md | nltk 3.10.0-rc1 TextTilingTokenizer.tokenize 段落分隔 regex 二次回溯（spaces=20000 1.054s -> spaces=40000 3.033s，比值 2.88），spaces=80000 在 8s 期限未返回被终止；3.10.4 同一输入 0.213s 完成并分 3 段；对照正常文档两版本一致 |

总计 7 条：PASS=7 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
