# nltk 3.9.4 —— 复现镜像 + 13 条 2026 年 NLTK 漏洞（DoS / 未捕获异常 / ReDoS）复现交付

本目录是交付根目录。包含一个基于 PyPI `nltk==3.9.4` 的最小可复现环境（`role=repro`，一个「NLTK API 网关」
最小 HTTP 服务，把每个请求转发到真实 `nltk` 公开 API 调用）与 13 条漏洞复现三件套（PoC / PCAP / 报告）。
镜像内同时安装修复版 `nltk==3.10.4`，同一 payload 可在同一容器内做「受影响 vs 已修复」对照。

## 版本与修复边界（判定依据）

13 条公告都写 “NLTK version 3.10.0-rc1 / up to 3.10.0-rc1”，而 PyPI 上没有 `3.10.0rc1`。逐个核对公告
remediation 里的 `nltk/nltk` 修复 commit 所在 tag（tag 时间：v3.10.0-rc1 = 2026-06-11，v3.10.0-rc2 /
v3.10.0 = 2026-07-05，3.9.4 = 2026-03-24，v3.10.4 = 2026-10-21）：

- 11 条的修复 commit 落在 **v3.10.0-rc2 / v3.10.0**（12929 / 14576 / 14578 / 14579 / 14588 / 14591 /
  14593 / 14594 / 14598 / 15363 / 15364）。
- 2 条的修复（`47e236e9` skipgrams #3784、`5c4c0d3f` Hungarian stemmer #3785）只落在 **v3.10.4**，
  即 **3.10.0–3.10.3 仍受 CVE-2026-14595 / CVE-2026-14597 影响**。
- PyPI 上**最新可安装的受影响版本是 `3.9.4`**：`git diff 3.9.4 v3.10.0-rc1 -- <14 个相关文件>` 全为空，
  即 3.9.4 与报告所指的 `v3.10.0-rc1` 在这些文件上逐字节相同。故本交付以 **`nltk==3.9.4` 为受影响版本**，
  **`nltk==3.10.4` 为修复对照版本**（13 条全部已修复）。

逐 commit 的对照表见 `docs/CVE-2026-12929-nvd-candidates.md`（同文件也记录「多 CVE 种子 → 未做 NVD/CVE.org
扩展」的决定：`expand 0 selected (multi-CVE seed)`）。

## 13 条漏洞

| CVE | 类型 | 组件 | 结论 |
|---|---|---|---|
| CVE-2026-12929 | DoS（二次复杂度，CWE-407/770） | `meteor_score.single_meteor_score` word aligner | PASS |
| CVE-2026-14576 | DoS / 崩溃（CWE-674/400） | `ResolutionProver.prove()`、`TableauProver.prove()` | PASS |
| CVE-2026-14578 | 未捕获异常（CWE-476） | `CHILDESCorpusReader.convert_age()` | PASS |
| CVE-2026-14579 | 未捕获异常（CWE-20/248） | CMUdict / CoNLL 语料读取器 | PASS |
| CVE-2026-14588 | 未捕获异常 + DoS（CWE-20/407） | `lepor.alignment()` | PASS |
| CVE-2026-14591 | 除零（CWE-369） | `segmentation.pk()` | PASS |
| CVE-2026-14593 | DoS（二次复杂度） | `segmentation.windowdiff()` / `pk()` | PASS |
| CVE-2026-14594 | DoS（二次复杂度） | `Tree.un_chomsky_normal_form()` | PASS |
| CVE-2026-14595 | DoS（组合爆炸） | `nltk.util.skipgrams()` | PASS |
| CVE-2026-14597 | 未捕获异常（CWE-248） | `HungarianStemmer.stem("")` | PASS |
| CVE-2026-14598 | ReDoS（CWE-1333） | `TokenSearcher.findall()` / `Text.findall()` | PASS |
| CVE-2026-15363 | DoS（二次复杂度） | `CategorizedMarkdownCorpusReader` blockquote/list reader | PASS |
| CVE-2026-15364 | DoS（二次复杂度） | `gdfa.grow_diag_final_and()` | PASS |

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、13 条 CVE 条目、每条 nonce 与 PCAP 绑定）
- 漏洞报告：`REPORT-CVE-*.md`（13 份）
- PoC：`poc/cve-*.py`（13 份，共用同一 HTTP 网关与 `X-Repro-Nonce` 约定）
- 证据：`evidence/CVE-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-12929-nvd-candidates.md`（版本/修复边界与未扩张说明）
- 镜像 tar：`nltk_3.9.4-r2.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-12929 | PASS | 83 | evidence/CVE-2026-12929.pcap | poc/cve-2026-12929.py | REPORT-CVE-2026-12929.md | nltk 3.9.4 METEOR word aligner 无共同 token 时二次耗时（n=4000 1.49s -> n=8000 6.44s，比值 4.3），n=12000 在 4s 期限被终止；3.10.4 同一输入 0.276s 完成 |
| CVE-2026-14576 | PASS | 103 | evidence/CVE-2026-14576.pcap | poc/cve-2026-14576.py | REPORT-CVE-2026-14576.md | nltk 3.9.4 两个一阶 prover 的 prove() 无时间/深度上限：ResolutionProver 对 40 条链的传递闭包 5s 未返回被终止；TableauProver 对 all x.exists y.succ(x,y) 抛未捕获 RecursionError；3.10.4 两者分别以 TIMEOUT=2s 返回 false 与以深度上限返回 false |
| CVE-2026-14578 | PASS | 107 | evidence/CVE-2026-14578.pcap | poc/cve-2026-14578.py | REPORT-CVE-2026-14578.md | nltk 3.9.4 CHILDESCorpusReader.convert_age('garbage') 抛出未捕获 AttributeError: 'NoneType' object has no attribute 'group'（re.match 返回 None 后直接 .group(1)）；3.10.4 对 'garbage'/''/'P2Y' 抛清晰的 ValueError: Cannot convert age，合法 'P2Y10M' 两版本均为 34 |
| CVE-2026-14579 | PASS | 153 | evidence/CVE-2026-14579.pcap | poc/cve-2026-14579.py | REPORT-CVE-2026-14579.md | nltk 3.9.4 语料读取器未校验行形状：CMUdict 遇空白行抛 IndexError: list index out of range、CoNLL chunk tag BADCHUNK 抛 ValueError: not enough values to unpack、合法连字符类型 B-NP-SBJ 抛 too many values to unpack、parsed_sents 缺 '*' 抛解包错误；3.10.4 跳过空白行读全 2 条并对畸形 tag 给出 Malformed chunk/parse tag 校验错误、B-NP-SBJ 正常解析 |
| CVE-2026-14588 | PASS | 101 | evidence/CVE-2026-14588.pcap | poc/cve-2026-14588.py | REPORT-CVE-2026-14588.md | nltk 3.9.4 LEPOR alignment()：hyp token 'the' 在 ref ['the','cat','the'] 出现两次时抛 IndexError: list assignment index out of range；低重叠输入二次耗时（n=10000 0.88s -> n=20000 3.10s），n=35000 在 4s 期限被终止；3.10.4 返回 [3] 且 n=35000 为 0.045 s |
| CVE-2026-14591 | PASS | 77 | evidence/CVE-2026-14591.pcap | poc/cve-2026-14591.py | REPORT-CVE-2026-14591.md | nltk 3.9.4 pk() 在参考分段不含边界符 '1' 且 k=None 时计算 len(ref)/(ref.count('1')*2.0) 触发 ZeroDivisionError: division by zero（ref='00000'/'0000000000' 均复现）；3.10.4 以 max(count,1) 计算窗宽并返回有限值 |
| CVE-2026-14593 | PASS | 156 | evidence/CVE-2026-14593.pcap | poc/cve-2026-14593.py | REPORT-CVE-2026-14593.md | nltk 3.9.4 segmentation 指标每步重算窗口切片计数，呈二次耗时：pk n=100000 1.37s / n=200000 超 3s 被终止（fixed 0.029 s）；windowdiff n=100000 1.77s / n=200000 超 3s 被终止（fixed 0.034 s） |
| CVE-2026-14594 | PASS | 89 | evidence/CVE-2026-14594.pcap | poc/cve-2026-14594.py | REPORT-CVE-2026-14594.md | nltk 3.9.4 Tree.un_chomsky_normal_form() 对深右分支 CNF 树二次耗时（n=1000 0.89s -> n=2000 3.54s，比值 4.0），n=5000 在 4s 期限被终止；3.10.4 单趟折叠 n=5000 仅 0.007 s（叶子数 5002），且 fromstring 对超深树以 MAX_TREE_DEPTH 拒绝 |
| CVE-2026-14595 | PASS | 77 | evidence/CVE-2026-14595.pcap | poc/cve-2026-14595.py | REPORT-CVE-2026-14595.md | nltk 3.9.4 skipgrams 无参数上界：seq=60,n=10,k=50（每窗口 C(59,9)=12,565,671,261 个组合）在 4s 期限未返回被终止；3.10.4 以 ValueError: Skipgram parameters ... exceed the maximum allowed combinations per window 立即拒绝；低于阈值（888,030/窗口）时两版本均产出 3,108,105 个 |
| CVE-2026-14597 | PASS | 53 | evidence/CVE-2026-14597.pcap | poc/cve-2026-14597.py | REPORT-CVE-2026-14597.md | nltk 3.9.4 HungarianStemmer().stem('') 抛未捕获 IndexError: string index out of range；3.10.4 空字符串守卫返回 ''，非空词 'alma' 两版本均为 'alm' |
| CVE-2026-14598 | PASS | 79 | evidence/CVE-2026-14598.pcap | poc/cve-2026-14598.py | REPORT-CVE-2026-14598.md | nltk 3.9.4 TokenSearcher.findall('<a>*<b>') 在 'a' 长序列（无 b）上二次重扫：n=10000 1.00s -> n=20000 3.37s（比值 3.4），n=50000 在 4s 期限被终止；3.10.4 改用 regex 引擎 + timeout，n=50000 仅 0.001 s |
| CVE-2026-15363 | PASS | 127 | evidence/CVE-2026-15363.pcap | poc/cve-2026-15363.py | REPORT-CVE-2026-15363.md | nltk 3.9.4 CategorizedMarkdownCorpusReader 的 blockquote/list reader 每个顶层块调用 tokens.index() 全表扫描（O(n^2)）：blockquotes count=1000 0.93s -> 2000 3.85s（比值 4.2），count=3000 在 3s 期限被终止；lists count=2500 在 4s 期限被终止；3.10.4 两 reader 均线性完成（3000 块 / 2500 列表 <0.5s） |
| CVE-2026-15364 | PASS | 77 | evidence/CVE-2026-15364.pcap | poc/cve-2026-15364.py | REPORT-CVE-2026-15364.md | nltk 3.9.4 grow_diag_final_and(L, L, '0-0', '0-0') 每轮重扫 L x L 网格：L=3000 2.42s -> L=6000 12.07s（比值 5.0），L=10000 在 4s 期限被终止；3.10.4 改为遍历对齐/并集点，L=10000 仅 0.0 s |

总计 13 条：PASS=13 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum nltk_3.9.4-r2.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i nltk_3.9.4-r2.tar
docker image inspect --format '{{.Id}}' nltk:3.9.4-r2   # 应等于 MANIFEST 的 image.digest
```

## 镜像构成（一键启动的复现环境）

- 基础镜像 `python:3.12-slim`（经本机加速器 `docker.1ms.run` 拉取）。
- `/opt/venv`：运行时依赖 `click==8.5.1`、`joblib==1.6.0`、`regex==2026.12.23`、`tqdm==4.70.2`、
  `defusedxml==0.7.1`、`markdown-it-py==4.4.0`、`mdit-plain==1.0.1`、`mdit-py-plugins==0.8.0`、`PyYAML==6.0.5`。
- 两套 NLTK 并存（同一 venv，通过 `--target` 分目录安装，服务按 `version` 字段选用）：
  - `/opt/nltk-vuln` = `nltk==3.9.4`（受影响）
  - `/opt/nltk-fixed` = `nltk==3.10.4`（修复对照，含全部 13 条修复）
- `/opt/app/server.py`：「NLTK API 网关」（标准库 `http.server`，端口 `APP_PORT=8080`，无认证）：
  - `GET /health` → `{"status":"ok","service":"nltk-api-gateway","nltk":{"vuln":"3.9.4","fixed":"3.10.4"}}`
  - `POST /api/v1/nltk` → body `{"op": "<操作>", "version": "vuln"|"fixed", "params": {...}, "timeout": <秒>}`
    （`timeout` 默认 10s，上限 55s）。每个请求 fork 一个子进程跑 `/opt/app/runner.py`
    （`start_new_session` + `RLIMIT_AS=1024MB` + `RLIMIT_CORE=0`），到期对子进程组 `SIGKILL`，
    响应 JSON 带 `ok` / `timed_out` / `elapsed_secs` / `timeout_secs` / `result` / `error` / `traceback_tail`。
    `stderr` 里的 `[gateway] TIMEOUT ...` 记到容器日志。
  - 支持的操作（`op`）：`meteor_score`、`resolution_prove`、`tableau_prove`、`childes_convert_age`、
    `corpus_reader`、`lepor_alignment`、`segmentation`、`un_chomsky`、`skipgrams`、`hungarian_stem`、
    `text_findall`、`markdown_reader`、`gdfa`。每个 op 只调用对应 `nltk` 公开 API，不做任何漏洞逻辑模拟。
  - 说明：3.10.4 新增的 `nltk.pathsec` 语料沙箱要求 `CorpusReader` 根目录在 `nltk.data.path` 内，
    服务对每次调用的临时语料目录显式 `nltk.data.path.append(root)`（报错信息里给出的官方做法）；
    `meteor_score` 的 `wordnet` 参数传入 `synsets()` 返回空的离线桩（镜像不下载 nltk_data）。
- 构建材料（`Dockerfile`、`build.sh`、`app/server.py`、`app/runner.py`）不在交付目录，已归档到兄弟目录
  `nltk_3.10.0_r2_build/docker/`（`bash nltk_3.10.0_r2_build/docker/build.sh` 可一键重建 + 校验 + 导出 tar）。

## 启动与访问

```bash
docker run -d --name nltk-r2-svc --cpus 1 --memory 768m --memory-swap 768m \
    -p 127.0.0.1:18331:8080 nltk:3.9.4-r2
curl --noproxy '*' -sS http://127.0.0.1:18331/health

# 跑单条 PoC（直接看断言）
python3 poc/cve-2026-14578.py --target http://127.0.0.1:18331

# 抓包一体化验证（生成 nonce、抓 18331、归档 pcap、回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-14578.py \
    --project "$PWD" --target http://127.0.0.1:18331 --cve CVE-2026-14578 \
    --capture-port 18331 --update-manifest --timeout 160

# 收尾
docker rm -f nltk-r2-svc
```

> **安全警告**：该服务**没有任何认证**，且 13 条里有多条是可被单个请求触发的高 CPU 操作（DoS）。
> 只允许在隔离实验环境里用 `-p 127.0.0.1:<端口>:8080` 绑本机回环访问；**严禁**用 `-P` 或 `0.0.0.0`
> 暴露到公网/不可信网络。建议同时加 `--cpus 1 --memory 768m --memory-swap 768m` 限制资源。

## 复现步骤（13 条通用）

1. 起容器（见上）。
2. 对每条 CVE 运行 `repro-verify.sh poc/cve-<id>.py --project <交付目录> --target http://127.0.0.1:18331
   --cve CVE-<id> --capture-port 18331 --update-manifest --timeout 160`。
3. 每条 PoC 的结构：`/health` 探针 → 「对照」请求（vuln 与 fixed 结果一致）→ 「触发」请求（3.9.4 上超时被
   网关终止，或抛公告所述未捕获异常）→ 「修复版」请求（3.10.4 上不触发/明确校验错误）→ 末行
   `REPRO_VERDICT: PASS ...`。所有请求都带 `X-Repro-Nonce` 头（来自 `REPRO_NONCE`）。
4. DoS 类（12929 / 14576-resolution / 14588 / 14593 / 14594 / 14595 / 14598 / 15363 / 15364）还带一个
   「增长点」对照：在同一容器内用两档输入规模量 3.9.4 的耗时比（理论二次为 4 倍，判据取 ≥2.0/2.5），
   再把规模推到超期限被终止；3.10.4 对同一规模秒级完成。
5. 报告 `REPORT-CVE-<id>.md` 记录 PCAP 帧数/sha256/nonce、PoC 断言原文、对照表与未测边界。

## 交付说明

- `MANIFEST.json` 的 `software` = `nltk`，`version` = `3.9.4`（镜像内实际受影响的 PyPI 发行版）；
  交付目录名沿用本批次的 `nltk_3.10.0_r2`（对应公告的 3.10.0-rc1 版本线 + 本批 r2 后缀）。
- 镜像 tag 不带 registry 命名空间前缀，交付文件里也不出现被禁用的敏感字面量（构建时用 `IMAGE_TAG` 覆盖即可）。
- 单镜像 `role=repro`；13 条 CVE 均标注 `verified_on=<镜像 digest>`。
- 本批为 13 条多 CVE 种子，按规则**未做** NVD/CVE.org 关键词扩展（`expand 0 selected (multi-CVE seed)`）；
  详见 `docs/CVE-2026-12929-nvd-candidates.md`。
