# nltk 3.10.0-rc1 —— 统一复现镜像 + 32 条安全漏洞复现（base 12 + r3 7 + r2 13）

本目录是 **nltk**（Python Natural Language Toolkit）32 条 2026 年 CVE 的**统一复现交付包**：
一个单一最终镜像（`nltk:3.10.0-rc1-unified`，`role=repro`）同时提供三组服务 / 三个版本端点，
全部 32 条 CVE 都在**同一个最终镜像 digest** 上重新跑过 `repro-verify.sh`（各带独立 PCAP 与 nonce 绑定）。

- 软件 / 版本：`nltk` / `3.10.0-rc1`（公告版本线；镜像内并存 `v3.10.0-rc1`、PyPI `3.9.4`、修复对照 `3.10.4`，见「版本与修复边界」）
- 被测镜像：`nltk:3.10.0-rc1-unified`，digest 与外部 tar 校验和见 `MANIFEST.json`
- 镜像 tar：外部目录 `/home/wsl/chat/docker_tar/nltk_3.10.0_merged.tar`
  （不在交付目录内；`sha256` / 字节数以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准，不保留 `.tar.sha256` 伴生文件）
- 每条 CVE 三件套：`poc/cve-<id>.py`、`REPORT-CVE-<id>.md`、`evidence/CVE-<id>.pcap`（+ `MANIFEST.json` 条目）

本交付由三套既有交付合并而成（各自源目录 `nltk_3.10.0_r3` / `nltk_3.10.0_r2` 保持原样，镜像不覆盖旧 tag）：

| 来源 | CVE 数 | 原镜像 | 统一镜像中的服务 |
|---|---|---|---|
| base（本目录原 canonical） | 12 | `nltk:3.10.0-rc1` | 8080（受影响 rc1）/ 8081（修复 3.10.4） |
| r3 | 7 | `nltk:3.10.0-rc1-r3` | 8082（`/api/v1/nltk` 网关，v3.10.0-rc1 vs 3.10.4） |
| r2 | 13 | `nltk:3.9.4-r2` | 8083（`/api/v1/nltk` 网关，3.9.4 vs 3.10.4） |

## 统一镜像启动与端口映射

统一镜像的 `ENTRYPOINT` 是 `/opt/entrypoint.sh`，一次启动 4 个服务进程（base 受影响 / base 修复对照 /
r3 网关 / r2 网关）。只用回环绑定并限制资源：

```bash
docker run -d --name nltk-unified-repro --cpus 1 --memory 2g --memory-swap 2g \
    -p 127.0.0.1:18400:8080 -p 127.0.0.1:18401:8081 \
    -p 127.0.0.1:18431:8082 -p 127.0.0.1:18410:8083 \
    nltk:3.10.0-rc1-unified
curl --noproxy '*' -sS http://127.0.0.1:18400/health
curl --noproxy '*' -sS http://127.0.0.1:18401/health
curl --noproxy '*' -sS http://127.0.0.1:18431/health
curl --noproxy '*' -sS http://127.0.0.1:18410/health
# 收尾
docker rm -f nltk-unified-repro
```

| 宿主绑定 | 容器端口 | 入口脚本 / 进程 | 受影响端 | 修复对照端 | HTTP API |
|---|---|---|---|---|---|
| `127.0.0.1:18400` | 8080 | `/opt/venv/bin/python /opt/app-base/server.py --port 8080 --timeout 14`（`PYTHONPATH=/opt/nltk-vuln`、`NLTK_BUILD=v3.10.0-rc1@16a32d68`、`--data-root /srv/nltk_data_rc1 --outside-root /srv/outside_rc1 --worker /opt/app-base/worker.py`） | nltk v3.10.0-rc1（`/health` 里 `nltk_version=3.10.0`、`has_security_caps=false`） | — | `GET /health`、`GET /pkg/payload?tag=<tag>`、`POST /run/<12 个 task>` |
| `127.0.0.1:18401` | 8081 | `/opt/venv/bin/python /opt/app-base/server.py --port 8081 --timeout 14`（`PYTHONPATH=/opt/nltk-fixed`、`NLTK_PRELOAD=1`、`NLTK_BUILD=pypi-3.10.4`、`--data-root /srv/nltk_data_fixed --outside-root /srv/outside_fixed`） | — | nltk 3.10.4（`has_security_caps=true`） | 同上（base 12 条 PoC 的 `--fixed-port 18401` 对照端） |
| `127.0.0.1:18431` | 8082 | `APP_PORT=8082 /opt/venv/bin/python /opt/app/server.py`（`NLTK_APP_SITE_VULN=/opt/nltk-vuln`、`NLTK_APP_SITE_FIXED=/opt/nltk-fixed`、`NLTK_APP_RUNNER=/opt/app/runner.py`） | `/opt/nltk-vuln`（git tag `v3.10.0-rc1`，VERSION=3.10.0） | `/opt/nltk-fixed`（tag `v3.10.4`） | `GET /health`、`POST /api/v1/nltk`（body `{"op":"...","version":"vuln"\|"fixed","params":{...},"timeout":<秒>}`，7 个 op） |
| `127.0.0.1:18410` | 8083 | `APP_PORT=8083 /opt/venv/bin/python /opt/app394/server.py`（`NLTK_APP_SITE_VULN=/opt/nltk394-vuln`、`NLTK_APP_SITE_FIXED=/opt/nltk394-fixed`、`NLTK_APP_RUNNER=/opt/app394/runner.py`） | `/opt/nltk394-vuln`（PyPI `nltk==3.9.4`） | `/opt/nltk394-fixed`（PyPI `nltk==3.10.4`） | 同上（13 个 op） |

服务接口细节（与原 base / r3 / r2 交付一致）：

- **base 服务（8080/8081）**：`POST /run/<task>` 每次在独立 worker 子进程（默认地址空间 384MB、CPU 60s）
  里执行真实 NLTK API；服务端墙钟超时统一镜像设为 **14s**（原 base 为 8s；在 `--cpus 1` 限制下给
  `MemoryError` 类触发留出到达 384MB 限额的时间，超时型触发仍满足 PoC 的 `>= 6s` 断言），超时杀子进程。
  `GET /health` 返回 `build` 指纹与 `MAX_*` 安全上限常量是否存在。
- **r3 / r2 网关（8082/8083）**：`POST /api/v1/nltk` 每个请求 fork 子进程 `runner.py`
  （`RLIMIT_AS` 1536MiB（r3）/ 1024MiB（r2）、`start_new_session`、到期 `SIGKILL` 进程组），
  响应带 `ok` / `timed_out` / `elapsed_secs` / `result` / `error` / `traceback_tail`。

### 统一镜像的构建方式

统一镜像不联网重新安装依赖，直接**复用并合并既有镜像**（构建上下文与 Dockerfile 在兄弟目录
`/home/wsl/chat/nltk_3.10.0_build/unified/`，非交付物）：

```dockerfile
FROM nltk:3.10.0-rc1-r3
COPY app-base/       /opt/app-base/       # base 的 server.py + worker.py（取自 nltk:3.10.0-rc1）
COPY app394/         /opt/app394/         # r2 的 server.py + runner.py（取自 nltk:3.9.4-r2）
COPY nltk394-vuln/   /opt/nltk394-vuln/   # r2 的 nltk==3.9.4 源码树
COPY nltk394-fixed/  /opt/nltk394-fixed/  # r2 的 nltk==3.10.4 源码树
COPY extra_site/     /opt/venv/lib/python3.12/site-packages/  # r2 venv 额外依赖（markdown-it-py / mdit-plain / mdit-py-plugins / mdurl / PyYAML）
COPY entrypoint.sh   /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh && mkdir -p /srv/nltk_data_rc1/corpora /srv/outside_rc1 /srv/nltk_data_fixed/corpora /srv/outside_fixed \
 && PYTHONDONTWRITEBYTECODE=0 /opt/venv/bin/python -m compileall -q -j 2 \
      /opt/nltk-vuln /opt/nltk-fixed /opt/nltk394-vuln /opt/nltk394-fixed /opt/app /opt/app-base /opt/app394
COPY preload/sitecustomize.py /opt/venv/lib/python3.12/site-packages/sitecustomize.py
EXPOSE 8080 8081 8082 8083
ENTRYPOINT ["/opt/entrypoint.sh"]
```

- r3 镜像已含 Python 3.12.16 `/opt/venv`（click / joblib / regex / tqdm / defusedxml / numpy）与
  `v3.10.0-rc1`、`v3.10.4` 两套 NLTK 源码树；base server/worker 与 r2 server/runner 只依赖标准库 + NLTK 源码树，
  因此统一镜像用同一 `/opt/venv/bin/python` 通过 `PYTHONPATH` / `--site` 区分版本树。
- 构建时对所有 NLTK 源码树与 app 目录预编译 `.pyc`（镜像 ENV 保留 `PYTHONDONTWRITEBYTECODE=1`），
  避免每次 worker 进程从源码重新编译 NLTK 模块。
- `preload/sitecustomize.py` 只在 `NLTK_PRELOAD=1` 时于解释器启动阶段 `import nltk`（仅包顶层）；
  统一镜像只对 base 修复对照服务（8081）设置该变量，使 fixed 侧计时窗口与原 base 镜像（NLTK 已安装、导入很快）一致。
  8080 不设置（否则 12833 控制组耗时会四舍五入为 0.0，触发其 PoC 里 `elapsed or 9` 假值判断）；r3/r2 服务不设置。
  该预载不改变任何 NLTK 代码或任务逻辑。
- 合并构建**未裁剪任何既有内容**（无瘦身动作）：`slimming.before_bytes == after_bytes == docker image inspect .Size`，
  未缩小原因见 `MANIFEST.json` 的 `image.slimming.no_shrink_reason`。

## 版本与修复边界（32 条判定依据）

| 来源 | 公告/受影响版本 | 镜像内受影响端 | 修复对照端 | 说明 |
|---|---|---|---|---|
| base 12 条 | 公告标 `3.10.0-rc1` | git tag `v3.10.0-rc1` @ `16a32d68`（base `/opt/venv` + `/opt/nltk-vuln`，`VERSION=3.10.0`） | nltk 3.10.4 | 12 条修复均落在 v3.10.4 之前/之内 |
| r3 7 条 | 公告标 `3.10.0-rc1`（CVE-2026-12637 标 `3.10.0`） | git tag `v3.10.0-rc1`（=`/opt/nltk-vuln`） | git tag `v3.10.4` | 14577 修复在 v3.10.3，12637 修复在 v3.10.4；其余 5 条在 v3.10.0 |
| r2 13 条 | 公告标 `3.10.0-rc1` / up to `3.10.0-rc1` | PyPI `nltk==3.9.4`（`/opt/nltk394-vuln`；与 tag `v3.10.0-rc1` 在相关 14 个文件逐字节相同，是 PyPI 上最新可安装受影响版本） | PyPI `nltk==3.10.4` | 11 条修复在 v3.10.0-rc2 / v3.10.0；CVE-2026-14595（skipgrams）、CVE-2026-14597（Hungarian stemmer）修复仅在 v3.10.4 |

逐 commit 的 tag 归属、3.9.4 与 v3.10.0-rc1 的逐文件比对、以及「多 CVE 种子不做 NVD/CVE.org 扩展」的
决定记录在 `docs/CVE-2026-12929-nvd-candidates.md`。`MANIFEST.json` 的 `version` 字段沿用公告版本线
`3.10.0-rc1`，并在 `notes` 中注明镜像同时包含 3.9.4 端点。

## 32 条漏洞清单（全部 PASS）

### base 12 条（服务 8080 受影响 / 8081 修复对照）

| CVE | 组件与触发要点 |
|---|---|
| CVE-2026-12674 | `Downloader` 路径包含检查不做 realpath，`corpora/evil` 符号链接逃逸导致任意文件写（`/srv/outside_rc1/OWNED.txt`） |
| CVE-2026-12830 | RIBES `word_rank_alignment` 超线性复杂度 DoS |
| CVE-2026-12833 | CCG lexicon `LEX_RE` 二次复杂度 ReDoS |
| CVE-2026-12836 | `XMLCorpusView._VALID_XML_RE` 指数级 ReDoS |
| CVE-2026-12838 | `edit_distance` 物化 O(n*m) DP 矩阵二次内存 DoS |
| CVE-2026-12839 | `ConfusionMatrix` 全互异序列分配稠密 V×V 矩阵二次内存 DoS |
| CVE-2026-12840 | `Model.evaluate` 嵌套量词 O(\|domain\|^depth) DoS |
| CVE-2026-12861 | `nltk.util.everygrams` 默认 `max_len` 立方级枚举 DoS |
| CVE-2026-12870 | `phrase_extraction` 默认短语长度无上限三次 DoS |
| CVE-2026-12873 | DRT `resolve_anaphora` 二次时间/内存 DoS |
| CVE-2026-12886 | `ChartParser` 高度歧义语法指数级解析森林 DoS |
| CVE-2026-12928 | `NgramCounter` 训练无界内存分配 DoS |

### r3 7 条（服务 8082，`/api/v1/nltk`）

| CVE | 组件（op）与触发要点 |
|---|---|
| CVE-2026-14599 | `sem.logic.Expression.simplify` 嵌套重复 lambda 指数级 beta 归约（`sem_simplify`） |
| CVE-2026-14590 | NomBank 解析器不校验字段、畸形行泄漏内部异常并中止语料迭代（`nombank_parse`） |
| CVE-2026-14589 | PropBank 解析器不校验字段、畸形行泄漏内部异常并中止语料迭代（`propbank_parse`） |
| CVE-2026-14577 | `metrics.aline.align` 二次相似度矩阵 + 无深度上限递归（`aline_align`） |
| CVE-2026-12837 | `translate.api.Alignment.fromstring` 按最大左下标稠密分配内存 DoS（`alignment_parse`） |
| CVE-2026-12829 | `sentiment.vader.polarity_scores` 的 `list.index` 二次扫描 DoS（`vader_polarity`） |
| CVE-2026-12637 | `TextTilingTokenizer.tokenize` 段落分隔 regex 二次回溯 ReDoS（`texttiling_tokenize`） |

### r2 13 条（服务 8083，`/api/v1/nltk`，受影响端 nltk 3.9.4）

| CVE | 组件（op）与触发要点 |
|---|---|
| CVE-2026-12929 | METEOR scoring word aligner 低重叠文本二次复杂度 DoS（`meteor_score`） |
| CVE-2026-14576 | 一阶定理 prover（Resolution/Tableau）`prove()` 无时间/深度上限 DoS（`resolution_prove` / `tableau_prove`） |
| CVE-2026-14578 | `CHILDESCorpusReader.convert_age` 畸形年龄解引用 None.group，未捕获 AttributeError（`childes_convert_age`） |
| CVE-2026-14579 | CoNLL / CMUdict 语料读取器未校验行形状，未捕获异常中止语料（`corpus_reader`） |
| CVE-2026-14588 | LEPOR `alignment()` 重复 hyp token 抛 IndexError + 二次复杂度（`lepor_alignment`） |
| CVE-2026-14591 | `segmentation.pk()` 参考无边界符且 `k=None` 时除零（`segmentation`） |
| CVE-2026-14593 | `segmentation.windowdiff()` / `pk()` 每步重算窗口切片计数二次 DoS（`segmentation`） |
| CVE-2026-14594 | `Tree.un_chomsky_normal_form()` 递归值比较二次耗时 DoS（`un_chomsky`） |
| CVE-2026-14595 | `skipgrams()` 每窗口组合数无上界组合爆炸 DoS（`skipgrams`） |
| CVE-2026-14597 | Hungarian Snowball stemmer `stem('')` 抛未捕获 IndexError（`hungarian_stem`） |
| CVE-2026-14598 | `TokenSearcher.findall` / `Text.findall` 长序列二次重扫 ReDoS（`text_findall`） |
| CVE-2026-15363 | `CategorizedMarkdownCorpusReader` blockquote/list reader 的 `tokens.index()` 全表扫描二次 DoS（`markdown_reader`） |
| CVE-2026-15364 | GDFA `grow_diag_final_and()` 每轮重扫 L×L 网格二次 DoS（`gdfa`） |

## 判定口径

- **base 12 条**：C1 受影响构建 + 良性输入快速完成（`elapsed < 2.0`）；C2 受影响构建 + 恶意输入触发 worker
  资源耗尽（14s 墙钟超时被杀或 384MB 下 `MemoryError`）；C3 修复版 3.10.4 + 同一恶意输入快速拒绝/完成；
  C4 触发后 `GET /health` 仍 200。另校验 `/health` 与响应里的 `build` 指纹
  （`v3.10.0-rc1@16a32d68` vs `pypi-3.10.4`）。
- **r3 / r2 26 条**：`/health` 探针 → 对照请求（vuln 与 fixed 一致）→ 触发请求（受影响端超时被终止或抛
  公告所述异常/二次增长）→ 修复版请求（3.10.4 快速拒绝/完成）→ 末行 `REPRO_VERDICT: PASS`；DoS 类另带
  增长点对照（两档输入规模耗时比）。
- **证据绑定**：每条均由 `repro-verify.sh` 生成 nonce（`REPRO_NONCE`），PoC 把 nonce 放进每个请求的
  `X-Repro-Nonce` 头；`evidence/CVE-<id>.pcap` 原始字节包含本次 nonce，
  `evidence/SHA256SUMS`、`evidence/MAP.tsv` 与 `MANIFEST.json` 的 `pcap_sha256` / `pcap_packets` / `nonce`
  三方一致；`MANIFEST.json` 每条 `verified_on` = 当前最终镜像 digest。
- 注意：`evidence/MAP.tsv` 的 `nonce` 列记录的是抓包助手 `capture-pcap.sh start` 生成的 nonce；
  与本次 PoC 运行绑定、写进 `MANIFEST.json` 且在 PCAP 中可检索到的是 `cves[].nonce`（`RV-...`）。

## 重跑验证

```bash
KIT=<vul 插件 kit 目录>     # 例如 /home/wsl/yixuan_skills/vul/kit
docker run -d --name nltk-unified-repro --cpus 1 --memory 2g --memory-swap 2g \
    -p 127.0.0.1:18400:8080 -p 127.0.0.1:18401:8081 \
    -p 127.0.0.1:18431:8082 -p 127.0.0.1:18410:8083 \
    nltk:3.10.0-rc1-unified

# base 12 条（PoC 默认 --port 18400 --fixed-port 18401；target 也可写作 127.0.0.1:18400）
bash "$KIT/scripts/repro-verify.sh" "$PWD/poc/cve-2026-12674.py" \
    --project "$PWD" --target 127.0.0.1:18400 --cve CVE-2026-12674 \
    --capture-port 18400 --update-manifest --force --timeout 150

# r3 7 条
bash "$KIT/scripts/repro-verify.sh" "$PWD/poc/cve-2026-14599.py" \
    --project "$PWD" --target http://127.0.0.1:18431 --cve CVE-2026-14599 \
    --capture-port 18431 --update-manifest --force --timeout 150

# r2 13 条
bash "$KIT/scripts/repro-verify.sh" "$PWD/poc/cve-2026-12929.py" \
    --project "$PWD" --target http://127.0.0.1:18410 --cve CVE-2026-12929 \
    --capture-port 18410 --update-manifest --force --timeout 150

docker rm -f nltk-unified-repro
```

合并后的验证必须**逐条串行**执行：每条 DoS PoC 含耗时/规模比断言，并行会因 CPU 争抢失真。

## 交付与门禁

- 结构门禁：`bash "$KIT/scripts/delivery-check.sh" /home/wsl/chat/nltk_3.10.0 --tar-dir /home/wsl/chat/docker_tar`
- 归档清理（先归档到兄弟 `nltk_3.10.0_build/`，不删除）：
  `bash "$KIT/scripts/clean-delivery.sh" /home/wsl/chat/nltk_3.10.0 --tar-dir /home/wsl/chat/docker_tar`
- 动态验证：32 条全部在同一最终镜像 digest 上用 `repro-verify.sh` 重新跑过（新 PCAP + 新 nonce，
  `--update-manifest` 回写 `verified_on`），每条末行 `REPRO_VERIFY: PASS`。

## 扩展复现（expand）

`expand 0 selected (multi-CVE seed)` —— 本轮为同一产品的多 CVE 种子（32 条），按流程不触发 NVD / CVE.org
关键词扩展；r2 批次留下的候选/版本边界文档保留在 `docs/CVE-2026-12929-nvd-candidates.md`。

## 安全警告与已知边界

- 服务**没有任何认证**，且故意暴露可被恶意输入耗尽的 NLTK 接口（DoS / 内存放大）。只允许用
  `-p 127.0.0.1:<端口>:<容器端口>` 绑定本机回环并加 `--cpus 1 --memory 2g --memory-swap 2g`；
  **严禁** `--network host`、`--privileged`、`-P` 或 `0.0.0.0` 暴露到公网/不可信网络。
- DoS 证据在带资源上限的一次性 worker 子进程里呈现（超时杀 / MemoryError），HTTP 服务本身存活；
  真实进程内调用会直接卡死或 OOM 掉应用进程。
- base 服务墙钟超时统一镜像从 8s 调为 14s（`CVE-2026-12928` 的 500k token 在 `--cpus 1` 下约 7–11s
  才触及 384MB 限额并抛 `MemoryError`，8s 会先被杀成 `Timeout`）；超时型触发条目仍满足 `elapsed >= 6s`。
- 两处为在 384MB worker 限额内展示补丁生效使用了 base 服务的请求旋钮（与原 base 交付一致）：
  `CVE-2026-12886` 用 `mem_mb=1024`；`CVE-2026-12928` 用 `cap` 参数把修复版 `MAX_NGRAMS` 阈值降到 100000。
- `CVE-2026-12833` 修复版对畸形行返回 `AttributeError`（快速失败）而非 `ValueError`。
- 3.10.4 的 `nltk.pathsec` 语料沙箱 / `MAX_TREE_DEPTH` 等额外加固会改变个别观测方式（r2 批次报告有说明）。
- base 服务的计时型 PoC 对宿主 CPU 负载敏感（控制组 `--cpus 1`）：统一镜像已在构建期预编译 NLTK 字节码、
  对 8081 启用 NLTK 预载（`NLTK_PRELOAD=1`）并放宽墙钟超时到 14s；验证时仍应避免宿主高负载与并行运行。
- 各条详细断言输出、PCAP 摘要、对照表与未测边界见对应 `REPORT-CVE-<id>.md`（各报告记录的是该条首次复现时的
  环境与输出；本次统一镜像重验的 nonce/帧数/sha256 以 `MANIFEST.json` 与 `evidence/` 为准）。

## 目录

- `poc/` —— 32 个可独立运行的 PoC（`cve-<id>.py`）
- `evidence/` —— 32 份 PCAP + `SHA256SUMS` + `MAP.tsv`
- `REPORT-CVE-<id>.md` —— 32 份复现报告
- `docs/` —— `CVE-2026-12929-nvd-candidates.md`（r2 版本/修复边界与未扩展记录）
- `MANIFEST.json` —— 交付契约（镜像 tag/digest/tar、瘦身审计、32 条 CVE 的 verdict/证据/nonce）
- 镜像与构建材料不在交付目录内：tar 在 `/home/wsl/chat/docker_tar/nltk_3.10.0_merged.tar`，
  构建上下文在 `/home/wsl/chat/nltk_3.10.0_build/unified/`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-12674 | PASS | 26 | evidence/CVE-2026-12674.pcap | poc/cve-2026-12674.py | REPORT-CVE-2026-12674.md | nltk 3.10.0-rc1 的 Downloader 词法路径包含检查未 realpath：subdir=corpora/evil 符号链接指向 /srv/outside_rc1/OWNED.txt，下载包被写到下载根目录之外并带攻击者内容 'nltk-package-payload tag=RV-440f56835d2391edb6d5ae2f\n'；修复版 3.10.4 同请求报 "Path traversal blocked: package 'OWNED' attempted to write outside download directory (subdir='corpora/evil')" 且 outside.exists=False |
| CVE-2026-12830 | PASS | 29 | evidence/CVE-2026-12830.pcap | poc/cve-2026-12830.py | REPORT-CVE-2026-12830.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.758s 正常；恶意输入触发 worker timeout（14.038s, Timeout）；修复版 3.10.4 同输入 ok（0.612s, ok）；触发后 /health 仍 ok |
| CVE-2026-12833 | PASS | 26 | evidence/CVE-2026-12833.pcap | poc/cve-2026-12833.py | REPORT-CVE-2026-12833.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.755s 正常；恶意输入触发 worker timeout（14.005s, Timeout）；修复版 3.10.4 同输入 error（0.007s, AttributeError）；触发后 /health 仍 ok |
| CVE-2026-12836 | PASS | 24 | evidence/CVE-2026-12836.pcap | poc/cve-2026-12836.py | REPORT-CVE-2026-12836.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.575s 正常；恶意输入触发 worker timeout（14.02s, Timeout）；修复版 3.10.4 同输入 error（0.007s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12838 | PASS | 24 | evidence/CVE-2026-12838.pcap | poc/cve-2026-12838.py | REPORT-CVE-2026-12838.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.626s 正常；恶意输入触发 worker error（0.73s, MemoryError）；修复版 3.10.4 同输入 error（0.0s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12839 | PASS | 26 | evidence/CVE-2026-12839.pcap | poc/cve-2026-12839.py | REPORT-CVE-2026-12839.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.532s 正常；恶意输入触发 worker error（1.197s, MemoryError）；修复版 3.10.4 同输入 ok（0.012s, ok）；触发后 /health 仍 ok |
| CVE-2026-12840 | PASS | 26 | evidence/CVE-2026-12840.pcap | poc/cve-2026-12840.py | REPORT-CVE-2026-12840.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.487s 正常；恶意输入触发 worker timeout（14.009s, Timeout）；修复版 3.10.4 同输入 error（0.002s, Error）；触发后 /health 仍 ok |
| CVE-2026-12861 | PASS | 26 | evidence/CVE-2026-12861.pcap | poc/cve-2026-12861.py | REPORT-CVE-2026-12861.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.915s 正常；恶意输入触发 worker error（2.061s, MemoryError）；修复版 3.10.4 同输入 error（0.0s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12870 | PASS | 48 | evidence/CVE-2026-12870.pcap | poc/cve-2026-12870.py | REPORT-CVE-2026-12870.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.758s 正常；恶意输入触发 worker error（12.596s, MemoryError）；修复版 3.10.4 同输入 error（0.0s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12873 | PASS | 50 | evidence/CVE-2026-12873.pcap | poc/cve-2026-12873.py | REPORT-CVE-2026-12873.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.659s 正常；恶意输入触发 worker error（6.291s, MemoryError）；修复版 3.10.4 同输入 error（3.423s, AnaphoraResolutionException）；触发后 /health 仍 ok |
| CVE-2026-12886 | PASS | 26 | evidence/CVE-2026-12886.pcap | poc/cve-2026-12886.py | REPORT-CVE-2026-12886.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.49s 正常；恶意输入触发 worker error（4.275s, MemoryError）；修复版 3.10.4 同输入 error（1.654s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12928 | PASS | 31 | evidence/CVE-2026-12928.pcap | poc/cve-2026-12928.py | REPORT-CVE-2026-12928.md | nltk 3.10.0-rc1 的 NgramCounter 无上限：5000 token 的 control 0.601s 正常，500000 互异 token 使 worker 在 384MB 限额下 MemoryError（6.173s）；修复版 3.10.4 有 MAX_NGRAMS 守卫并在阈值 100000 时以 ValueError 拒绝（1.452s） |
| CVE-2026-14599 | PASS | 84 | evidence/CVE-2026-14599.pcap | poc/cve-2026-14599.py | REPORT-CVE-2026-14599.md | nltk 3.10.0-rc1 Expression.simplify 对嵌套重复 lambda (\Y.(Y & Y))^24(P(a)) 指数级 beta 归约：8s 期限未返回被终止（timed_out）；3.10.4 同一表达式立即抛 ValueError MAX_SIMPLIFY_SIZE(10000) 拒绝；对照普通归约与 depth=5 两版本一致 |
| CVE-2026-14590 | PASS | 127 | evidence/CVE-2026-14590.pcap | poc/cve-2026-14590.py | REPORT-CVE-2026-14590.md | nltk 3.10.0-rc1 NomBank 解析器不校验字段：非数字 sentnum 抛内部 ValueError invalid literal for int()、无 '-' 参数抛 not enough values to unpack，NombankCorpusReader.instances() 遇单行畸形整份迭代中止；3.10.4 同一输入统一为 ValueError: Badly formatted nombank line；合法行与 2 条合法语料两版本一致 |
| CVE-2026-14589 | PASS | 155 | evidence/CVE-2026-14589.pcap | poc/cve-2026-14589.py | REPORT-CVE-2026-14589.md | nltk 3.10.0-rc1 PropBank 解析器不校验字段：非数字 sentnum 抛内部 ValueError invalid literal for int()、畸形 inflection 抛 Bad propbank inflection string、无 '-' 参数抛 not enough values to unpack，PropbankCorpusReader.instances() 遇单行畸形整份迭代中止；3.10.4 同一输入统一为 ValueError: Badly formatted propbank line；合法行与 2 条合法语料两版本一致 |
| CVE-2026-14577 | PASS | 79 | evidence/CVE-2026-14577.pcap | poc/cve-2026-14577.py | REPORT-CVE-2026-14577.md | nltk 3.10.0-rc1 nltk.metrics.aline.align 相似度矩阵二次耗时（n=96 0.387s -> n=192 1.506s，比值 3.89），n=520 在 8s 期限未返回被终止（timed_out）；3.10.4 同一输入立即抛 ValueError MAX_ALIGN_INPUT_LEN(512)；对照 pata/bata 两版本对齐一致 |
| CVE-2026-12837 | PASS | 55 | evidence/CVE-2026-12837.pcap | poc/cve-2026-12837.py | REPORT-CVE-2026-12837.md | nltk 3.10.0-rc1 Alignment.fromstring('0-0 100000000-1') 首次 __getitem__ 时 _build_index 按最大左下标分配稠密列表 -> MemoryError（约 7.9s，RLIMIT_AS 截断）；3.10.4 稀疏索引同一输入 2 个 pair、range=[0,1]、索引 0.000s；对照 0-0 1-1 两版本一致 |
| CVE-2026-12829 | PASS | 67 | evidence/CVE-2026-12829.pcap | poc/cve-2026-12829.py | REPORT-CVE-2026-12829.md | nltk 3.10.0-rc1 VADER polarity_scores 对互异词文本二次耗时（n=16000 1.73s -> n=32000 6.09s，212889 字节，比值 3.53），单请求即可占满一个 CPU 核数秒；3.10.4 同一输入 0.490s（提速 12.4 倍）；对照小文本两版本分数一致 |
| CVE-2026-12637 | PASS | 79 | evidence/CVE-2026-12637.pcap | poc/cve-2026-12637.py | REPORT-CVE-2026-12637.md | nltk 3.10.0-rc1 TextTilingTokenizer.tokenize 段落分隔 regex 二次回溯（spaces=20000 0.624s -> spaces=40000 2.340s，比值 3.75），spaces=80000 在 8s 期限未返回被终止；3.10.4 同一输入 0.212s 完成并分 3 段；对照正常文档两版本一致 |
| CVE-2026-12929 | PASS | 79 | evidence/CVE-2026-12929.pcap | poc/cve-2026-12929.py | REPORT-CVE-2026-12929.md | nltk 3.9.4 METEOR word aligner 无共同 token 时二次耗时（n=4000 1.83s -> n=8000 6.99s，比值 3.8），n=12000 在 4s 期限被终止；3.10.4 同一输入 0.240s 完成 |
| CVE-2026-14576 | PASS | 101 | evidence/CVE-2026-14576.pcap | poc/cve-2026-14576.py | REPORT-CVE-2026-14576.md | nltk 3.9.4 两个一阶 prover 的 prove() 无时间/深度上限：ResolutionProver 对 40 条链的传递闭包 5s 未返回被终止；TableauProver 对 all x.exists y.succ(x,y) 抛未捕获 RecursionError；3.10.4 两者分别以 TIMEOUT=2s 返回 false 与以深度上限返回 false |
| CVE-2026-14578 | PASS | 101 | evidence/CVE-2026-14578.pcap | poc/cve-2026-14578.py | REPORT-CVE-2026-14578.md | nltk 3.9.4 CHILDESCorpusReader.convert_age('garbage') 抛出未捕获 AttributeError: 'NoneType' object has no attribute 'group'（re.match 返回 None 后直接 .group(1)）；3.10.4 对 'garbage'/''/'P2Y' 抛清晰的 ValueError: Cannot convert age，合法 'P2Y10M' 两版本均为 34 |
| CVE-2026-14579 | PASS | 151 | evidence/CVE-2026-14579.pcap | poc/cve-2026-14579.py | REPORT-CVE-2026-14579.md | nltk 3.9.4 语料读取器未校验行形状：CMUdict 遇空白行抛 IndexError: list index out of range、CoNLL chunk tag BADCHUNK 抛 ValueError: not enough values to unpack、合法连字符类型 B-NP-SBJ 抛 too many values to unpack、parsed_sents 缺 '*' 抛解包错误；3.10.4 跳过空白行读全 2 条并对畸形 tag 给出 Malformed chunk/parse tag 校验错误、B-NP-SBJ 正常解析 |
| CVE-2026-14588 | PASS | 101 | evidence/CVE-2026-14588.pcap | poc/cve-2026-14588.py | REPORT-CVE-2026-14588.md | nltk 3.9.4 LEPOR alignment()：hyp token 'the' 在 ref ['the','cat','the'] 出现两次时抛 IndexError: list assignment index out of range；低重叠输入二次耗时（n=10000 0.88s -> n=20000 3.25s），n=35000 在 4s 期限被终止；3.10.4 返回 [3] 且 n=35000 为 0.037 s |
| CVE-2026-14591 | PASS | 77 | evidence/CVE-2026-14591.pcap | poc/cve-2026-14591.py | REPORT-CVE-2026-14591.md | nltk 3.9.4 pk() 在参考分段不含边界符 '1' 且 k=None 时计算 len(ref)/(ref.count('1')*2.0) 触发 ZeroDivisionError: division by zero（ref='00000'/'0000000000' 均复现）；3.10.4 以 max(count,1) 计算窗宽并返回有限值 |
| CVE-2026-14593 | PASS | 153 | evidence/CVE-2026-14593.pcap | poc/cve-2026-14593.py | REPORT-CVE-2026-14593.md | nltk 3.9.4 segmentation 指标每步重算窗口切片计数，呈二次耗时：pk n=100000 1.39s / n=200000 超 3s 被终止（fixed 0.02 s）；windowdiff n=100000 1.40s / n=200000 超 3s 被终止（fixed 0.031 s） |
| CVE-2026-14594 | PASS | 89 | evidence/CVE-2026-14594.pcap | poc/cve-2026-14594.py | REPORT-CVE-2026-14594.md | nltk 3.9.4 Tree.un_chomsky_normal_form() 对深右分支 CNF 树二次耗时（n=1000 0.73s -> n=2000 2.93s，比值 4.0），n=5000 在 4s 期限被终止；3.10.4 单趟折叠 n=5000 仅 0.005 s（叶子数 5002），且 fromstring 对超深树以 MAX_TREE_DEPTH 拒绝 |
| CVE-2026-14595 | PASS | 79 | evidence/CVE-2026-14595.pcap | poc/cve-2026-14595.py | REPORT-CVE-2026-14595.md | nltk 3.9.4 skipgrams 无参数上界：seq=60,n=10,k=50（每窗口 C(59,9)=12,565,671,261 个组合）在 4s 期限未返回被终止；3.10.4 以 ValueError: Skipgram parameters ... exceed the maximum allowed combinations per window 立即拒绝；低于阈值（888,030/窗口）时两版本均产出 3,108,105 个 |
| CVE-2026-14597 | PASS | 53 | evidence/CVE-2026-14597.pcap | poc/cve-2026-14597.py | REPORT-CVE-2026-14597.md | nltk 3.9.4 HungarianStemmer().stem('') 抛未捕获 IndexError: string index out of range；3.10.4 空字符串守卫返回 ''，非空词 'alma' 两版本均为 'alm' |
| CVE-2026-14598 | PASS | 79 | evidence/CVE-2026-14598.pcap | poc/cve-2026-14598.py | REPORT-CVE-2026-14598.md | nltk 3.9.4 TokenSearcher.findall('<a>*<b>') 在 'a' 长序列（无 b）上二次重扫：n=10000 0.59s -> n=20000 2.44s（比值 4.1），n=50000 在 4s 期限被终止；3.10.4 改用 regex 引擎 + timeout，n=50000 仅 0.001 s |
| CVE-2026-15363 | PASS | 127 | evidence/CVE-2026-15363.pcap | poc/cve-2026-15363.py | REPORT-CVE-2026-15363.md | nltk 3.9.4 CategorizedMarkdownCorpusReader 的 blockquote/list reader 每个顶层块调用 tokens.index() 全表扫描（O(n^2)）：blockquotes count=1000 0.65s -> 2000 2.67s（比值 4.1），count=3000 在 3s 期限被终止；lists count=2500 在 4s 期限被终止；3.10.4 两 reader 均线性完成（3000 块 / 2500 列表 <0.5s） |
| CVE-2026-15364 | PASS | 77 | evidence/CVE-2026-15364.pcap | poc/cve-2026-15364.py | REPORT-CVE-2026-15364.md | nltk 3.9.4 grow_diag_final_and(L, L, '0-0', '0-0') 每轮重扫 L x L 网格：L=3000 1.60s -> L=6000 6.94s（比值 4.3），L=10000 在 4s 期限被终止；3.10.4 改为遍历对齐/并集点，L=10000 仅 0.0 s |

总计 32 条：PASS=32 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
