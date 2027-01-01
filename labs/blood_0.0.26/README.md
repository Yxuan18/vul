# Blood 0.0.26 —— CVE-2026-163680 复现交付

Blood 0.0.26 的 `@deriver` 能力上限（capability ceiling）校验忽略非 stdlib 传递依赖的执行锥
（CWE-863，不正确授权）。声明 `caps: []` 的外部依赖可以在 `@deriver` 执行锥中经 `@inline` 拼接助手、
常量或生成助手，让派生代码以消费包自身的能力运行；0.0.27 修复后拒绝。

## 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest、tar sha256/bytes、瘦身审计、CVE 条目）。
- `REPORT-CVE-2026-163680.md` —— 复现报告（复现结果：PASS）。
- `poc/cve-2026-163680.py` —— 单文件 PoC，`python3` 直接运行。
- `evidence/CVE-2026-163680.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据（171 帧）。
- `docs/CVE-2026-163680-nvd-candidates.md` —— 扩展检索候选表与结论（入选候选为同日队列种子，已跳过）。
- 镜像 tar **不在本目录**，放在外部 tar 目录（`*.tar`；校验和以 `MANIFEST.json` 的
  `tar_sha256` / `tar_bytes` 为准，不要依赖 `.tar.sha256` 伴生文件）。

## 导入与启动

```bash
docker load -i <外部目录的 *.tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'blood:0.0.26' | head -1)

# 起容器（-P 每次重新分配宿主端口，用 docker port 现查）
docker run -d -P --name blood-cve-163680 "$IMG"
HP=$(docker port blood-cve-163680 8080/tcp | head -1 | sed 's/.*://')
# 用完清理
docker rm -f blood-cve-163680
```

`-P` 会把端口发布到宿主机**所有接口**，仅在隔离环境使用。

## 镜像里有什么

- `/opt/blood/0.0.26/blood`、`/opt/blood/0.0.27/blood` —— 官方 GitHub release 编译器二进制
  （0.0.26 为受影响版本，0.0.27 为修复对照）；均带各自的 `std-store`。
- `/opt/repro/variants/<name>/ws/` —— 7 个固定 Blood 工作区模板（3 个触发锥 + 4 个对照），
  依赖仓库 `/opt/repro/repos/evil-repo`（`caps: []`）与 `/opt/repro/repos/evil_direct` 均在镜像内，
  构建时已 `blood pkg lock` 并预热包缓存，运行期离线可用。
- `/opt/repro/secret.txt` —— 演示用秘密文件（`BLOOD_REPRO_SECRET_163680=...`）。
- `/opt/repro/server.py` —— Python 标准库 HTTP 复现服务，监听 8080。
- `clang` / `lld` / `python3` —— 仅用于原生构建/运行派生代码与 HTTP 服务。

## HTTP 接口

- `GET /` —— 说明页；`GET /health` —— 编译器与变体清单；`GET /variants` —— 变体描述。
- `POST /api/check` `{"compiler":"0.0.26|0.0.27","variant":"<name>"}` —— 跑 `blood check`。
- `POST /api/run` 同上 —— `blood run app.main`（clang 原生构建后执行）。

变体名：`vuln_inline`（@inline 拼接助手）、`vuln_const`（常量）、`vuln_gen_helper`（生成助手）
为触发；`control_no_ext`、`control_granted`、`control_own_no_fs`、`control_direct` 为对照。

## 一键验证

```bash
HP=$(docker port blood-cve-163680 8080/tcp | head -1 | sed 's/.*://')
# 对照 + 触发一次做完；期望末行 REPRO_VERDICT: PASS ...
python3 poc/cve-2026-163680.py --target "http://127.0.0.1:$HP"

# 手工冒烟（都要 --noproxy '*'）
curl -s --noproxy '*' http://127.0.0.1:$HP/health
curl -s --noproxy '*' -H 'Content-Type: application/json' \
     -d '{"compiler":"0.0.26","variant":"vuln_inline"}' http://127.0.0.1:$HP/api/check   # rc=0 ok: check（漏洞）
curl -s --noproxy '*' -H 'Content-Type: application/json' \
     -d '{"compiler":"0.0.27","variant":"vuln_inline"}' http://127.0.0.1:$HP/api/check   # rc=1 拒绝：external package was not granted
curl -s --noproxy '*' -H 'Content-Type: application/json' \
     -d '{"compiler":"0.0.26","variant":"vuln_inline"}' http://127.0.0.1:$HP/api/run     # 打印 BLOOD_REPRO_SECRET_163680=...
```

## 瘦身审计

- `slimming.profile = repro-rebuild`；
- `before_bytes = 1163037803`（首次构建：debian trixie-slim + clang/lld/python3/git + 两套编译器
  release 解包，含 `blood-dev` 与 `share/`）；
- `after_bytes = 1059323794`（最终镜像：多阶段构建，release tar 不进最终镜像；移除 `blood-dev`/`share/`；
  git/perl 只存在于 pkglock 构建阶段，不进入最终镜像；清理 docs/man/locale/apt lists）；
- `methods` 见 `MANIFEST.json`；`verified_digest` 等于最终镜像 digest。

## 已知现象

- 首次对某个变体跑 `blood run` 需要原生编译（clang + lld），通常 1–3 秒；单次请求由服务串行执行。
- `/api/check` 返回 JSON 中的 `returncode` 是 `blood check` 的退出码：0 表示通过，1 表示拒绝；
  `stderr` 含拒绝原因。
- 镜像内包缓存已预热；运行期不需要网络，也不需要 git。

## 这个环境不展示什么（边界）

- 只验证 `.Fs` 能力（`read_text`），未逐一实测 `.Net`/`.Process`/`.Ffi` 等其余能力位。
- 依赖以镜像内 `file://` 本地 git 仓库模拟「外部 fetched 依赖」，未用公网 git 托管或 `.Blood` catalog。
- 修复提交里提到的「same-home `@deriver` `priv` trait 操作」路径未构造动态用例。
- 扩展候选 `CVE-2026-163681` 是同日队列种子（rank 79），已按 `QUEUE_SEED_CVE` 跳过，本项目未包含其复现。

## 安全声明

- 容器内是演示用固定秘密文件与本地仓库，无真实凭据。
- 仅用于漏洞验证，不用于生产；**严禁暴露公网或不可信网络**（`-P` 发布到所有接口，实验后 `docker rm -f`）。

## CVE-2026-163681（本轮追加，worker w101）

Blood 0.0.26 的 `bproto` 生成的 protobuf `map` 字段解码器对每个新 entry 线性扫描已有条目
（O(n^2)，CWE-407）：含大量不同 key 的报文即可耗尽 CPU 卡住解码 worker；0.0.27 改为
≤8 条线性扫描、超过后惰性建立 `std.BTreeMap` key 索引（提交 853edb93c6361017f5f18c6174226a09def67aca）。

- `REPORT-CVE-2026-163681.md` —— 复现报告（复现结果：PASS）。
- `poc/cve-2026-163681.py` —— 单文件 PoC，`python3` 直接运行。
- `evidence/CVE-2026-163681.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据（465 帧，5,935,352 B）。
- `docs/CVE-2026-163681-nvd-candidates.md` —— 本轮扩展检索候选表（命中 164、候选 163、已选 0）。

注：上文「这个环境不展示什么（边界）」中「扩展候选 CVE-2026-163681 … 本项目未包含其复现」是
上一轮（CVE-2026-163680，w103）的说明；本轮 w101 已追加 CVE-2026-163681 的复现。镜像 digest 不变，
仍为 `sha256:74e1ac8272bd6ec41a8f7306a8abb9fc0fd9d090719425d53a3bb452c4857a59`。

复现环境与启动（与 CVE-2026-163680 共用同一镜像 digest；本 CVE 的 harness 在运行期只读挂载注入，
harness 材料在交付目录之外的 `/home/wsl/chat/blood_0.0.26_build/harness-cve-2026-163681/`）：

```bash
HARNESS=/home/wsl/chat/blood_0.0.26_build/harness-cve-2026-163681
docker run -d -P --name blood-cve-163681 -v "$HARNESS":/harness:ro "$IMG" bash /harness/start.sh
HP=$(docker port blood-cve-163681 8080/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-163681.py --target "http://127.0.0.1:$HP"
docker rm -f blood-cve-163681
```

- `GET /health` —— 4 个解码器（bproto 0.0.26/0.0.27 生成 × blood 0.0.26/0.0.27 编译的交叉对照）与哈希；
- `POST /api/decode?decoder=<name>&repeats=<k>` —— body 为原始 protobuf 报文，返回生成解码器
  进程内的解码耗时（ns）。

关键数据（本次验证运行）：同一 128000-key / 1,257,984 B 报文，0.0.26 生成解码器 4.86 s，
0.0.27 生成解码器 10.06 ms（483x）；0.0.26 16000→128000（8x 输入）增长 154x，0.0.27 为 7.7x；
交叉编译对照表明差异来自生成的代码（bproto 修复），不是编译器差异。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163680 | PASS | 171 | evidence/CVE-2026-163680.pcap | poc/cve-2026-163680.py | REPORT-CVE-2026-163680.md | Blood 0.0.26 accepted @deriver-generated app.SeedF_out needing std.sys.Fs for three cone variants (@inline helper, const, generated helper) whose deriver touches an external caps:[] dep; 0.0.27 rejected all three with 'which its external package was not granted'; 0.0.26 run printed BLOOD_REPRO_SECRET_163680 from /opt/repro/secret.txt via std.sys.Fs, 0.0.27 refused the same run; controls: no-ext-call accepted, granted-.Fs accepted, own-no-Fs refused, direct call into caps:[] dep refused |
| CVE-2026-163681 | PASS | 465 | evidence/CVE-2026-163681.pcap | poc/cve-2026-163681.py | REPORT-CVE-2026-163681.md | bproto 0.0.26 map decoder quadratic: 128000-key 1257984B message decode 4858.56ms (0.0.26) vs 10.06ms (0.0.27) = 483x; 0.0.26 8x-input growth 154x vs 0.0.27 7.7x; steps 4.51x/5.06x; cross-compile follows generated code (23.3x gen26, 4.4x gen27); entries==N |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
