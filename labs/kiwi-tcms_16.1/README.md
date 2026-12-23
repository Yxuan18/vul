# Kiwi TCMS 16.1 —— 复现镜像 + 漏洞复现交付（CVE-2026-77437 / CVE-2026-77435）

本目录是交付根目录：一个 Kiwi TCMS **16.1** 通用复现镜像（`role=repro`，容器内同时跑 16.1 受影响实例
与 16.2 修复版对照实例），以及两条 Kiwi TCMS 漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-77437**（种子，8.5 HIGH，CWE-200 / CWE-943）：RPC filter 方法的 ORM lookup 注入 ——
  已认证用户在拥有相应 API 权限时，可通过查询是否匹配（oracle）逐字符推断敏感列（Django 口令哈希、
  缺陷跟踪器明文 API 口令），这些值并不在响应里返回。
- **CVE-2026-77435**（关联漏洞，7.7 HIGH，CWE-697 / CWE-918）：`Bug.details` 用字符串前缀匹配 tracker，
  任何已登录用户可用"前缀混淆"的主机名触发 OpenGraph 回退并跟随重定向，SSRF 到内部服务并读回其
  OpenGraph 元数据。

交付内容：

- 交付契约：`MANIFEST.json`（schema 1：镜像 digest、tar sha256/bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-77437.md`、`REPORT-CVE-2026-77435.md`
- PoC：`poc/cve-2026-77437.py`、`poc/cve-2026-77435.py`
- 证据：`evidence/CVE-2026-77437.pcap`、`evidence/CVE-2026-77435.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-77437-nvd-candidates.md`（命中 57、候选 56、自动选中 0）
- 镜像 tar：项目根 `kiwi-tcms_16.1.tar`（约 722 MB）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-77437 | PASS | 12664 | evidence/CVE-2026-77437.pcap | poc/cve-2026-77437.py | REPORT-CVE-2026-77437.md | Kiwi TCMS 16.1: User.filter lookup oracle recovered victim77437 hash pbkdf2_sha256$1200000$18HfGMUaXEcMEuLrlXV25C$pHgKdf38JNPRp8Ais0kVdJU5oqph8GQ9/UN8UnDKSxc= (response omits password, 691 RPC calls) and default-Tester BugTracker.filter recovered api_password JiraApiToken-77437-Qz7Kx2Lm; Kiwi TCMS 16.2 rejected the same lookups with 'Unsupported field' while normal filters still work |
| CVE-2026-77435 | PASS | 122 | evidence/CVE-2026-77435.pcap | poc/cve-2026-77435.py | REPORT-CVE-2026-77435.md | Kiwi TCMS 16.1 Bug.details (plain Tester) accepted http://tracker.example.test.evil77435/redir/77435: string prefix matched tracker base_url http://tracker.example.test and the OpenGraph fallback followed the 302 to the internal-only service, returning title='INTERNAL-ONLY-METADATA-77435' description='internal-only-token=SSRF-77435-9f3a1c7d' url='http://127.0.0.1:19090/secret/77435'; direct http://127.0.0.1:19090/secret/77435 returned {} and 16.2 returned {} for the bypass URL while the legit URL still works |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`kiwi-tcms:16.1`；digest：`sha256:aa9a119555b76a6c724c760d46ea47a592a779b00ca1c30a181f46ff783724d8`
- 交付 tar：项目根 `kiwi-tcms_16.1.tar`（`tar_sha256=8ced78b5b66c231ae6f47a0255b40a994f131e2fa7b70354fe2e3a1dc10f80e5`，
  `tar_bytes=756105728`，见 `MANIFEST.json`；校验：`sha256sum kiwi-tcms_16.1.tar`）
- 构建：`docker.1ms.run/library/python:3.12-slim` + 两个独立 venv，源码取自 GitHub `kiwitcms/Kiwi` tag：
  - `/Kiwi/16.1` + `/venv161`：tag `v16.1` 源码 + `requirements/base.txt` 依赖（Django 6.0.6、
    django-modern-rpc 1.1.0 等）——**受影响版本**
  - `/Kiwi/16.2` + `/venv162`：tag `v16.2` 源码 + 依赖（Django 6.0.7、django-modern-rpc 2.1.0 等）——
    **上游修复版，同配置对照**
  - 数据库：两个实例各自独立的 SQLite（构建期 `migrate` + seed）；设置覆盖在
    `tcms_settings_dir/zz_repro.py`（仅数据库/会话/DEBUG，RPC 源码零改动）
  - 构建文件与源码分析材料已归档到兄弟目录 `kiwi-tcms_16.1_build/`（不在交付目录内）
- 镜像名不含私有前缀（本地构建时打了 `<image_prefix>/kiwi-tcms:16.1`，交付 tar 的 RepoTags 为
  `kiwi-tcms:16.1`，与 MANIFEST 一致）

## 导入镜像

```bash
docker load -i kiwi-tcms_16.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^kiwi-tcms:16\.1$' | head -1)
echo "$IMG"                     # kiwi-tcms:16.1
sha256sum kiwi-tcms_16.1.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name kiwi_77437 \
  -p 127.0.0.1:2880:8000 \
  -p 127.0.0.1:2881:8001 \
  "$IMG"
# 等就绪（约 5–15 秒）
for i in $(seq 1 40); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:2880/accounts/login/ | grep -q 200 && \
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:2881/accounts/login/ | grep -q 200 && break
  sleep 2
done
docker logs kiwi_77437 | tail -3    # "kiwi-lab: 16.1 (affected) on :8000 ..., 16.2 (fixed) on :8001 ..." / "lab ready"
docker port kiwi_77437              # 8000/tcp -> 127.0.0.1:2880, 8001/tcp -> 127.0.0.1:2881
```

- 容器内 `:8000` = **Kiwi TCMS 16.1**（受影响）；`:8001` = **Kiwi TCMS 16.2**（修复版对照）。
- 启动时自动 seed 的实验数据（两个实例相同、各自独立 SQLite）：
  - `attacker77437` / `AttackerPassw0rd-77437` —— Tester 组 + 额外授予 `auth.view_user`
  - `victim77437` / `VictimPassw0rd-77437` —— 普通用户（其口令哈希是 CVE-2026-77437 的 oracle 目标）
  - `tester77437` / `TesterPassw0rd-77437` —— 仅默认 Tester 组（无 `auth.view_user`）
  - `admin77437` / `AdminPassw0rd-77437` —— 超级用户（仅供人工检查）
  - 缺陷跟踪器 `corp-jira-77437`（`api_username=svc-kiwi-77437`，
    `api_password=JiraApiToken-77437-Qz7Kx2Lm`）—— CVE-2026-77437 的第二个 oracle 目标
  - 缺陷跟踪器 `tracker-77435`（`tracker_type=tcms.issuetracker.types.IssueTrackerType`，
    `base_url=http://tracker.example.test`）—— CVE-2026-77435 的 OpenGraph 回退 tracker
- 容器内附加的 CVE-2026-77435 实验组件（只监听容器 loopback，不发布到宿主）：
  - `127.0.0.1:80`（`tracker.example.test`）：`/legit/<id>` 正常 OpenGraph 页面；`/redir/<id>` → 302 →
    `http://127.0.0.1:19090/secret/77435`
  - `127.0.0.1:19090`：内部服务（OpenGraph 页面含 `INTERNAL-ONLY-METADATA-77435` /
    `internal-only-token=SSRF-77435-9f3a1c7d`）
  - `/etc/hosts`（容器内）：`tracker.example.test` 与 `tracker.example.test.evil77435` → 127.0.0.1
  - 命中日志：`docker exec kiwi_77437 tail -10 /var/log/ssrf-internal.log`
- **安全提示**：以上口令/API token 都是实验用弱口令；镜像只用于本地复现，请保持 `-p 127.0.0.1:` 绑定，
  严禁把该容器暴露到公网或不可信网络。

## 一键验证

```bash
# 两条 PoC 各自独立运行（约 8 秒 / 约 2 秒）
python3 poc/cve-2026-77437.py --target http://127.0.0.1:2880 --fixed http://127.0.0.1:2881
python3 poc/cve-2026-77435.py --target http://127.0.0.1:2880 --fixed http://127.0.0.1:2881
# 两者末行都应是：REPRO_VERDICT: PASS ...

# 带抓包 + nonce 绑定的严格验证（会重写 evidence/*.pcap 与 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-77437.py --project . --target http://127.0.0.1:2880 \
    --cve CVE-2026-77437 --capture-filter "tcp port 2880 or tcp port 2881" --iface lo \
    --max-secs 300 --timeout 600 --force --update-manifest
bash <kit>/scripts/repro-verify.sh poc/cve-2026-77435.py --project . --target http://127.0.0.1:2880 \
    --cve CVE-2026-77435 --capture-filter "tcp port 2880 or tcp port 2881" --iface lo \
    --max-secs 300 --timeout 300 --force --update-manifest
```

说明：`<kit>` 为复现插件的 `kit` 目录（提供 `repro-verify.sh` 等脚本）；两个 PoC 的 `--target` 是 16.1
实例地址，`--fixed` 省略时默认取 target 端口 + 1（即 16.2 对照实例）。

## 关键证据摘要

| CVE | 结论 | PCAP 帧数 | PCAP sha256 | nonce | 一句话 |
|---|---|---|---|---|---|
| CVE-2026-77437 | PASS | 12664 | `ee9115387b61b7c55f338bcb218071a258fccb409476cb4f436ef59b2a82c944` | `RV-7545498f0a525db90d3800fe` | 逐字符恢复 `victim77437` 的 PBKDF2 口令哈希与 `corp-jira-77437` 的明文 `api_password`；16.2 对同类 lookup 报 `Unsupported field` |
| CVE-2026-77435 | PASS | 122 | `c094bff1f5a1b1c170cbe46694428510aca1da0512ec46b593df1bafc8a3fd49` | `RV-0e85dd7e63da1199c1aae5d8` | 前缀混淆主机名 → OpenGraph 回退跟随 302 → 读到内部服务 OpenGraph 元数据；16.2 返回 `{}`，合法 URL 仍可用 |

（同上数据以 `MANIFEST.json` 与 `evidence/SHA256SUMS` / `evidence/MAP.tsv` 为准。）

## 目录结构

```
.
├── MANIFEST.json                      # 交付契约
├── README.md                          # 本文件
├── REPORT-CVE-2026-77437.md           # 种子漏洞报告
├── REPORT-CVE-2026-77435.md           # 关联漏洞报告
├── kiwi-tcms_16.1.tar                 # 交付镜像 tar（已登记 tar_sha256/tar_bytes）
├── docs/CVE-2026-77437-nvd-candidates.md   # 扩展检索候选文档（含两条复现结果行）
├── poc/cve-2026-77437.py
├── poc/cve-2026-77435.py
└── evidence/
    ├── CVE-2026-77437.pcap
    ├── CVE-2026-77435.pcap
    ├── SHA256SUMS
    └── MAP.tsv
```

构建/分析中间材料（Dockerfile、源码 tag 包、构建日志、smoke 脚本等）在兄弟目录
`kiwi-tcms_16.1_build/`；不在交付目录内。
