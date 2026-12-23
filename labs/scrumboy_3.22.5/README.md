# scrumboy 3.22.5 漏洞复现交付

CVE-2026-97695 —— Scrumboy 3.22.5 临时 board 认领（`POST /api/board/{slug}/claim`）未校验创建者，
任意已认证用户知道他人临时 board 的 slug 即可将其 claim 为永久项目并夺走所有权（CWE-863）。
3.22.6 修复。

## 交付内容

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema 1；镜像 digest、tar、CVE 条目、nonce/PCAP 绑定） |
| `REPORT-CVE-2026-97695.md` | 漏洞复现报告（含静态依据、复现步骤、判定依据、边界） |
| `poc/cve-2026-97695.py` | PoC（双实例：3.22.5 漏洞触发 + 3.22.6 修复对照） |
| `evidence/CVE-2026-97695.pcap` | `repro-verify.sh` 本次运行的抓包（含 nonce），sha256/帧数见 MANIFEST |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `docs/CVE-2026-97695-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索候选文档 |
| `scrumboy_3.22.5.tar` | 复现镜像 tar（双版本：3.22.5 漏洞 + 3.22.6 修复对照） |

## 镜像与运行

镜像是多阶段构建的 Go 单体（`alpine:3.20` 运行时），内含两个互相独立的 Scrumboy 实例：

- 容器端口 `8080`：v3.22.5（漏洞版）
- 容器端口 `8081`：v3.22.6（修复对照版）

载入并运行（镜像 tag 可用 `docker load` 输出的 `<前缀>/scrumboy:3.22.5`，摘要以 MANIFEST 的
`image.digest` 为准）：

```bash
docker load -i scrumboy_3.22.5.tar
docker run -d --name scrumboy-repro \
  -p 127.0.0.1:18965:8080 -p 127.0.0.1:18966:8081 <镜像前缀>/scrumboy:3.22.5
curl -s --noproxy '*' http://127.0.0.1:18965/api/version   # {"version":"3.22.5"}
curl -s --noproxy '*' http://127.0.0.1:18966/api/version   # {"version":"3.22.6"}
```

默认 `SCRUMBOY_MODE=full`；数据保存在容器内 `/data/vuln` 与 `/data/fixed`（无宿主卷，重启容器即干净状态）。

> 安全提示：这是**漏洞复现靶场**，容器内是默认无鉴权引导（bootstrap）的真实应用，**严禁暴露到公网
> 或不可信网络**；本交付只映射到 `127.0.0.1`。

## 复现

```bash
# 从全新容器启动后：
REPRO_NONCE=manual-run python3 poc/cve-2026-97695.py \
    --target http://127.0.0.1:18965 --fixed-target http://127.0.0.1:18966

# 用验证器 + 自动抓包（与交付证据同一条路径）：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-97695.py \
    --target http://127.0.0.1:18965 --cve CVE-2026-97695 \
    --capture-filter "tcp port 18965 or tcp port 18966" --project . --force

# 验证后清理容器：
docker rm -f scrumboy-repro
```

（`$KIT` 为 vul 插件的 `kit/` 目录。）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-97695 | PASS | 284 | evidence/CVE-2026-97695.pcap | poc/cve-2026-97695.py | REPORT-CVE-2026-97695.md | 3.22.5：B 对 A 的临时 board(83ptwkvl) claim → 204，board 变持久且 B=maintainer 并写入 CLAIMED-BY-B-RV-9ec684e40a7a71a0fb66dfa8，原创建者 A 访问 → 404、A 列表不再含该 board；3.22.6 同一 B claim → 404 NOT_FOUND，board 仍为临时、A 保持 maintainer、B 列表空，A 自己 claim → 204 正常 |
| CVE-2026-149484 | PASS | 196 | evidence/CVE-2026-149484.pcap | poc/cve-2026-149484.py | REPORT-CVE-2026-149484.md | 3.22.5 OIDC 回调：return_to=/%09/evil.example.test → 302 Location='/\t/evil.example.test' (TAB 绕过 '//' 前缀检查，浏览器规范化后为 //evil.example.test)；对照 //evil.example.test 与 https://evil.example.test 均被净化为 '/' |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 门禁

- `repro-verify.sh`（动态验证）：`REPRO_VERIFY: PASS`
- `delivery-check.sh` / `clean-delivery.sh`（结构门禁）：末行 `CLEAN_DELIVERY: PASS`
- 构建脚本、源码压缩包与检索中间结果在兄弟目录 `../scrumboy_3.22.5_build/`（清理归档，不删除）
