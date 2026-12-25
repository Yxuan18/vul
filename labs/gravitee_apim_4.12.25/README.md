# Gravitee API Management (APIM) Gateway 4.12.25 漏洞复现交付

CVE-2026-158335：Gravitee APIM Gateway `< 4.12.26` 的计划选择规则 SpEL 注入（CWE-917）。
计划管理者（API OWNER）把 `T(java.lang.Runtime).getRuntime().exec(...)` 这类 SpEL 存进计划的
`selectionRule`，Gateway 收到请求时由 `PlanBasedAuthenticationHandler.canHandleSelectionRule()`
用 `StandardEvaluationContext` 求值，从而以 Gateway 服务账号执行 OS 命令。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158335 | PASS | 132 | evidence/CVE-2026-158335.pcap | poc/cve-2026-158335.py | REPORT-CVE-2026-158335.md | selectionRule SpEL evaluated by real PlanBasedAuthenticationHandler.canHandleSelectionRule: exec('id') output contains uid= -> HTTP 200 canHandle:true (403 for false / echo-hello controls), and exec('sh -c id>/var/lib/gravitee-plan/pwned-<nonce>.txt') wrote uid=1001(graviteeio) inside the gateway container; fixed 4.12.26 rejects the same payload with EL1004E |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 一键环境

交付目录内已带导出的镜像 tar：`gravitee_apim_4.12.25.tar`
（镜像 tag `gravitee-apim:4.12.25`，digest `sha256:32f8c9db20bda8ab8ff58be5f583dd826007649c04fe5c1ae84a28eb746cf62e`）。

```bash
# 1) 载入镜像（sha256/字节数见 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes）
docker load -i gravitee_apim_4.12.25.tar

# 2) 启动（端口只发到回环，随机宿主端口；不需要 privileged/cap-add/device/network host）
docker run -d --name gravitee-gw-repro -p 127.0.0.1::8080 gravitee-apim:4.12.25
PORT=$(docker port gravitee-gw-repro 8080/tcp | sed 's/.*://')

# 3) 复核漏洞
curl -sS --noproxy '*' "http://127.0.0.1:${PORT}/_health"
REPRO_NONCE=manual-demo-0001 python3 poc/cve-2026-158335.py --target "http://127.0.0.1:${PORT}"

# 4) 清理
docker rm -f gravitee-gw-repro
```

镜像由 `Dockerfile` 构建（`FROM graviteeio/apim-gateway:4.12.25`，多阶段 `javac` 编译一个小 HTTP harness）。
构建脚本与 Dockerfile、harness 源码位于兄弟目录 `gravitee_apim_4.12.25_build/`
（`clean-delivery.sh` 把非交付物归档到该目录，不在交付目录内）：

```bash
cd gravitee_apim_4.12.25_build
docker build -t gravitee-apim:4.12.25 .
```

## 交付物清单

- `REPORT-CVE-2026-158335.md` —— 完整复现报告（含边界、对照组、PCAP 逐流摘要、修复版对照）
- `poc/cve-2026-158335.py` —— 可独立运行的 PoC（HTTP；末行 `REPRO_VERDICT: ...`）
- `evidence/CVE-2026-158335.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 132 帧真实抓包与校验和
- `docs/CVE-2026-158335-nvd-candidates.md` —— 扩展检索（NVD / CVE.org 关键词）候选与处理结果
- `gravitee_apim_4.12.25.tar` —— 一键复现镜像的导出 tar
- `MANIFEST.json` —— 交付契约（镜像 digest / tar sha256 / CVE 证据绑定）

## 边界与注意事项

- 环境是**最小真实类复现**：`io.gravitee.*` 全部是官方 `graviteeio/apim-gateway:4.12.25` 镜像里
  **未修改的字节码**（含 `PlanBasedAuthenticationHandler`、`DefaultPlanBasedAuthenticationHandler`、
  `KeylessAuthenticationHandler`、spring-expression 6.2.19），harness 只补入站 HTTP 传输与最简
  `AuthenticationContext`，以及一个模拟管理面写入 `selectionRule` 的端点。
- **没有**拉起 MongoDB / Elasticsearch / Management API 组成的完整 APIM 栈，因此没有覆盖
  “通过真实 Management API 写入 `selectionRule`”这一段；详见报告 §2 与 §7。
- 镜像内进程为非 root 的 `graviteeio` 用户；容器不要暴露到公网，用完 `docker rm -f`。
- 交付文档中的 `127.0.0.1` 访问命令需带 `--noproxy '*'`，避免被宿主 HTTP 代理劫持。
- 扩展复现（`expand.enabled=true`，max 5，same_product_only，av_network_only）：**expand 0 selected**
  —— 关键词 `api-management`、通道 `cveorg`，400 条候选中 376 条 other-product / 23 条 av-not-network / 1 条 no-cvss，
  无可复现扩展候选；详见 `docs/CVE-2026-158335-nvd-candidates.md`。
- 构建材料（`Dockerfile`、`GatewaySelectionRuleHarness.java`、`build.sh`）与检索中间文件（`work/`）已被
  `clean-delivery.sh` 归档到兄弟目录 `gravitee_apim_4.12.25_build/`，不在交付根目录内。
