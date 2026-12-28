# BrodyGaudel/bank（commit 7998b9b）硬编码 JWT 签名密钥复现环境（CVE-2026-160159）

本目录是 BrodyGaudel/bank 的 Docker 复现环境与证据交付包：一个可离线导入的最小化复现镜像、
1 条 CVE 的 PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。所有结论以 `MANIFEST.json` 与
`repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | BrodyGaudel/bank，commit `7998b9b18c4be74fb1058eb545cbbec4893158a1` |
| 镜像标签 | `bank:7998b9b-w045`（无组织前缀，按本批项目惯例；镜像名不含配置的禁用前缀） |
| 镜像 digest | `sha256:1974efc77bbbb030beb49bc95bb1ebeabf2275d7660878d283d93fe505f4bf30` |
| 镜像体积 | 288,049,090 字节（288MB） |
| 瘦身审计 | `profile=repro-rebuild`，before 441,256,388 → after 288,049,090 字节（基线为 JDK 单阶段镜像；改为 JRE 运行镜像、丢弃 JDK/Maven 工具链、源码树与 Maven 缓存，仅保留 fat jar） |
| 外部 tar | 不在交付目录内，位于 `/home/wsl/chat/docker_tar/`（文件名不写入交付件，校验以 MANIFEST 为准） |
| tar sha256 / 字节数 | 见 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` |

导入与校验（校验和以 `MANIFEST.json` 为准）：

```bash
# 在外部 tar 目录按 MANIFEST 的 tar_sha256 核对（可选）
sha256sum *.tar

docker load -i <外部 tar 目录中的本镜像 tar>
docker image inspect bank:7998b9b-w045 --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:1974efc77bbbb030beb49bc95bb1ebeabf2275d7660878d283d93fe505f4bf30
```

## 2. 启动与端口

```bash
docker run -d --name bank_w045 -p 127.0.0.1:18886:8886 bank:7998b9b-w045
curl --noproxy '*' http://127.0.0.1:18886/bank/customers/list   # 无 token 期望 403
```

- 容器内监听 `8886`，context-path `/bank`。README 示例只绑定宿主回环 `127.0.0.1`；
  请勿把该实验端口暴露到公网或不可信网络。
- 镜像内含 `customer-service` 原样的安全代码与 `application.properties`（硬编码 JWT 密钥），
  仅把 JPA/MySQL 持久层替换为内存桩（返回 2 条预置客户记录）。最小化边界详见
  `REPORT-CVE-2026-160159.md` §2。

## 3. 交付内容

| 路径 | 说明 |
|---|---|
| `poc/cve-2026-160159.py` | 硬编码密钥伪造 JWT 访问受保护接口的 PoC（含 3 个对照组） |
| `evidence/CVE-2026-160159.pcap` | 本次验证抓包（66 帧，含 nonce） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据校验与抓包元数据 |
| `REPORT-CVE-2026-160159.md` | 复现报告（结论、边界、判据、对照） |
| `MANIFEST.json` | 交付契约（镜像 digest / tar / 瘦身审计 / CVE 结论） |

## 4. 验证与结论

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160159 | PASS | 66 | evidence/CVE-2026-160159.pcap | poc/cve-2026-160159.py | REPORT-CVE-2026-160159.md | 硬编码 HS256 密钥 AaZzBbCcYyDdXxEeWwFf 伪造 token 被 JWTAuthorizationFilter 接受: 无 token=403、错误密钥=401，伪造 token 访问 /bank/customers/list 得 200 与 2 条客户数据 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

- 扩展复现：未扩张 —— 已达 08:10 停派截止（未运行 nvd-search.sh，未创建候选文档）。
