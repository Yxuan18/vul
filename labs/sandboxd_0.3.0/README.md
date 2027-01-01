# sandboxd 0.3.0 — 漏洞复现交付

沙箱控制面 sandboxd（v0.3.0）的公开 v1 文件 API 复现项目。所有结论以 `MANIFEST.json` 为准。

## 索引

| 内容 | 路径 |
|---|---|
| 交付契约（镜像 digest / tar 绑定 / CVE 条目） | `MANIFEST.json` |
| 复现报告：CVE-2026-163686（safeJoin 词法校验未解析符号链接，CWE-59） | `REPORT-CVE-2026-163686.md` |
| PoC（单文件，可独立运行） | `poc/cve-2026-163686.py` |
| 抓包证据 + 校验和 + 抓包溯源 | `evidence/CVE-2026-163686.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` |
| 扩展候选文档 | `docs/CVE-2026-163686-nvd-candidates.md` |

## 复现环境

- 镜像：`sandboxd:0.3.0`（role=repro），digest 见 `MANIFEST.json` 的 `image.digest`。
- 镜像 tar 在交付目录之外（路径/哈希见 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes`）。
- 容器启动（随机宿主端口，端口自行查询；宿主端口不要暴露到不可信网络）：

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'sandboxd:0.3.0$' | head -1)
docker run -dP --name sandboxd-repro "$IMG"
HP=$(docker port sandboxd-repro 9000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-163686.py --target 127.0.0.1:$HP
```

镜像内的复现布局（租户 workspace、已植入的符号链接、控制面 token 环境文件、加密密钥与 SQLite
状态库路径）见 `REPORT-CVE-2026-163686.md` §3。控制面 API 需要部署配置里的 Bearer 服务令牌，
PoC 使用复现环境内的固定令牌（见报告 §2/§3）。
