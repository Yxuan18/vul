# super-agent-party 0.4.3 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160136 | PASS | 158 | evidence/CVE-2026-160136.pcap | poc/cve-2026-160136.py | REPORT-CVE-2026-160136.md | unauthenticated upload-zip+start-node executed index.js: uid=1000 node=v20.20.2 nonce=RV-54cd0ad2e7a4f1377f5b3799 marker='node-extension-executed uid=1000 nonce=RV-54cd0ad2e7a4f1377f5b3799 pid=81' |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付说明

- 目标：heshengtao/super-agent-party v0.4.3（上游 tag `v0.4.3`，commit `3b774de3063de130f1cee842af8e5d26c8867a10`）
- 镜像：`super-agent-party:0.4.3-w030`，role `repro`，digest 见 `MANIFEST.json`（外部 tar 在交付目录之外的镜像 tar 目录，校验和以 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 为准）
- 漏洞：CVE-2026-160136 —— Extension Management API（`py/extensions.py`）缺失认证；未认证 `upload-zip` + `start-node` 可安装并执行扩展 `index.js`
- 报告：`REPORT-CVE-2026-160136.md`；PoC：`poc/cve-2026-160136.py`；抓包：`evidence/CVE-2026-160136.pcap`
- 扩展候选检索：`docs/CVE-2026-160136-nvd-candidates.md`（NVD API + CVE.org；已选 0 条，候选均版本不匹配）
- 复跑 PoC 需要起容器并只绑定本机回环端口，例如：

  ```bash
  docker load -i <外部镜像 tar 文件>
  IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'super-agent-party:0.4.3-w030' | head -1)
  docker run -d --name sap-repro -p 127.0.0.1::3456 "$IMG"
  HP=$(docker port sap-repro 3456 | sed 's/.*://')
  REPRO_NONCE=manual-test python3 poc/cve-2026-160136.py --target "http://127.0.0.1:$HP"
  ```

- 安全提示：该应用后端自身没有任何认证；**严禁把该复现容器的 3456 端口暴露到公网或不可信网络**，只绑 `127.0.0.1`。容器内以非 root 用户 `app`（uid 1000）运行。
- 镜像为瘦身复现构建：未安装可选 ML 依赖、裁剪了 `doc/`、`vrm/`、`static/{libs,fontawesome,source}` 与 Google API discovery 文档；扩展管理 API 路径完整保留。构建脚本在交付目录之外（兄弟构建目录）。
