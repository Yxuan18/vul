# dots.ocr 36d7248 漏洞复现镜像（CVE-2026-160205）

本目录是 `dots.ocr`（提交 `36d7248`）在 **CVE-2026-160205** 下的漏洞复现交付包：
镜像、启动方式、一键验证、证据与边界。

## 1. 镜像与外部 tar

- 镜像（本地 tag）：`dotsocr:36d7248_night004`（`role=repro`）
  - digest：`sha256:c7027eedc26d8fa6a442f3b1be987b2978b346b854db017db25c51f820bf3ae1`
  - 最终体积：555,887,839 bytes（约 530 MiB）
- 外部 tar：交付目录之外的 tar 目录（构建时使用 `/home/wsl/chat/docker_tar`），文件名
  `dotsocr_36d7248_night004.tar`
  - sha256：`4ce23017350a426add7d450a66b6a7ac83b7e6b47809a9d6e72b37b62b66cd29`
  - 字节数：569,743,872（与 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 一致）
  - 校验：`sha256sum /home/wsl/chat/docker_tar/*.tar` 与 `MANIFEST.json` 的 `tar_sha256` 对比
    （交付目录内不放 tar，也不保留 `.tar.sha256` 文件）

导入与启动:

```bash
docker load -i /home/wsl/chat/docker_tar/dotsocr_36d7248_night004.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':36d7248_night004$' | head -1)

# 容器内 7860 → 宿主随机回环端口（-P/0 每次端口不同，必须现查）
docker run -d --name dotsocr-36d7248 -p 127.0.0.1:0:7860 "$IMG"
docker port dotsocr-36d7248 7860/tcp          # 例：127.0.0.1:32823
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<宿主端口>/
```

## 2. 镜像瘦身审计摘要（`repro-rebuild`）

- profile：`repro-rebuild`
- before_bytes：`1112052216`（1.11 GB，未瘦身的原始构建：base + 全量 pip 安装含 cache + 整个仓库源码根用户运行）
- after_bytes：`555887839`（约 530 MiB，约 -50%）
- methods：`slim-base`、`dockerignore`、`no-cache-pip-install`、`drop-pip-and-ensurepip`、
  `drop-__pycache__`、`drop-unused-heavy-deps(pymupdf-layout/onnxruntime/networkx/hf_xet)`、
  `drop-pandas-tests`、`drop-repo-assets`、`non-root-runtime`
- 瘦身后重新用 `repro-verify.sh` 验证（`verified_digest` = 镜像 digest）再写 `slimming` 审计；
  详细见 `MANIFEST.json` 的 `image.slimming`。

## 3. 默认凭据与访问

- **无需凭据**：Gradio demo 没有任何登录/鉴权，任何能访问到端口的人都能使用页面与
  `/gradio_api/call/*` 接口。这正是 CVE-2026-160205 的前提，不是配置遗漏。
- 上游默认把 demo 绑在 `0.0.0.0:7860`（`demo/demo_gradio_batch.py` 的 `_launch_compat()`，
  `server_name="0.0.0.0", debug=True`）。**本复现环境出于实验安全只映射到宿主 `127.0.0.1`。**
- 容器以非 root 用户 `demo`（uid 1000）运行；漏洞利用后命令即以该用户身份执行。

## 4. 一键验证

```bash
# 宿主机上（工作目录为本交付目录）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160205.py \
    --target http://127.0.0.1:<宿主端口> --cve CVE-2026-160205 \
    --capture-port <宿主端口> --project . --update-manifest --force
```

PoC 会做三件事：良性脚本对照、`import os` 被拒对照、自省 payload 逃逸并执行
`echo <nonce> && id -u && id && hostname`；日志区会回显 `uid=1000(demo) ...`。
证据与结论见 `REPORT-CVE-2026-160205.md`、`evidence/CVE-2026-160205.pcap`、
`MANIFEST.json`。

手工验证（不抓包）:

```bash
REPRO_NONCE=manual python3 poc/cve-2026-160205.py --target http://127.0.0.1:<宿主端口>
```

## 5. 已知现象（不是镜像坏了）

- 启动日志会出现 Gradio 5 的 `DeprecationWarning`（`css` / `show_api` 在 Gradio 6 会被移除），
  这是上游 demo 针对 Gradio 4/5 写的兼容代码，**不影响启动与功能**。
- 容器内部署没有 vLLM 模型服务，所以页面上的「Parse」解析功能会报连接后端失败（`Server IP/Port`
  指向的 `127.0.0.1:8000` 没有服务）。**这不影响本漏洞复现**：高级脚本面板不需要模型后端，
  `ids_state` 为空也能执行。
- 镜像使用 `gradio==5.50.0`（仓库 `requirements.txt` 未锁版本；5.50.0 是最后 5.x，与上游
  demo 的 `show_api` / `gr.Timer` / `gr.render` 用法兼容）。Gradio 6.x 未测。
- 镜像内不含 `assets/` 示例图（56 MB，README 用）与 pymupdf layout / onnxruntime / networkx 等
  本漏洞路径不需要的依赖（瘦身），不影响 `demo/demo_gradio_batch.py` 启动与漏洞触发。

## 6. 安全声明

- 该 demo **无认证**，且 CVE-2026-160205 可导致未认证 RCE。**严禁把本镜像/服务暴露到公网或
  任何不可信网络**，只应在隔离的实验网络或回环地址上运行。
- 复现实验结束后请 `docker rm -f <容器名>` 清理容器。

## 7. 这个环境不展示什么（边界）

- 不包含 vLLM / 模型权重，不展示真实 OCR 解析结果链路。
- 不展示浏览器 UI 的点击交互（PoC 直接调用按钮绑定的 `/gradio_api/call/run_user_script_stream`）。
- 未覆盖 Gradio 6.x、未覆盖 `demo/` 下其它 demo 脚本。
- 上游是否已修复、其它版本是否受影响，不在本交付包结论内。

## 8. 漏洞复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160205 | PASS | 116 | evidence/CVE-2026-160205.pcap | poc/cve-2026-160205.py | REPORT-CVE-2026-160205.md | unauthenticated POST http://127.0.0.1:32823/gradio_api/call/run_user_script_stream -> exec() sandbox escape: import os blocked (ImportError: __import__ not found) but __subclasses__ -> os._wrap_close.__init__.__globals__['sys'].modules['os'].popen() returned 'uid=1000(demo) gid=1000(demo)' and container hostname 5bc940c309b9 (nonce RV-40570b97c80cb904d4d269cd echoed by the shell) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
