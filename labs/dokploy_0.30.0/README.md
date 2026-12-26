# Dokploy 0.30.0 —— CVE-2026-159640 复现环境

最小工作流复现镜像（`role=repro`）：Node 原生 http 服务暴露与 Dokploy tRPC 等价的
`patch.create` / `application.deploy` 两个操作，命令拼接逻辑逐行照搬上游 v0.30.0
`packages/server/src/services/patch.ts` 的 `generateApplyPatchesCommand()`。

## 镜像与 tar

- 镜像：`dokploy:0.30.0`（digest `sha256:8aee2498cb77d95fbd6ad0d788e731021d57932b1a8f6f438dce467bf66ee0d8`）
- 外部 tar：`/home/wsl/chat/docker_tar/dokploy_0.30.0.tar`（交付目录之外；`tar_sha256`/`tar_bytes` 以 `MANIFEST.json` 为准）
- 校验与导入：

```bash
sha256sum /home/wsl/chat/docker_tar/dokploy_0.30.0.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i /home/wsl/chat/docker_tar/dokploy_0.30.0.tar
docker images | grep dokploy                              # 应见 dokploy:0.30.0
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：264173252（`dokploy:0.30.0_full`，含上游源码树）
- after_bytes：226806633（`dokploy:0.30.0`，仅运行时文件）
- methods：`multi-stage-build`、`drop-upstream-source-tree-and-docs`、`single-runtime-layer`
- 瘦身后已重新跑 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 启动

```bash
docker run --rm -P --name dokploy-repro-0.30.0 dokploy:0.30.0
docker port dokploy-repro-0.30.0 3000/tcp      # 取宿主端口（-P 每次重新分配，端口不固定）
```

- 容器内服务监听 3000/tcp，**无默认口令页**；鉴权用 API token，默认 `dokploy-repro-token`
- 可用环境变量覆盖：`AUTH_TOKEN`（API token）、`APPLICATIONS_PATH`（默认 `/etc/dokploy/applications`）、`PORT`（默认 3000）
- 默认 token 很弱，仅用于本地复现；`-P` 会把端口发布到宿主所有接口，**严禁暴露公网或不可信网络**

## 一键验证

```bash
P=$(docker port dokploy-repro-0.30.0 3000/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' http://127.0.0.1:$P/healthz
# 应返回 {"ok":true,"version":"0.30.0"}
python3 poc/cve-2026-159640.py --target http://127.0.0.1:$P
# 末行应为 REPRO_VERDICT: PASS ...
```

完整抓包验证（需全新容器，PoC 假定补丁库为空）：

```bash
docker rm -f dokploy-repro-0.30.0; docker run -d -P --name dokploy-repro-0.30.0 dokploy:0.30.0
P=$(docker port dokploy-repro-0.30.0 3000/tcp | head -1 | sed 's/.*://')
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-159640.py \
  --target http://127.0.0.1:$P --cve CVE-2026-159640 --capture-port $P --iface lo --max-secs 60 --update-manifest --force
```

## 已知现象（不是坏了）

- **抓包必须 `--iface lo`**：容器端口经 docker-proxy 在宿主环回上，WSL2 下 dumpcap 打开接口后约 1-2s 才投递包，PoC 首尾各留了 2s / 2.5s 等待；否则 PCAP 为 0 帧或只含首个请求
- PoC 的对照组（零补丁 / 正常补丁）假定补丁库初始为空，重复对同一容器运行会因旧补丁残留而失败 —— 每次验证请起全新容器
- 镜像是**最小工作流复现镜像**，不含 Dokploy UI / tRPC / PostgreSQL / Redis / Docker 守护进程，详见 `REPORT-CVE-2026-159640.md` §7

## 边界（这个环境不展示什么）

- 不展示 Dokploy 完整发行版行为：鉴权用静态 token 模拟「已认证且有 service create 权限的用户」，数据库为内存存储，部署命令用 `bash -c` 本地执行（上游为 SSH/docker exec 执行同一命令文本）
- 未覆盖 `patch.saveFileAsPatch`、compose 类型部署、远程 server 路径
- 未构建 v0.31.0 修复镜像做动态对照（修复差异见报告 §5.3 源码对比）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159640 | PASS | 94 | evidence/CVE-2026-159640.pcap | poc/cve-2026-159640.py | REPORT-CVE-2026-159640.md | Dokploy 0.30.0 patch filePath 命令注入/路径穿越：未认证创建被拒(401)；零 patch 与正常 patch deploy 无注入；filePath 含 ../×5 将 TRAVERSAL-RV-341dfc9b2317ed4b3865c8d4 写入 /tmp 并被读回；filePath 引号逃逸后 deploy 命令经 bash 执行，stdout 出现 INJECTED-RV-341dfc9b2317ed4b3865c8d4 与 id 输出(INJECTED-RV-341dfc9b2317ed4b3865c8d4) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
