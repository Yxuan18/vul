# veraison-services 0.0.2609 漏洞复现交付

本目录是 Veraison Services `v0.0.2609`（tag `v0.0.2609`，commit
`21082f2cb82762ad91f0d269be7b285d60cc6f9f`）种子漏洞 `CVE-2026-151949` 的复现交付物：
`tpm-enacttrust` scheme 收到畸形 `TPMT_SIGNATURE`（RSA 算法）时在 go-plugin 子进程内触发
nil 指针解引用 panic 导致该 scheme 永久不可用（DoS）。逐条结论与证据见
`REPORT-CVE-2026-151949.md`；本文件只做索引导航与使用说明。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-151949 | PASS | 130 | evidence/CVE-2026-151949.pcap | poc/cve-2026-151949.py | REPORT-CVE-2026-151949.md | valid EnactTrust quote -> HTTP 200 ear.status=affirming; RSA-alg TPMT_SIGNATURE token -> HTTP 500 and tpm-enacttrust plugin died; post-trigger valid evidence codes=[415, 415] (scheme unavailable); discovery.enacttrust_present=False, PSA still processing=True; nonce=RV-bbfd05c5b68c6c92d7269647 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与获取方式

- **镜像 tar（外部目录交付，不在本目录内）**：位于外部目录 `/home/wsl/chat/docker_tar/`，文件名
  `veraison_0.0.2609_day060.tar`（429,435,392 字节，sha256
  `d2e08400539ad87a00a3b19fbb4cdd502236e179e9d3940d53a9abc8f7b251e1`）。如拿到的是打包后的
  目录，用 `ls *.tar` 在外部交付目录中自发现；校验和与字节数以 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes` 为准，不依赖 `.tar.sha256` 伴生文件。
- **导入镜像**：

  ```bash
  cd /home/wsl/chat/docker_tar
  sha256sum veraison_0.0.2609_day060.tar   # 应等于 MANIFEST.json 的 image.tar_sha256
  docker load -i veraison_0.0.2609_day060.tar
  docker images | grep veraison            # 应看到 veraison:0.0.2609-day060
  ```

  导入后镜像 digest 应为 `sha256:19ef740cf626d067c7080f2cf1b45aa5227c8cb315e82b5c9e9475e01a3f9087`
  （`docker image inspect veraison:0.0.2609-day060 --format '{{.Id}} {{.Size}}'`，大小
  426,296,084 字节）。
- **本目录文件**：`MANIFEST.json`（交付契约）、`poc/cve-2026-151949.py`、
  `REPORT-CVE-2026-151949.md`、`evidence/CVE-2026-151949.pcap`、`evidence/SHA256SUMS`、
  `evidence/MAP.tsv`、`docs/CVE-2026-151949-nvd-candidates.md`（扩展检索候选与结果）。

## 2. 镜像内容与启动命令

镜像 `veraison:0.0.2609-day060`（`role=repro`）由上游 `v0.0.2609` 源码构建，内含：

- `vts-service`：gRPC `127.0.0.1:50051`（容器内明文，不对外发布），sqlite CoRIM/策略存储；
  通过 go-plugin 以独立子进程加载各 scheme（`plugins/*.plugin`）
- `provisioning-service`：容器端口 **9443**（HTTP，`auth.backend: passthrough`）
- `verification-service`：容器端口 **8443**（HTTP，无认证；`/challenge-response/v1/...` 与
  `/.well-known/veraison/verification`）
- `lab-bootstrap` + `bootstrap/enacttrust-mini.cbor`：启动时初始化 sqlite 存储并自动提交官方
  EnactTrust 测试 CoRIM（trust anchor + reference value，node-id
  `7df7714e-aa04-4638-bcbf-434b1dd720f1`，profile `https://enacttrust.com/veraison/1.0.0`），
  成功后写 `stores/.enacttrust-provisioned` 标记（重启不重复供应）
- 启动脚本 `/opt/veraison/entrypoint.sh`（PID 1）依次拉起上述三个服务并等待

启动（示例端口 18443/19443，均只绑 `127.0.0.1`）：

```bash
docker run -d --name veraison-day060 \
  -p 127.0.0.1:18443:8443 \
  -p 127.0.0.1:19443:9443 \
  veraison:0.0.2609-day060

docker port veraison-day060    # 查看实际端口映射
for i in $(seq 1 30); do docker logs veraison-day060 2>&1 | grep -q "veraison lab ready" && break; sleep 1; done
docker logs veraison-day060 2>&1 | grep -E "PROVISION_OK|veraison lab ready"
```

- 用 `-P` 时 Docker 每次都会**重新随机分配**宿主端口，必须用 `docker port` 重新查询后再传给 PoC。
- 启动后约 2–5 秒就绪（`entrypoint: veraison lab ready`）；首次启动的供应请求可能因 vts 尚未
  监听而打出一条 `connection refused` 的 500 日志，随后自动重试并打印 `PROVISION_OK`，属正常现象。

## 3. 默认凭据

- 本镜像**没有任何默认账号或口令**：verification API 无认证（上游默认即如此，也是本漏洞的
  前提之一）；provisioning 的 `auth.backend` 为 `passthrough` 仅用于启动引导供应测试 CoRIM
  （上游 docker 部署用 keycloak）。
- 无需环境变量覆盖。

## 4. 一键验证

```bash
# 1) discovery：应为 200，service-state=READY，media-types 含 application/vnd.enacttrust.tpm-evidence
curl --noproxy '*' -sS -H 'Accept: application/vnd.veraison.discovery+json' \
  http://127.0.0.1:18443/.well-known/veraison/verification | python3 -m json.tool

# 2) 运行 PoC（会杀掉 tpm-enacttrust 插件子进程，属预期；触发后容器需重启才能再次复现）
cd <交付目录>
REPRO_NONCE=RV-demo-151949 python3 poc/cve-2026-151949.py --target http://127.0.0.1:18443
```

PoC 末行应为 `REPRO_VERDICT: PASS ...`。完整证据链（抓包 + 验证器复跑）：
`REPRO_NONCE` 用 `capture-pcap.sh start` 生成的 nonce，步骤见
`REPORT-CVE-2026-151949.md` §4。

- 若端口不是 18443，向 PoC 传 `--target http://127.0.0.1:<映射端口>`。
- 重跑 PoC 前需 `docker rm -f veraison-day060` 再重新 `docker run`（插件进程不会自动重启；
  容器重启不会重新供应 CoRIM，因为标记文件仍在容器文件系统内）。

## 5. 已知现象（不是镜像坏了）

- **触发后容器仍是 `Up`，但 EnactTrust 提交从 200 变成 415**：只有
  `scheme-tpm-enacttrust.plugin` 子进程被杀（`docker logs` 有
  `ERROR plugin plugin process exited ... exit status 2`），vts 主进程与其它 scheme 插件仍在；
  verification 随后对 enacttrust media type 返回
  `415 no active plugin found for application/vnd.enacttrust.tpm-evidence`。
- **容器日志没有 panic 堆栈**：go-plugin 未开启插件 stdout/stderr 转发，日志只有 `unexpected EOF`
  与 `exit status 2`。源码级 panic 栈（`token.go:69` nil pointer dereference）见报告 §5.2 的
  harness 输出。
- **首次启动日志有一条 provisioning 500**：vts 尚未监听时引导脚本的第一次提交被拒，脚本自动重试
  并在随后打印 `PROVISION_OK`。
- **PSA 证据返回 200 但 `PSA_IOT.ear.status=contraindicated`**：镜像没有供应 PSA 信任锚；该
  请求只用于证明 PSA scheme 插件仍存活（与 trigger 后 EnactTrust 的 415/500 形成对照）。
- **PoC 是一次性的**：重复对同一容器运行 PoC 会在 control 步骤失败（scheme 已被杀）；需要重启
  容器。

## 6. 本环境不展示什么（边界）

- 未运行修复版 `v0.0.261000` 的实测对照（仅审阅修复 commit diff：`Token.Decode` 新增签名格式
  校验）；本镜像只包含漏洞版 `v0.0.2609`。
- 未启用 HTTPS/mTLS：verification/provisioning 为 HTTP，VTS gRPC 为明文且仅容器内监听；上游
  docker 部署为 HTTPS / mTLS。协议封装不影响漏洞路径。
- 未部署 keycloak、management、coserv；provisioning 认证为 passthrough（见 §3）。
- 触发依赖一个**已供应的 tpm-enacttrust 信任锚**（镜像启动时用官方测试向量自动供应，模拟正常
  部署中已供应过的节点）；没有匹配信任锚时恶意 evidence 会在信任锚查询阶段被拒，不会到达漏洞点。
- 扩展检索（`docs/CVE-2026-151949-nvd-candidates.md`）规范运行 `selected=0`（关键词 `services`
  过于宽泛、分页截断；补充 `--keyword veraison` 诊断检索的 4 条同日同产品公告被工具判为
  version-mismatch/av-not-network 跳过），因此没有候选漏洞的 PoC/报告/PCAP。
