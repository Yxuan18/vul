# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159579 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4**（`argocd-server` + `argocd-applicationset-controller`）
复现镜像（`role=repro`，单容器），以及 CVE-2026-159579（CWE-200：ApplicationSet 的 cluster
generator 把 cluster Secret 的 `kubectl.kubernetes.io/last-applied-configuration` 注解作为模板参数
暴露给生成的 Application，导致仅持有 `applicationsets, create/get` 与 `applications, get` 的用户
可以读出已注册集群的凭据）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159579.md`
- PoC：`poc/cve-2026-159579.py`；证据：`evidence/CVE-2026-159579.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.5.4_r7`；digest：`sha256:c536ddd2d009debbdd0919e6d44cc760e64cfd27387a6bb7be95abce59009827`
  （`docker image inspect argocd:3.5.4_r7 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**（本机：`/home/wsl/chat/docker_tar/argocd_3.5.4_r7.tar`）；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
- 构建：官方 `quay.io/argoproj/argocd:v3.5.4` 的 `argocd` 单二进制（v3.5.4，commit
  `d6d5b248ce00e1a2c512068002a93d3319767087`，`argocd-server` 与
  `argocd-applicationset-controller` 都是它的符号链接）→ `strip --strip-unneeded` → 放进
  `debian:bookworm-slim`（仅 `ca-certificates tini`，`--no-install-recommends`）；去掉官方镜像里的
  helm / kustomize / git / gnupg / UI 静态资源。镜像内带静态 Go 小工具 `fake-k8s`（6.7MB，内存版
  kube-apiserver 替身）与 `seed.json` 预置状态；入口脚本先起 `fake-k8s`（容器内 `0.0.0.0:6443`），
  再起 `argocd-applicationset-controller`，最后 `exec argocd-server --insecure --port 8080`。
  构建文件已归档到兄弟目录 `/home/wsl/chat/argocd_3.5.4_r7_build/`。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=599357802`（官方 v3.5.4 镜像）→ `after_bytes=285518400`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-binary、slim-base-debian-bookworm-slim、
    drop-unused-binaries-helm-kustomize-git-lfs-git-gnupg、apt-no-install-recommends-cleanup、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
sha256sum /home/wsl/chat/docker_tar/argocd_3.5.4_r7.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i /home/wsl/chat/docker_tar/argocd_3.5.4_r7.tar
docker image inspect argocd:3.5.4_r7 --format '{{.Id}}'   # 应为 sha256:c536ddd2...（见上）
```

## 启动

```bash
docker run -d --name argocd_159579 \
  -p 127.0.0.1:18191:8080 -p 127.0.0.1:16191:6443 argocd:3.5.4_r7
# 等就绪（约 5–8 秒）
for i in $(seq 1 30); do docker logs argocd_159579 2>&1 | grep -q 'serving on port' && break; sleep 1; done
docker port argocd_159579    # 8080/tcp -> 127.0.0.1:18191 ; 6443/tcp -> 127.0.0.1:16191
```

- 端口：`18191` = argocd-server API（`--insecure` 明文 HTTP）；`16191` = fake-k8s（内存版
  kube-apiserver，**无认证**，仅给验证者做「集群管理员视角」对照底层 Secret）。
  PoC 默认 `--k8s-port 16191`（或环境变量 `REPRO_K8S_PORT`）。若改端口，需相应调整 `--target`、
  `--k8s-port` 与 `--capture-port`。
- 预置状态（`seed.json`，写入 fake-k8s 内存）：
  - `argocd-cm`：`url: http://127.0.0.1:8080`、`accounts.attacker: login`、`admin.enabled: "true"`
  - `argocd-rbac-cm`：`policy.default: ""` + `policy.csv`：
    `p, role:appset-creator, applicationsets, create, default/*, allow`、
    `p, role:appset-creator, applicationsets, get, default/*, allow`、
    `p, role:appset-creator, applications, get, default/*, allow`、
    `g, attacker, role:appset-creator`
  - `argocd-secret`：`server.secretkey` 与 `attacker`/`admin` 的 bcrypt 口令哈希
    （**预置口令均为 `repro-attacker-pass`**，仅本地复现用）
  - AppProject `default`
  - cluster Secret `cluster-prod-01`（`name=prod-01`、`server=https://prod-01.k8s.internal:6443`、
    `config` 含 `bearerToken=prod-cluster-bearer-7f3a9c2e5b1d4a60`）与 `cluster-staging-02`
    （`config` 含 `password` 与客户端 `certData/keyData`）；两者 label
    `argocd.argoproj.io/secret-type: cluster`、`team: platform`，注解
    `kubectl.kubernetes.io/last-applied-configuration` = 完整 Secret 清单 JSON
- 每次验证前需要**重建容器**回到干净状态（生成的 Application 与 ApplicationSet 留在内存里另说）： 
  `docker rm -f argocd_159579 && docker run -d --name argocd_159579 ...`

## 默认凭据

- 本地账号 `attacker` / `repro-attacker-pass`：只有 `applicationsets create/get`（project default）
  与 `applications get`（project default）——漏洞利用者。
- 内置 `admin` / `repro-attacker-pass`：`role:admin`（合法维护者/观察者，用于对照集群列表）。

## 一键验证

```bash
# 项目目录内，干净容器启动后：
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-159579.py \
    --target 127.0.0.1:18191 --cve CVE-2026-159579 \
    --capture-port 18191 --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
```

或手工：`python3 poc/cve-2026-159579.py --target 127.0.0.1:18191 --k8s-port 16191`
（13 项断言，对照 3 项 + 触发 + 凭据解码/等值比对）。

## 已知现象（不影响功能）

- `docker logs` 会持续出现 `redis: ... dial tcp: lookup argocd-redis ... no such host`（镜像内无
  Redis），以及 `Unable to create audit event: ... events`（fake-k8s 不含 events 资源）。
- applicationset-controller 的 metrics/probe/webhook 监听 `18080/18081/17000`（容器内，未发布）。

## 这个环境不展示什么（边界）

- fake-k8s 无鉴权、无 CRD schema 校验；`16191` 是验证者的「集群管理员视角」，真实攻击者没有。
- 没有真实目标集群：泄露的 bearerToken / keyData 通过与底层 Secret `data.config` 逐字节相等证明，
  未演示拿该凭据去连接真实集群（`*.k8s.internal` 不可达）。
- 只测了 goTemplate 模式的 clusters generator；未测非 goTemplate 形态、`clusters: {}` 全量、
  flat-list/values、Progressive Sync、SCM 生成器。
- 没有修复版本（3.3.19 / 3.4.13 / 3.5.7）对照镜像；修复方向见报告 §6。
- 更详细边界见 `REPORT-CVE-2026-159579.md` §2/§7。

## 安全声明

该环境 `--insecure` 明文 HTTP、预置弱口令（`attacker` / `admin` 均为 `repro-attacker-pass`）、
无 TLS、fake-k8s（`6443`，无认证）被发布到宿主机端口，且默认凭据为弱口令；**仅供本地复现**，
请只绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。用完删除容器：`docker rm -f argocd_159579`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159579 | PASS | 56 | evidence/CVE-2026-159579.pcap | poc/cve-2026-159579.py | REPORT-CVE-2026-159579.md | attacker (applicationsets create+applications get only) created ApplicationSet leak-rvfca143 -> generated Application prod-01-leak-rvfca143 spec.info[last-applied] = full cluster Secret JSON: bearerToken=prod-cluster... matches raw k8s Secret data.config, server https://prod-01.k8s.internal:6443; staging-02 client keyData also leaked; controls: clusters_visible=0, direct app create 403, no-annotation appset leaks nothing; checks=13/13 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
