# Cinc Server 15.10.127 —— 复现镜像 + CVE-2026-160458 复现交付

本目录是交付根目录：一个 Cinc Server **15.10.127** 单容器复现镜像（`role=repro`），以及
CVE-2026-160458（oc-id 密码重置链接使用固定默认签名密钥 `CHANGE ME`，未认证可伪造任意用户的
密码重置链接并改密接管账号）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160458.md`
- PoC：`poc/cve-2026-160458.py`；证据：`evidence/CVE-2026-160458.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160458-nvd-candidates.md`（关键词 `cinc-server`，命中 1、候选 0、已选 0，未扩张）

## 镜像

- 交付镜像 tag：`cinc-server:15.10.127`；digest：`sha256:0128c14f910a208e62939b63fc04749de092b380ec3b9380987f4bba6197a1d6`
- 交付 tar（位于交付目录之外）：`/home/wsl/chat/docker_tar/cinc-server_15.10.127.tar`
  （`tar_sha256=943887305b6a4d8588ffb092736e0c5418d04890dc61e03edd879598f9ba5cd3`，`tar_bytes=1449694208`）
- 构建：`ubuntu:22.04` + 官方 omnibus 包 `cinc-server-core_15.10.127-2_amd64.deb`
  （sha256 `8c1933ad30ca25091c27be3df514d1ad9bbe88d0eff349bcde561c1bafd183d2`），
  构建期 `cinc-server-ctl reconfigure` 并预置用户 `victim`。
- 构建文件与源码分析材料在兄弟目录 `/home/wsl/chat/cinc-server_15.10.127_work/`（不在交付目录内）。
- 瘦身：`repro-rebuild`（单层重建 + bind-mount 安装 deb + 删除文档/测试/缓存），
  2,070,325,532 → 1,400,492,256 字节（-32.4%）。

## 导入镜像

```bash
docker load -i /home/wsl/chat/docker_tar/cinc-server_15.10.127.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^cinc-server:15\.10\.127$' | head -1)
echo "$IMG"          # cinc-server:15.10.127
sha256sum /home/wsl/chat/docker_tar/cinc-server_15.10.127.tar
# 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照；镜像 ID 应为 sha256:0128c14f...
```

## 启动

```bash
docker run -itd --name cinc_160458 --hostname cinc-repro.local \
  --add-host cinc-repro.local:127.0.0.1 \
  -p 127.0.0.1:18080:80 -p 127.0.0.1:18443:443 \
  cinc-server:15.10.127
# 等就绪（runit 拉起 postgresql / oc_bifrost / oc_id / opensearch / bookshelf /
# opscode-erchef / nginx / redis_lb，约 60-90 秒）
for i in $(seq 1 90); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' -H 'Host: cinc-repro.local' http://127.0.0.1:18080/id/signin)" = 200 ] && break
  sleep 2
done
```

- 端口：容器 `80`（明文 HTTP，`nginx['enable_non_ssl'] = true`，便于 pcap 明文可见）和 `443`
  （HTTPS，自签证书）；均只绑定宿主 `127.0.0.1`。
- 主机名：`cinc-repro.local`（`/etc/cinc-project/cinc-server.rb` 的 `api_fqdn`，请求须带 `Host: cinc-repro.local`）。
- 服务管理：`docker exec cinc_160458 cinc-server-ctl status`（orchestrator/nginx/oc-id/opensearch 等）。
- oc-id 监听容器内 `127.0.0.1:9090`，对外经 nginx `/id/` 暴露。
- 容器内 `/etc/hosts` 与启动脚本已设置 `cinc-repro.local -> 127.0.0.1`。

## 预置数据与默认凭据

- `pivotal`：omnibus 安装自带超级用户（`root@localhost.localdomain`，为安装时生成的随机凭据，
  容器内见 `/etc/cinc-project/pivotal.rb` / `pivotal.pem`；无 oc-id 登录能力，见报告 §2）。
- `victim`：镜像构建期用 `cinc-server-ctl user-create` 预置的普通用户，
  邮箱 `victim@example.com`，初始口令 `InitialPassw0rd!`。
- **安全提示**：以上为实验用弱口令/默认配置，镜像仅供本地复现验证；**严禁暴露到公网或不可信网络**。
  请只绑定 `127.0.0.1`。

## 一键验证

```bash
# PoC 自带对照 + 触发 + 验证，可重复运行（每次随机生成新密码）
cd /home/wsl/chat/cinc-server_15.10.127
REPRO_NONCE="RV-DEMO-$(date +%s)" python3 poc/cve-2026-160458.py --target http://127.0.0.1:18080
# 末行：REPRO_VERDICT: PASS ...

# 标准证据绑定验证（自动抓包 + 校验 nonce + 更新 MANIFEST）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160458.py \
  --target http://127.0.0.1:18080 --cve CVE-2026-160458 --project "$PWD" \
  --capture-port 18080 --pcap evidence/CVE-2026-160458.pcap --update-manifest
# 末行：REPRO_VERIFY: PASS
```

PoC 判定逻辑（详见报告 §6）：先用错误密钥签名访问重置链接（应 302 到 `/id/password-reset/new`）、
未重置前用新密码登录（应被拒）；再用默认密钥 `CHANGE ME` 计算的 SHA1 签名访问重置链接（应 200 返回表单）
→ PUT 提交新密码（应 302 到 `/id/signin`）→ 新密码登录成功（302 到 `/id/oauth/authorized_applications`）、
`GET /id/profile` 200 含 `victim` → 错误密码登录被拒。

## 已知现象

- 首次启动约 60–90 秒；`/id/signin` 返回 200 即就绪。
- PoC 会把 `victim` 的密码改成每次随机的新密码；重复运行仍然 PASS（不依赖旧密码）。
- 伪造 `pivotal` 的重置链接虽然能 200 并修改数据库密码哈希，但 erchef 的
  `oc_chef_wm_authenticate_user` 对 superuser 返回 403，无法经 oc-id 登录确认（故 PoC 以 `victim` 作目标）。
- 抓包（`evidence/CVE-2026-160458.pcap`）：220 帧，filter `tcp port 18080`，iface `any`，
  nonce `RV-001d2229b5792b6ef85caa8b`（PCAP 原始字节中可见 20 次 `X-Repro-Nonce`）。
- 扩展检索（`docs/CVE-2026-160458-nvd-candidates.md`）：NVD 网页未解析出 CVE 链接，由 CVE.org 源承接
  （通道 `cveorg`），命中 1（仅种子自身）、候选 0、未扩张。

## 交付文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定、瘦身审计 |
| `REPORT-CVE-2026-160458.md` | 复现报告（结论 PASS、前置条件、环境、步骤、PCAP 逐请求摘要、边界） |
| `poc/cve-2026-160458.py` | PoC（单文件、仅标准库、可重复运行，末行 `REPRO_VERDICT`） |
| `evidence/CVE-2026-160458.pcap` | 220 帧真实抓包 |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |
| `docs/CVE-2026-160458-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果 |

外部交付 tar：`/home/wsl/chat/docker_tar/cinc-server_15.10.127.tar`（不在本目录内）。

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160458 | PASS | 220 | evidence/CVE-2026-160458.pcap | poc/cve-2026-160458.py | REPORT-CVE-2026-160458.md | oc-id accepted a password-reset link for victim signed with the fixed default key 'CHANGE ME' (sha1=757d5b4660d9bba9ac5fb938089c375d873ca743); PUT /id/password-reset returned 302->/id/signin and unauthenticated sign-in as victim with the attacker-chosen password succeeded (/id/profile HTTP 200); wrong-key link and wrong password controls rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
