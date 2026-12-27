# OpenStack Glance 32.0.0 —— 复现镜像 + CVE-2026-71196 复现交付（含 3 条扩展候选）

本目录是交付根目录：一个 OpenStack Glance **32.0.0** 的漏洞复现镜像（`role=repro`，附真实 Keystone
认证、容器内 mock metadata HTTP 与 mock DNS），以及 1 条种子 CVE + 3 条扩展候选的 PoC、抓包证据与
复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 种子报告：`REPORT-CVE-2026-71196.md`
- 扩展候选报告（种子扩展，`discovered_from: CVE-2026-71196`）：
  `REPORT-CVE-2026-71197.md`、`REPORT-CVE-2026-71198.md`、`REPORT-CVE-2026-77648.md`
- PoC：`poc/cve-*.py`；证据：`evidence/*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-71196-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`glance:32.0.0-night010`
- digest：`sha256:a7e0d09aeaeec1adedcdd9c8197f00d268b8b18e615c5ad8c32b8d272212ca36`
- 大小：359,079,396 bytes（首个未瘦身构建 560,719,518 → 最终 359,079,396；`profile=repro-rebuild`）
- 来源/构成：`python:3.12-slim` + `qemu-utils`（旧 import 流程的 `qemu-img` 安全检查）+
  PyPI `glance==32.0.0`（漏洞靶标，**未改任何源码或默认配置值**）+ `keystone==30.0.0`（真实令牌认证）+
  独立 venv `/opt/glance33` 内 `glance==33.0.0`（已修复对照）。构建材料归档在兄弟目录
  `glance_32.0.0_build/`。

### 容器内服务

| 容器内端口 | 说明 |
|---|---|
| 9292 | **漏洞靶标** Glance 32.0.0，默认 `import_filtering_opts`（`allowed_hosts=[]`、`disallowed_hosts=[]`），`enabled_import_methods=["web-download"]`，`glance_store stores=file,http`，`show_multiple_locations=true` |
| 9293 | 对照/绕过：同代码 Glance 32.0.0，配置 `disallowed_hosts = [127.0.0.1]` |
| 9294 | 对照：已修复 Glance 33.0.0（默认过滤） |
| 5000 | Keystone v3（`attacker`/`attackerpass`/`demo` member；`admin`/`adminpass`/`admin`） |
| 80（仅容器内 127.0.0.1） | mock metadata HTTP（`/latest/meta-data/...`，GET/HEAD，不发布到宿主） |
| 53/udp（仅容器内 127.0.0.1） | mock DNS（entrypoint 将 `/etc/resolv.conf` 指向它；不发布到宿主） |

## 导入镜像

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':32\.0\.0-night010$' | head -1)
echo "$IMG"
sha256sum *.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name glance71196-night010 \
  -p 127.0.0.1:27196:9292 -p 127.0.0.1:27296:9293 \
  -p 127.0.0.1:27396:9294 -p 127.0.0.1:27496:5000 \
  "$IMG"
docker port glance71196-night010       # 确认端口映射（-P 每次端口不同，务必现查）
# 首次启动会初始化数据并拉起服务，约 25-40 秒；可自检容器内端口：
docker exec glance71196-night010 python3 -c "
import socket
for p in (5000, 9292, 9293, 9294, 80):
    s=socket.socket(); s.settimeout(1)
    print(p, 'open' if s.connect_ex(('127.0.0.1', p))==0 else 'closed'); s.close()"
```

> **安全警告**：本镜像使用弱默认口令（`adminpass` / `glancepass` / `attackerpass`），服务不设 TLS，
> mock metadata / mock DNS 均为演示 fixture。`docker run -P` 会把端口发布到宿主所有接口——**严禁暴露
> 到公网或不可信网络**，仅在本机 `127.0.0.1` 验证使用；验证完 `docker rm -f glance71196-night010`。

## 复现（PoC）

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
FILTER="tcp port 27196 or tcp port 27496 or tcp port 27296 or tcp port 27396"

# 种子
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-71196.py \
  --target http://127.0.0.1:27196 --cve CVE-2026-71196 --project . \
  --capture-filter "$FILTER" --update-manifest

# 扩展候选（逐条串行）
for cve in 71197 71198 77648; do
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-$cve.py \
    --target http://127.0.0.1:27196 --cve CVE-2026-$cve --project . \
    --capture-filter "$FILTER" --update-manifest
done
```

- 种子 CVE-2026-71196：以 `attacker@demo` 认证，在靶标 Glance 32.0.0 上通过 web-download 导入
  `http://127.0.0.1/latest/meta-data/iam/security-credentials/glance-imds-role` → 镜像 active →
  `GET /v2/images/{id}/file` 读回 mock metadata 内容；对照实例（`disallowed_hosts=[127.0.0.1]`）与已修复
  Glance 33.0.0 均 400 拒绝，匿名 401。
- 扩展候选 CVE-2026-71197（域名绕过 + DNS rebinding）、CVE-2026-71198（location API）、
  CVE-2026-77648（旧 tasks import）均为 PASS。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-71196 | PASS | 318 | evidence/CVE-2026-71196.pcap | poc/cve-2026-71196.py | REPORT-CVE-2026-71196.md | Glance 32.0.0 web-download accepted internal metadata URI http://127.0.0.1/latest/meta-data/iam/security-credentials/glance-imds-role as authenticated user attacker@demo: import 202 -> image active -> GET /file returned mock IMDS creds (AccessKeyId ASIA71196MOCKACCESS + secret); identical request rejected 400 by control disallowed_hosts=[127.0.0.1] and patched Glance 33.0.0; anonymous request 401 |
| CVE-2026-71197 | PASS | 243 | evidence/CVE-2026-71197.pcap | poc/cve-2026-71197.py | REPORT-CVE-2026-71197.md | Glance 32.0.0 web-download host filter is bypassed by hostnames: imds.attacker.test (->127.0.0.1) accepted by a disallowed_hosts=[127.0.0.1] instance where the literal IP is rejected 400, and image /file returned the mock IMDS secret; DNS-rebinding name rebind-<nonce>-vuln.attacker.test (1st A answer 127.0.0.2, later 127.0.0.1) also reached the metadata service on the vulnerable instance and on the deny-list instance; the same hostnames are rejected 400 by patched Glance 33.0.0 |
| CVE-2026-71198 | PASS | 246 | evidence/CVE-2026-71198.pcap | poc/cve-2026-71198.py | REPORT-CVE-2026-71198.md | Glance 32.0.0 location API accepts internal metadata URL with no host filtering: POST /v2/images/<id>/locations (http://127.0.0.1/latest/meta-data/iam/security-credentials/glance-imds-role) -> 202 -> image active -> GET /file returned mock IMDS creds; same on the disallowed_hosts=[127.0.0.1] instance (filter ignored); old PATCH /locations/- API leaks the same; patched Glance 33.0.0 rejects both with 400 |
| CVE-2026-77648 | PASS | 143 | evidence/CVE-2026-77648.pcap | poc/cve-2026-77648.py | REPORT-CVE-2026-77648.md | Glance 32.0.0 legacy /v2/tasks type=import (admin-only) bypasses import_filtering_opts: import_from=http://127.0.0.1/latest/meta-data/iam/security-credentials/glance-imds-role -> task success -> image active -> GET /file returned mock IMDS creds; same on the disallowed_hosts=[127.0.0.1] instance; patched Glance 33.0.0 rejects the task with 400 'URI for legacy import task does not pass filtering'; anonymous 401 and non-admin member 403 |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
