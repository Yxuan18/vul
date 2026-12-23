# TRENDnet TV-IP121W 1.1.1 Build 36 —— 完整固件镜像 + CVE-2026-156587 复现交付

本目录是交付根目录。包含一个原厂 rootfs 的固件拟真镜像（`role=firmware`，rootfs-userspace /
qemu-user，跑原厂 `/server/httpd`）和 CVE-2026-156587（硬编码 maker 隐藏账号 `productmaker:ftvsbannedcode`）
的复现三件套（PoC / PCAP / 报告）。

- 交付契约：`MANIFEST.json`（镜像 digest、固件溯源、checks/verification、tar_sha256/tar_bytes、CVE 条目）
- 固件镜像说明：`FIRMWARE.md`（来源、rootfs 改动集、仿真方式、已知偏差、验证方式）
- 漏洞报告：`REPORT-CVE-2026-156587.md`；扩展候选报告 `REPORT-CVE-2025-5870.md`（UNVERIFIED）
- PoC：`poc/cve-2026-156587.py`；`poc/cve-2025-5870.py`（候选探测）
- 证据：`evidence/CVE-2026-156587.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-156587-nvd-candidates.md`（NVD/CVE.org 关键词扩展候选文档）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156587 | PASS | 176 | evidence/CVE-2026-156587.pcap | poc/cve-2026-156587.py | REPORT-CVE-2026-156587.md | hard-coded maker account productmaker:ftvsbannedcode (usr.ini 'maker=Basic ...' in /etc/factory_default.tgz) authenticates on the vendor httpd: /index.html HTTP 200 with maker creds vs 401 without creds and 401 with wrong password; maker creds accepted on /cgi/maker/unittest.cgi (401 without creds) and denied on admin-only /warn.js and /cgi/admin/param.cgi (401) |
| CVE-2025-5870 | UNVERIFIED | - | - | poc/cve-2025-5870.py | REPORT-CVE-2025-5870.md | CVE-2025-5870 not reproduced on shipped firmware: no-auth GET /admin/setup.cgi -> HTTP 401 (POST/HEAD/OPTIONS/PUT also 401/401; 13 path-trick variants -> 401/404; no-auth sweep of 34 vendor URLs -> only 5 url.ini 'public' files 200); admin:admin -> HTTP 404 (authz passed, CGI execve fails ENOEXEC under qemu-user); public advisory gives no concrete request/parameter and vendor CGIs cannot execute in this emulation |

总计 2 条：PASS=1 FAIL=0 UNVERIFIED=1
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['images'][0];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'trendnet-tv-ip121w_full:1.1.1.36$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 digest
```

## 启动与访问

```bash
docker run -d --name tvip121w-cve -p 127.0.0.1::80 "$IMG"
docker port tvip121w-cve 80/tcp        # 随机宿主端口，务必现查
PORT=$(docker port tvip121w-cve 80/tcp | head -1 | sed 's/.*://')
```

启动后 `docker logs tvip121w-cve` 应看到开机行、`/tmp/config/usr.ini` 两行（admin 与 maker）与
`starting: /server/httpd 80 (vendor ARM uClibc httpd via qemu-arm-static)`。

一键验证（对照应 401；带 `productmaker:ftvsbannedcode` 应 200 原厂首页）：

```bash
curl --noproxy '*' -sS -o /dev/null -w 'GET /index.html (noauth) -> %{http_code}\n' "http://127.0.0.1:$PORT/index.html"
curl --noproxy '*' -sS -o /dev/null -w 'GET /index.html (admin:admin) -> %{http_code}\n' -u admin:admin "http://127.0.0.1:$PORT/index.html"
curl --noproxy '*' -sS -o /dev/null -w 'GET /index.html (productmaker:ftvsbannedcode) -> %{http_code}\n' -u productmaker:ftvsbannedcode "http://127.0.0.1:$PORT/index.html"
curl --noproxy '*' -sS -o /dev/null -w 'GET /warn.js (maker) -> %{http_code}\n' -u productmaker:ftvsbannedcode "http://127.0.0.1:$PORT/warn.js"
```

完整复现与取证步骤见 `REPORT-CVE-2026-156587.md` §4。

## 默认凭据

- 出厂 `/tmp/config/usr.ini`（与 `/etc/factory_default.tgz` 一致）含两条硬编码 HTTP Basic 账号：
  - `admin` / `admin`（管理员）
  - `maker` / `ftvsbannedcode`（隐藏制造账号，`url.ini` 授予 `/maker/`、`/cgi/maker/`、`/index.html`；
    用户管理 UI 不包含该账号）
- **弱口令安全声明**：默认口令公开可知、镜像含已知硬编码账号漏洞（CVE-2026-156587 复现用途），
  **严禁暴露到公网/不可信网络**，仅限受控实验环境（README 示例用 `-p 127.0.0.1::80` 只映射回环）。

## 已知现象

- 原厂 ARM CGI 不能在本镜像执行：无 binfmt_misc 的 qemu-user 对嵌套 ARM execve 返回 ENOEXEC(8)，
  httpd 日志 `[ERROR] execve(...) failed on 8` 并回 404（认证/授权判定仍正常）。
- 原厂其它守护进程（camsvr、rtspd、ddns、upnp、syslogd 等）未启动；镜像只跑原厂 httpd。
- 无 flash/MTD：`/tmp/config` 用镜像内随固件发布的出厂配置（与 `/etc/factory_default.tgz` 一致）。
- 无持久化卷：重建容器即回到镜像内出厂 `/tmp/config` 状态。

## 目录清洁与复核

交付前已运行 `clean-delivery.sh`：构建材料（`docker/`、`work/`、`fw/`）归档在兄弟目录
`trendnet_tv-ip121w_1.1.1_build/`，不在交付目录内。交付目录只保留 `poc/`、`evidence/`、`docs/`、
顶层 `*.md`、已登记的 tar、`MANIFEST.json`。
