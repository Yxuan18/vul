# ampworks 0.1.0 —— 复现镜像 + CVE-2026-158297 复现交付

本目录是交付根目录。包含一个基于上游 `NatLabRockies/ampworks` **git tag `v0.1.0`** 真实源码的
最小可复现环境（`role=repro`，跑的是包自带的 dQdV Dash GUI）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158297`（CWE-95，CVSS 3.1 **7.5 HIGH**）：dQdV GUI 的 `upload_data` 回调
  （`src/ampworks/dqdv/gui_files/layout/sidebar.py`）把
  `dash.callback_context.triggered[0]['prop_id']` 交给 `eval(trigger)['index']`。
  而 Dash 的 `prop_id` 直接来自 `POST /_dash-update-component` 请求体里的 `changedPropIds`
  （`dash/dash.py::_initialize_context`），客户端可控。`_gui.py` 在 0.1.0 也未校验 `Host`/`Origin`
  头，因此浏览器侧可用 **DNS rebinding**（恶意页面把域名解析到 127.0.0.1，Host 头仍是恶意域名）
  向本机 GUI 发构造请求，使 GUI 进程以用户身份执行任意 Python 代码。
  - 受影响：ampworks < 0.1.1；修复：`v0.1.1`（issue #46，commit `6abad680…` / `e90a329d…`）：
    用 `callback_context.triggered_id` + `isinstance(dict)` + `index in UPLOAD_IDS` 白名单替代
    `eval()`，并加 `before_request` 限制 `Host`/`Origin` 只能是 `127.0.0.1`/`localhost`（否则 403）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-158297.md`
- PoC：`poc/cve-2026-158297.py`
- 证据：`evidence/CVE-2026-158297.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-158297-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 1 / 候选 0 / 已选 0；
  唯一命中是种子自身，NVD 服务 503 时由 CVE.org 通道承接）
- 镜像 tar：`ampworks_0.1.0.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158297 | PASS | 126 | evidence/CVE-2026-158297.pcap | poc/cve-2026-158297.py | REPORT-CVE-2026-158297.md | ampworks 0.1.0 dQdV GUI 的 upload_data 回调把 changedPropIds 里的 prop_id 交给 eval()：POST /_dash-update-component 带恶意 changedPropIds（eval 表达式）与 Host: evil.example（未校验 Host）使 GUI 进程执行 id/uname/hostname 并把输出写到 assets，GET /assets/pwn_RV7ae894ad84b303d060c6223a 读回 uid= 与 AMPWORKS-RCE-MARKER-158297；对照 C1 合法 trigger id 正常 200 且无文件，C2 任意 Host 被接受，C3 修复版 0.1.1 拒绝 evil Host(403) 且不 eval |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum ampworks_0.1.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i ampworks_0.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'ampworks:0.1.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `ampworks:0.1.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `python:3.12-slim`（经本机加速器 `docker.1ms.run` 拉取）。
- 镜像内 `/opt/ampworks-src` 是上游 **git tag `v0.1.0`** 的 `src/ampworks` + `pyproject.toml`
  （`git archive` 导出，未改一行），`pip install "/opt/ampworks-src[gui]"` 安装。
  实测版本：ampworks 0.1.0、dash 4.5.2、flask 3.1.3、werkzeug 3.1.9、python 3.12.16。
- `/opt/app/launch.py`：最小启动器，只做 `from ampworks.dqdv.gui_files._gui import app` 后
  `app.run(host=0.0.0.0, port=8050)`（等价 `ampworks --app dQdV`，但不弹浏览器、监听地址改成容器可达；
  上游 `run()` 用 Dash 默认 127.0.0.1:8050 在容器里不可达）。**没有改任何上游源码逻辑。**
- 默认 `GUI_PORT=8050`、`GUI_HOST=0.0.0.0`，`CMD ["python3", "/opt/app/launch.py"]`，`EXPOSE 8050`（无认证）。
- 构建材料（`Dockerfile`、`launch.py`、`ampworks-src/`、v0.1.1 对照构建目录）不在交付目录，
  已归档到兄弟目录 `ampworks_0.1.0_build/docker/` 与 `ampworks_0.1.0_build/docker-fixed/`。

## 启动与访问

```bash
docker run -d --name amp158297-vuln -p 127.0.0.1:18510:8050 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18510/ | head -c 200   # dQdV Dash GUI 页面
curl --noproxy '*' -sS http://127.0.0.1:18510/_dash-dependencies | head -c 200
```

修复版对照（可选，不在交付镜像内）：用 `ampworks_0.1.0_build/docker-fixed/Dockerfile`（源码换成
`v0.1.1`）构建，标签自定（例如 `<prefix>/ampworks:0.1.1-fixed`），同样 `-p 127.0.0.1:<端口>:8050` 启动。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
cd <交付目录>
AMPWORKS_FIXED_TARGET=http://127.0.0.1:<修复版端口> bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-158297.py --target http://127.0.0.1:<vuln端口> --cve CVE-2026-158297 \
    --capture-filter "tcp port <vuln端口> or tcp port <修复版端口>" --iface lo \
    --project "$PWD" --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（无 `AMPWORKS_FIXED_TARGET` 时跳过 C3 对照）：

```bash
REPRO_NONCE=manual-01 AMPWORKS_FIXED_TARGET=http://127.0.0.1:<修复版端口> \
    python3 poc/cve-2026-158297.py --target http://127.0.0.1:<vuln端口>
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（PoC 内部也显式禁用代理）。

## 默认凭据

**无认证** —— dQdV GUI 是本地开发工具，Dash 回调端点不设认证（这正是攻击面）；镜像内进程为 root。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`POST /_dash-update-component` 对恶意 `changedPropIds` 也返回 HTTP 200**：0.1.0 的 `eval()`
   表达式返回 `dict(index='neg')` 后回调仍走完正常路径（返回占位图）；HTTP 状态码不说明是否执行，
   判定要看 `GET /assets/pwn_<tag>` 是否 200 并含命令输出（`uid=`、`AMPWORKS-RCE-MARKER-158297`）。
   0.1.1 修复版对同一请求返回 200 但 `{"multi":true,"response":{}}`（`no_update`），且无输出文件。
2. **为什么 PoC 的 eval 表达式要避开 `.`**：vuln 代码先 `prop_id.split('.')[0]` 再 `eval`，表达式里出现
   `.` 会被截断。PoC 用 `getattr(getattr(__import__('os'),'popen')(...),'read')()` 与 `dict(index=...)`，
   shell 路径用通配 `python3*` + `$(echo ...)` 避开 `python3.12` 的点（dash 不对重定向目标做 glob 展开）。
3. **`/assets/` 可以读到命令输出**：PoC 把 `id; uname -srm; hostname` 的输出写到包
   `ampworks/dqdv/gui_files/assets/pwn_<tag>`，再用 Dash 自带的 assets 静态路由读回（动态读盘）
   —— 这是把容器内执行结果带回宿主的通道，不是镜像缺陷。
4. **GUI 监听 `0.0.0.0:8050` 而宿主映射 127.0.0.1**：容器内需要 0.0.0.0 才能被宿主访问；
   漏洞背景是用户本机 127.0.0.1:8050 的 DNS rebinding，两者服务端行为一致。
5. **镜像约 1.27GB / tar 约 1.29GB**：ampworks 依赖 pandas/polars/pyarrow/scipy/matplotlib/seaborn 等。

## 安全声明（必读）

该镜像**无认证地把 ampworks dQdV GUI 暴露在 8050**，且进程为 root ——这正是被复现的漏洞面：
任何能访问该端口的客户端都可以用构造的 `changedPropIds` 让 GUI 进程执行任意 Python 代码。
`docker run -P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、办公网或
任何不可信网络。** 用完及时 `docker rm -f amp158297-vuln amp158297-fixed`。

## 这个交付不展示什么（边界）

- 不覆盖真实浏览器 DNS rebinding / 同源策略行为：PoC 用 HTTP 客户端直接发 `Host: evil.example:8050`
  （模拟已被 rebinding 的浏览器请求，与上游修复测试做法一致），验证的是服务端条件（任意 Host 被接受 +
  任意 `changedPropIds` 进 `eval()`）。
- 不覆盖 dQdV GUI 的其它回调/页面；正常上传只验证了合法 trigger id 的 200 回调，未构造真实 CSV 走
  `pd.read_csv` 分支。
- 不覆盖 0.1.1 同一次修复里 `update_on_button` 的 `int(max-iter)` 健壮性改动（不是本 CVE 注入点）。
- 未在 Windows/macOS 或 Jupyter 内联模式下验证。
- 抓包在宿主 `lo` 上完成（容器端口绑 127.0.0.1），非容器内抓包；不含 TLS。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-158297.md` —— 漏洞复现报告（结论/环境/步骤/证据/对照/边界）
- `poc/cve-2026-158297.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-158297.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158297-nvd-candidates.md` —— 扩展检索候选文档
- `ampworks_0.1.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
