# Cloud Commander 19.23.1 —— 复现镜像 + CVE-2026-160117 复现交付

本目录是交付根目录：一个 Cloud Commander **19.23.1**（npm 包 `cloudcmd@19.23.1`）的单容器漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160117 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160117.md`
- PoC：`poc/cve-2026-160117.py`；证据：`evidence/CVE-2026-160117.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160117-nvd-candidates.md`（`selected=0`，见下）

## 漏洞一句话

Cloud Commander 19.20.2–19.23.1 的 `server/rest/index.js` `onPUT()` 只对 `from` / `to` 做
`root.resolve()` 限根，**`names` 数组未校验父路径段**：已认证用户向 `PUT /api/v1/move`（或
`/api/v1/copy`）提交带 `../` 的 `names`，即可把配置 root 之外的文件移入 root，或把 root 内文件移出并
覆盖 root 外文件（CWE-22，CVSS 3.1 8.8 HIGH）。修复在 19.23.2（提交 `4795cd0`，增加
`checkNames()` 拒绝含路径分隔符或 `..` 的 `names`）。

## 镜像

- 交付镜像 tag：`cloudcmd:19.23.1-night016`
  （docker 中同一 digest 另有带 image_prefix 的别名；按 `docker images` 实际列出的名字使用即可）
- digest：`sha256:8734de88cfe9367932b4b704af1184f16b2113b0cf22db09e6f3ce222762aa93`
- 大小：617,407,649 字节（瘦身前 baseline 880,648,273 → 最终 617,407,649；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`debian-bookworm-slim-runtime-base`、
  `node-runtime-binary-only-copy`、`drop-npm-cli-and-npm-cache`、`apt-no-install-recommends`、
  `same-layer-cleanup`）
- 来源/构成：npm 包 `cloudcmd@19.23.1` 原样（未改应用代码）。多阶段构建——builder 用
  `node:22-bookworm-slim` 执行 `npm install --omit=dev`；runtime 用 `debian:bookworm-slim` +
  `libstdc++6` + 从 builder 拷贝的 `/usr/local/bin/node` 与 `/opt/cloudcmd/node_modules`
  （不带 npm CLI / npm 缓存）。构建材料归档在兄弟目录 `../cloudcmd_19.23.1_build/`。
- **依赖版本锁定（重要）**：`cloudcmd@19.23.1`（2026-11-13 发布）在 package.json 里写
  `"@cloudcmd/move-files": "^9.0.1"`，发布时实际解析为 `@cloudcmd/move-files@9.0.1` →
  `@cloudcmd/rename-files@2.0.0`（无名字校验）；修复波次（2026-11-15，与 19.23.2 同一天）发布了
  `rename-files@3.0.0/3.0.1`（新增 `isSafeName()`）与 `move-files@9.0.2`。镜像锁定 19.23.1 发布期
  解析结果：`cloudcmd@19.23.1` + `@cloudcmd/move-files@9.0.1` + `@cloudcmd/rename-files@2.0.0` +
  `copymitter@10.3.2`（最后者也是 19.23.1 发布时的最新版本），以还原受影响版本当时的真实安装状态。

### 容器内服务与 lab 数据

| 项 | 值 |
|---|---|
| 端口 | 8000/tcp（HTTP，Cloud Commander Web + API） |
| 启动命令 | `node /opt/cloudcmd/node_modules/cloudcmd/bin/cloudcmd.js --auth --username admin --password ReproPass2026 --root /srv/root --port 8000 --no-open --log` |
| 运行用户 | `cloudcmd`（uid 1001，非 root）；`/srv` 及内容归 `cloudcmd` 所有 |
| 认证 | HTTP Basic，`admin` / `ReproPass2026` |

数据布局（合成 lab 数据，见 `work/docker/Dockerfile`，已归档）：

| 路径 | 内容 |
|---|---|
| `/srv/root/`（配置 root） | 文件管理器根目录 |
| `/srv/root/inside.txt` | `INSIDE-ROOT-CONTROL-FILE-CVE-2026-160117` |
| `/srv/root/outside.txt` | `INSIDE-ROOT-OUTSIDE-TXT-INITIAL`（用于移出/覆盖外部文件） |
| `/srv/root/sub/` | root 内目标目录；`sub/move_control.txt`=`MOVE-CONTROL-INSIDE-ROOT-CVE-2026-160117` |
| `/srv/root/sub/deeper/` | 空目录（读回验证用） |
| `/srv/secret.txt`（root 外） | `OUTSIDE-ROOT-SECRET-CVE-2026-160117-9f2c1a` |
| `/srv/outside.txt`（root 外） | `OUTSIDE-TARGET-ORIGINAL-CONTENT` |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum *.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':19\.23\.1-night016$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name cloudcmd-night016 -p 127.0.0.1::8000 cloudcmd:19.23.1-night016
PORT=$(docker port cloudcmd-night016 8000/tcp | head -1 | sed 's/.*://')
# 约 2-3 秒就绪；GET /api/v1（带 Basic 凭据）返回版本 JSON
curl -s --noproxy '*' -u admin:ReproPass2026 "http://127.0.0.1:$PORT/api/v1"
# 不带凭据 -> 401
```

> `-P` 也会每次重新分配端口，且默认发布到宿主所有接口；**请显式用 `-p 127.0.0.1::8000`**。

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/cloudcmd_19.23.1
PORT=$(docker port cloudcmd-night016 8000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-160117.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
# 或带抓包与 MANIFEST 回写：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160117.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-160117 \
    --capture-port "$PORT" --update-manifest
```

预期：9 条断言全部 `[PASS]`，最后一行为
`REPRO_VERDICT: PASS Cloud Commander 19.23.1 onPUT names ../ 穿越 (move 分支): …`。
验证完 `docker rm -f cloudcmd-night016`。

## 已知现象 / 非直觉的坑

- **`copy` 分支带 `../` 会打崩进程（不是跨界复制）**：在 19.23.1 + `copymitter@10.3.2` 下，
  `PUT /api/v1/copy` 的 `names` 含 `../` 时 `copymitter` 拼出 `/srv/root/srv/secret.txt`（ENOENT），
  未 await 的 async `copy()` 触发 unhandledRejection，进程 `exit 1`（容器退出）。这是同一处缺少
  `names` 校验的副作用；交付 PoC 不调用该路径，跨界文件移动的证据走 `move` 分支。修复版 19.23.2 的
  `checkNames()` 同时拒绝 copy 的这类 names，不再崩溃。
- **今天直接 `npm install cloudcmd@19.23.1` 与镜像内依赖解析不同**：无 lockfile 安装会拿到
  `move-files@9.0.2` + `rename-files@3.0.1`，`move` 的 rename 步骤被依赖的 `isSafeName()` 拒绝并回退
  `copymitter`，表现为崩溃而非跨界移动。镜像按 19.23.1 发布期（2026-11-13）锁定 9.0.1 / 2.0.0，
  见上文「依赖版本锁定」。
- 首次启动日志会有 `update available: v20.0.2 (current: v19.23.1)`：是 cloudcmd 自己访问 npm 做版本
  检查的提示，**不影响功能**（离线/无网时只是不打印或报错）。
- 服务器启动约 2-3 秒内可能拒绝连接，稍等再请求。
- 镜像内 `/srv` 与 `/srv/root` 同属应用用户 `cloudcmd`（等价于真实部署里应用用户拥有 root 目录及其
  父目录）；若真实主机上父目录不可写，`move` 出 root 会被系统权限拒绝。

## 安全声明

**本镜像的账号口令与文件数据都是合成测试夹具，且默认口令弱。不要把镜像发布到公网或不可信网络，
只在本机 `127.0.0.1` 验证；验证完 `docker rm -f cloudcmd-night016`。**

## 这个环境不展示什么（边界）

- 只复现 19.23.1 一个版本（受影响范围 19.20.2–19.23.1 同源同函数，未逐版构建）；未验证 Windows 分支。
- 只证明 `onPUT` 的 `move` 分支跨界文件移动；`copy` 分支在本依赖组合下实测为进程崩溃而非跨界复制
  （见「已知现象」）；`pack` / `extract` / `rename` 分支未测（代码上 `rename` 只用 `root.resolve()`）。
- 修复版对照（19.23.2，非交付镜像）已实测拒绝同一请求；该镜像不在本交付内。
- 扩展检索：`nvd-search.sh --seed CVE-2026-160117` 返回
  `NVD_SEARCH: OK found=4 selected=0 channel=cveorg keyword=cloudcmd`（NVD 网页未解析出链接，仅 CVE.org
  命中；3 条候选 `CVE-2026-130072` / `CVE-2026-110690` / `CVE-2026-82460` 均 `version-mismatch` 被跳过，
  `selected=0`），因此**没有扩展候选复现**；候选明细见 `docs/CVE-2026-160117-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160117 | PASS | 173 | evidence/CVE-2026-160117.pcap | poc/cve-2026-160117.py | REPORT-CVE-2026-160117.md | Cloud Commander 19.23.1 onPUT names ../ 穿越 (move 分支): 认证 PUT /api/v1/move from=/ to=/sub names=['../secret.txt'] 把 root 外 /srv/secret.txt 移入 root，GET /api/v1/fs/secret.txt 返回 OUTSIDE-ROOT-SECRET-CVE-2026-160117-9f2c1a; move from=/sub to=/ names=['../outside.txt'] 把 root 内文件移出并覆盖 /srv/outside.txt，读回内容 INSIDE-ROOT-OUTSIDE-TXT-INITIAL; 对照: 未认证 401、root 外文件正常 API 读不到、安全名 copy/move 正常 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
