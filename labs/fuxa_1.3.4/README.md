# FUXA 1.3.4 —— 复现镜像 + CVE-2026-157867 复现交付

本目录是交付根目录。包含一个基于官方 Docker 镜像 `frangoteam/fuxa:1.3.4`（服务端代码零改动）的
可复现环境（`role=repro`，镜像 `fuxa:1.3.4`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-157867`（CWE-834 excessive iteration，CVSS 3.1 **7.5 HIGH**）：
  FUXA < 1.3.5 的 `GET /api/daq` 处理器（`server/api/daq/index.js` 第 32–43 行）直接
  `JSON.parse(req.query.query)` 后用 `for (let i = 0; i < query.sids.length; i++)` 遍历 `sids`，
  **既不校验 `sids` 是数组，也不限制长度**。攻击者把 `sids` 传成一个带巨大 `length` 数值的 JSON 对象
  （`{"sids":{"length":4294967295}}`）即可让循环无界迭代（`query.sids[i]` 恒为 `undefined`，
  `getTagValue(undefined, true)` 反复查找 tag）、同步阻塞 Node 事件循环并不断累积结果数组：
  服务器停止响应合法客户端，随后因 JavaScript heap out of memory 崩溃（容器 `Exited (139)`）。
  修复 commit `315ef2300b1a5c956251508f6953e9e2e1a98831`（release v1.3.5）要求
  `Array.isArray(query.sids)` 且 `sids.length <= 100`，否则 400 `invalid_query`。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-157867.md`
- PoC：`poc/cve-2026-157867.py`
- 证据：`evidence/CVE-2026-157867.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-157867-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 45 / 候选 44 / 已选 4；
  4 条已选候选本轮未做成复现条目，原因见该文件正文）
- 镜像 tar：`fuxa_1.3.4.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157867 | PASS | 325 | evidence/CVE-2026-157867.pcap | poc/cve-2026-157867.py | REPORT-CVE-2026-157867.md | FUXA 1.3.4 GET /api/daq 接受非数组 sids：{"length":3} 返回 3 项 [[null],[null],[null]]（200，正常 sids=[] 与 1 项数组均快速 200，对照成立）；发送 sids={"length":4294967295} 后客户端 3.003s 内无响应（timeout），随后 25 次 GET /api/version 探测中连续失败 25 次（timeout=True refused=True，窗口 42.64s）→ 随后连接被拒（node 进程 JS heap OOM 崩溃，容器退出） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum fuxa_1.3.4.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i fuxa_1.3.4.tar
docker image inspect --format '{{.Id}}' fuxa:1.3.4   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建时还会给同一 image ID 打一个按配置 `image_prefix` 的命名空间标签；`MANIFEST.json`
的 `image.tag` 只记录 `fuxa:1.3.4` 这段仓库名:版本，导入后直接用 `fuxa:1.3.4` 即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像：Docker Hub 官方 `frangoteam/fuxa:1.3.4`（经本机镜像加速器 `docker.1ms.run` 拉取），
  `package.json` version `1.3.4-2890`，617 MB。
- 交付镜像 `fuxa:1.3.4` 只在该镜像上追加 OCI 标签（`Dockerfile` 仅 `FROM` + `LABEL`），
  **没有改动任何 FUXA 服务端文件、配置或启动命令**：`CMD ["node","main.js"]`、
  `WORKDIR /usr/src/app/FUXA/server`、`EXPOSE 1881`，默认 `secureEnabled=false`（安全模式未启用，
  `/api/daq` 匿名可达）。
- 首次启动会在容器内 `/usr/src/app/FUXA/server/_appdata/project.fuxap.db` 建 SQLite 默认工程
  （只有内部设备 `FUXA Server`，无 tag），`runtime.project` 为真值，`/api/daq` 立即可用。
- 构建材料（`Dockerfile`、`build.sh` 一键构建、修复版对照脚本 `verify-fixed-1.3.5.sh`）不在交付目录，
  已归档到兄弟目录 `fuxa_1.3.4_build/docker/`（可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认监听 `0.0.0.0:1881`、无认证：

```bash
docker run -d --name fuxa-157867-vuln -p 127.0.0.1:18174:1881 fuxa:1.3.4
curl --noproxy '*' -sS http://127.0.0.1:18174/api/version          # -> "1.0.0"
curl --noproxy '*' -sS -G --data-urlencode 'query={"sids":[]}' http://127.0.0.1:18174/api/daq   # -> []
```

（`-p 127.0.0.1:<宿主端口>:1881` 只绑本机回环，比 `-P` 更收敛；端口可自选一个空闲端口。）

> 安全提示：FUXA 内置默认管理员 `admin` / `123456`（启用安全模式时），且本镜像默认安全模式关闭、
> 无任何认证。**严禁把该容器暴露到公网或不可信网络**。

## 复现与验证（可重跑）

```bash
# PoC（独立运行；注意触发会让容器 node 进程 OOM 崩溃，重跑前请重新起容器）
REPRO_NONCE=manual-run-001 python3 poc/cve-2026-157867.py --target http://127.0.0.1:18174

# 严格判定（自动抓包 + nonce 绑定 + 回写 MANIFEST）
docker rm -f fuxa-157867-vuln
docker run -d --name fuxa-157867-vuln -p 127.0.0.1:18174:1881 fuxa:1.3.4
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-157867.py --target http://127.0.0.1:18174 \
  --cve CVE-2026-157867 --project . --capture-port 18174 --iface lo --timeout 180 --update-manifest
# 末行：REPRO_VERIFY: PASS

# 清理
docker rm -f fuxa-157867-vuln
```

PoC 步骤：C1 健康基线 → C2 `sids=[]` 200 → C3 `sids=["no-such-tag"]` 200 `[[null]]` →
C4 `sids={"length":3}` 200 `[[null],[null],[null]]`（对象不被拒绝，`length` 直接决定迭代次数）→
T `sids={"length":4294967295}` 无响应 → P 循环 `GET /api/version` 全部超时，最终连接被拒
（进程崩溃）。判定标准与实测见 `REPORT-CVE-2026-157867.md` §6。

修复版对照（可选，不在交付镜像内）：拉取官方 `frangoteam/fuxa:1.3.5`（其 `server/api/daq/index.js`
已带 `maxSids = 100` 校验），同一批请求：`sids={"length":3}` 与 `sids={"length":4294967295}` 都被
**400 `invalid_query`** 在 2–3 ms 内拒绝，`GET /api/version` 始终保持 200（见
`fuxa_1.3.4_build/docker/verify-fixed-1.3.5.sh` 与报告 §7）。
