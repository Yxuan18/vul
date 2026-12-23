# SModelS 3.2.1 —— CVE-2026-156935 复现交付

本目录是交付根目录。包含一个基于官方 PyPI `smodels==3.2.1` 的复现镜像（`role=repro`，单容器内含
**受害 3.2.1** 与 **修复 3.3.0 对照** 两个 DatabaseServer 实例）和一条漏洞的复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-156935`：SModelS before 3.3.0 的 `DatabaseServer.lookUpResult()` 对查询最后一个
  `:` 字段做 Python `eval()`；未认证攻击者连上数据库服务端口（默认 31770）即可在服务进程内执行
  任意代码（CVSS 3.1 9.8 CRITICAL，CWE-95；修复 commit `6d9a83d5`，修复版本 3.3.0）
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156935.md`
- PoC：`poc/cve-2026-156935.py`
- 证据：`evidence/CVE-2026-156935.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156935-nvd-candidates.md`（本轮扩展检索无新增候选，见报告 §7）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156935 | PASS | 60 | evidence/CVE-2026-156935.pcap | poc/cve-2026-156935.py | REPORT-CVE-2026-156935.md | smodels 3.2.1 DatabaseServer（未认证 TCP，端口 32903）lookUpResult() eval 注入：os.popen('id') 回显 'uid=0(root) gid=0(root) groups=0'；同一路径 os.popen('echo '+txname) 回显本次 nonce 'RV-db81b4df5ac1145cfb1f5dc2'；对照：字面量查询回显 None；3.3.0 修复版对照：同载荷无输出且进程退出(ast.literal_eval ValueError) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum smodels_3.2.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i smodels_3.2.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.2.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`smodels:3.2.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f smodels-cve156935 >/dev/null 2>&1 || true
docker run -d --name smodels-cve156935 \
    -p 127.0.0.1:31770:31770 -p 127.0.0.1:31771:31771 \
    "$IMG"
docker logs -f smodels-cve156935     # 看到 "starting up on 0.0.0.0 port 31770" 即就绪
```

（也可用 `run-app.sh "$IMG" smodels-cve156935`，那是 `-itdP` 随机宿主端口：用
`docker port smodels-cve156935 31770/tcp` / `31771/tcp` 现查。`-P` 每次重新创建容器端口都会变。）

容器内两个实例（都是无认证的裸 TCP 服务，协议为一行 `query <exp>:<anaId>:<dType>:<txname>:<eval 字段>`）：

| 宿主端口（固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:31770 | 31770 | `smodels 3.2.1` `python3 -m smodels.tools.databaseServer -d /db-vuln -p 31770 -s 0.0.0.0 -v debug` | **受害目标** |
| 127.0.0.1:31771 | 31771 | 官方 smodels **3.3.0** `databaseServer.py`（`ast.literal_eval` 修复）`-d /db-fixed -p 31771 -s 0.0.0.0 -v debug` | **修复版对照** |

- **无默认凭据**：DatabaseServer 本身没有任何认证。任何能访问 31770 的客户端都可发查询。
- 两个实例各自用 `-R` 指向自己的 rundir（`/db-vuln`、`/db-fixed`）：写 `serverstatus.log`、`dbserver.log`、
  自动生成空的 `db3.pcl`。对照实例日志重定向到容器内 `/db-fixed/server.out`。

## 一键验证

```bash
# 1) 正常查询（对照）：应回 32 字节，内容为 "None" + 空格
python3 - <<'EOF'
import socket
s=socket.create_connection(("127.0.0.1",31770),3); s.settimeout(2)
s.sendall(b"query exp:ana1:ul:txn1:[1]"); print(repr(s.recv(64))); s.close()
EOF

# 2) 跑 PoC（建议经 repro-verify 绑定 nonce + 抓包；见报告 §4）
SMODELS_CONTROL_PORT=31771 python3 poc/cve-2026-156935.py --target 127.0.0.1:31770
# 末行应为：REPRO_VERDICT: PASS ... os.popen('id') 回显 'uid=0(root) gid=0(root) groups=0' ...
```

直接跑 PoC（不经 repro-verify）时 `REPRO_NONCE` 未设置，PoC 用一个占位 nonce（`RV-manual-run`），
仍能验证 RCE；正式证据以 `repro-verify.sh` 的 `--capture-port` 运行为准（见报告 §4 与 `evidence/`）。

## 已知现象（不是镜像坏了）

- **3.3.0 对照实例是“一次性”的**：它的 `parseData()` 没有 try/except，收到非字面量载荷时
  `ast.literal_eval` 抛 `ValueError`，对照服务进程直接退出（日志在 `/db-fixed/server.out`）。所以
  PoC 第一次跑会做完整对照；之后重跑前执行 `docker restart smodels-cve156935`，否则 PoC 打印
  `[SKIP] 修复版对照端口 ... 不可用` 并只跑 3.2.1 的检查。
- **PoC 开头等 1.5s、结尾等 2s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包留出
  排空 socket 缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- 启动后约 1-3 秒内服务才 accept（要 import numpy/scipy/onnx 等依赖）；期间连接可能被重置。
- 日志里 `Zero results loaded.` 是空数据库的正常提示（镜像故意不下载官方 SModelS 数据库）。
- 以 `docker logs` 看到的 debug 日志会原样打印收到的查询（含 PoC 载荷），这是 `-v debug` 的行为。

## 安全声明

- 容器内两个服务均为**无认证、allow 任意 eval 的漏洞版本/对照版本**，且 `docker run -P`/`-p 0.0.0.0:...`
  会把端口发布到宿主所有接口。**严禁暴露到公网或不可信网络**；演示只绑定 `127.0.0.1`。
- 容器内目标进程以 root 运行（RCE 即以 root 执行）。做完实验请 `docker rm -f smodels-cve156935`。

## 这个环境不展示什么（边界）

- 不包含官方 SModelS 结果数据库：只验证 `lookUpResult()` 的 `eval` 注入本身，不覆盖真实分析查表路径。
- 修复版对照只在官方 3.3.0 的 `databaseServer.py` 文件层面（同一份 3.2.1 依赖库上）做，没有整包安装
  `smodels==3.3.0`；不覆盖 3.3.0 其他模块的行为差异。
- 没验证以非 root 用户运行服务时的差异；没验证 `data.startswith("shutdown")` 分支（不在本 CVE 范围）。
- 完整边界与对照表见 `REPORT-CVE-2026-156935.md` §2、§6、§7。
