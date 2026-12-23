# Excelize 2.11.1 —— CVE-2026-156551 复现交付

本目录是交付根目录。包含一个基于官方 Go 模块 `github.com/xuri/excelize/v2@v2.11.1` 的复现镜像
（`role=repro`，单容器内含 **受害 v2.11.1** 与 **修复 commit 对照** 两个 HTTP 服务）和一条漏洞的复现
三件套（PoC / PCAP / 报告）：

- `CVE-2026-156551`：excelize 2.11.1 的 `File.GetShapes` 空指针解引用（CWE-476，CVSS 3.1 7.5）。
  构造 XLSX 工作簿，其 drawing 部件的 `xdr:sp` 省略 `xdr:spPr` 元素，`extractShapeFromDecodeAnchor`
  （`shape.go:688`）解引用 nil 的 `SpPr` 触发 `panic: runtime error: invalid memory address or nil
  pointer dereference`，进程崩溃（DoS）。修复 commit `d28776702b2b`（GHSA-475j-cmcq-vxrg，尚无新 release）
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156551.md`
- PoC：`poc/cve-2026-156551.py`（内嵌 normal.xlsx / malicious.xlsx 两个测试工作簿的 base64）
- 证据：`evidence/CVE-2026-156551.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156551-nvd-candidates.md`

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156551 | PASS | 82 | evidence/CVE-2026-156551.pcap | poc/cve-2026-156551.py | REPORT-CVE-2026-156551.md | v2.11.1 control normal.xlsx -> HTTP 200 / count=1 rect@B2; trigger malicious.xlsx -> HTTP 0 连接断开且随后 /healthz HTTP 0（vuln 进程 panic 崩溃）; 修复版 d287767 同恶意文件 -> 无 panic 且进程存活 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum excelize_2.11.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i excelize_2.11.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2.11.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest (=sha256:d498d20f...)
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`excelize:2.11.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f excelize-cve156551 >/dev/null 2>&1 || true
docker run -d --name excelize-cve156551 \
    -p 127.0.0.1:19080:8080 -p 127.0.0.1:19081:8081 \
    "$IMG"
docker logs excelize-cve156551     # 看到 "[supervisor] ...": 两服务就绪
curl -sS --noproxy '*' http://127.0.0.1:19080/healthz
curl -sS --noproxy '*' http://127.0.0.1:19081/healthz
```

（也可用 `run-app.sh "$IMG" excelize-cve156551`，那是 `-P` 随机宿主端口：用 `docker port` 现查。）

容器内两个服务（都实现 `POST /shapes`：body 为 XLSX，返回 `File.GetShapes` 的 JSON；`GET /healthz`）：

| 宿主端口（固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:19080 | 8080 | `/app/vuln/server`，excelize **v2.11.1** | **受害目标** |
| 127.0.0.1:19081 | 8081 | `/app/fixed/server`，excelize commit **d28776702b2b**（修复版） | **修复版对照** |

- **无默认凭据**：任何能访问 19080 的客户端都可提交工作簿触发崩溃。
- 两个服务以 `app` 用户（uid 10001）运行；入口 `entrypoint.sh` 起两进程并监管：vuln 进程 panic
  退出时日志打印 `vuln server process exited (crash) exit_code=2`，fixed 对照继续服务。

## 一键验证

```bash
# 1) 健康检查
curl -sS --noproxy '*' http://127.0.0.1:19080/healthz   # {"excelize":"v2.11.1","label":"vuln",...}
curl -sS --noproxy '*' http://127.0.0.1:19081/healthz   # {"excelize":"d28776702b2b","label":"fixed",...}

# 2) 跑 PoC（推荐经 repro-verify 绑定 nonce + 抓包；见报告 §4）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156551.py \
    --project . --target http://127.0.0.1:19080 --cve CVE-2026-156551 \
    --capture-filter "tcp port 19080 or tcp port 19081" --iface lo --force --update-manifest
# 末行应为：REPRO_VERIFY: PASS

# 3) 直接跑 PoC（不经 repro-verify 时 nonce 未设置，仍验证崩溃现象）
python3 poc/cve-2026-156551.py --target http://127.0.0.1:19080
# 末行应为：REPRO_VERDICT: PASS ...
```

## 已知现象（不是镜像坏了）

- **vuln 服务是“一次性”的**：触发恶意 xlsx 后 vuln 进程 panic 退出（容器日志有 panic 栈与
  `exit_code=2`），之后 19080 端口不可用；重跑前执行 `docker restart excelize-cve156551`（或
  `docker rm -f` 后重新 `docker run`）。fixed 对照（19081）不会退出。
- **触发请求得到的是连接断开（curl 52 / `RemoteDisconnected`）**，不是 HTTP 500：进程在返回响应前就
  被 panic 终止。崩溃证据以容器日志里的 panic 栈为准。
- **整容器不会退出**：容器里还有 fixed 对照进程在跑；崩溃表现为 vuln 进程退出码 2 + 19080 失联。
- PoC 开头等 1.5s、结尾等 1.5s（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包留出
  排空 socket 缓冲的时间。
- 本镜像只含最小 HTTP 服务（不解析其它 Excel 功能），`POST /shapes` 只做 `OpenReader` + `GetShapes`。

## 安全声明

- 镜像内是**无认证的漏洞版本 + 修复版对照服务**，`docker run -P`/`-p 0.0.0.0:...` 会把端口发布到
  宿主所有接口。**严禁暴露到公网或不可信网络**；演示只绑定 `127.0.0.1`。
- 做完实验请 `docker rm -f excelize-cve156551`。

## 这个环境不展示什么（边界）

- 只验证了公告描述的主路径（twoCellAnchor / decode 路径，`xdr:sp` 省略 `xdr:spPr`）；未单独构造
  oneCellAnchor（`extractShapeFromAnchor`）及 `NvSpPr`/`CNvPr`/`TxBody` 为 nil 的变体。
- 未覆盖真实业务系统里其它把 excelize 当库用的调用方式；本镜像用一个最小 HTTP 服务模拟「上传 xlsx
  提取形状」的攻击面。
- 完整边界与对照表见 `REPORT-CVE-2026-156551.md` §2、§6、§7。
