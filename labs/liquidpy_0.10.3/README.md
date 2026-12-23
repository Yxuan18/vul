# liquidpy 0.10.3 —— CVE-2026-156936 复现交付

本目录是交付根目录。包含一个基于官方 `liquidpy` 0.10.3 / 0.10.4 的复现镜像（`role=repro`，
单容器内含 **受害 0.10.3** 与 **修复 0.10.4 对照** 两个 LiquidHub 模板渲染服务实例）和一条漏洞的
复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156936`：liquidpy 0.10.0–0.10.3 的 `_get_prop()` 在过滤器里用普通 `getattr()` 读属性，
  绕过 `SandboxedEnvironment` 的 dunder 属性限制；模板作者可用 `attr` / `map`（`liquid_map`）/
  `where` 等过滤器读到 `__class__`、`__base__`、`__subclasses__`、`__globals__`、`__builtins__`，
  进而 `__import__('os').popen(...)` 执行系统命令（CVSS 8.8 HIGH，CWE-693；修复 commit
  `b006a54c66ff2a78f12627aa30c50d1a08e51f19`，修复版本 0.10.4）
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156936.md`
- PoC：`poc/cve-2026-156936.py`
- 证据：`evidence/CVE-2026-156936.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156936-nvd-candidates.md`（本轮关键词 `liquidpy` 仅命中种子自身，
  候选 0 条、已选 0 条，无扩展复现项，见报告 §7.1）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156936 | PASS | 82 | evidence/CVE-2026-156936.pcap | poc/cve-2026-156936.py | REPORT-CVE-2026-156936.md | liquidpy 0.10.3 sandboxed /render: attr filter returned <class 'dict'> and map filter <class 'str'> (sandbox direct {{ user.__class__ }} blocked), attr+where chain reached __class__.__base__.__subclasses__ -> warnings.catch_warnings.__init__.__globals__.__builtins__.__import__('os').popen('id; hostname; echo <run nonce>') returned uid=10001(liquid) gid=10001(liquid), the container hostname and the run nonce; control 0.10.4: attr -> None, same payload HTTP 400 TypeError 'NoneType' object is not callable, normal template still renders identically |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep ':0.10.3$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`liquidpy:0.10.3` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f liquidpy_cve156936 >/dev/null 2>&1 || true
docker run -d --name liquidpy_cve156936 \
    -p 127.0.0.1:18280:8080 -p 127.0.0.1:18281:8081 "$IMG"
# 等就绪（约 2 秒内两个实例都起来）
curl -sS --noproxy '*' http://127.0.0.1:18280/health
curl -sS --noproxy '*' http://127.0.0.1:18281/health
```

（`run-app.sh` 用 `-P` 会随机分配宿主端口——`-P` 每次重新分配，必须 `docker port <容器名>` 现查；
本交付/复现使用的固定映射是 18280→8080、18281→8081。同机若 18280/18281 已被占用，改映射即可，
PoC 用 `--target http://127.0.0.1:<P>` 指定目标、默认取 `<P>+1` 作为对照端口，或用 `--control`。）

容器内两个实例共用同一份 `app.py`（LiquidHub 服务），仅 `PYTHONPATH` 不同：

| 宿主端口（本实验固定映射） | 容器端口 | 引擎 | 角色 |
|---|---|---|---|
| 127.0.0.1:18280 | 8080 | liquidpy **0.10.3** | **受害目标** |
| 127.0.0.1:18281 | 8081 | liquidpy **0.10.4**（官方修复版） | **修复版对照** |

服务以非 root 用户 `liquid`（uid=10001）运行；接口：

- `GET /` —— 首页 HTML
- `GET /health` —— `{"status":"ok","service":"LiquidHub","engine":"liquidpy","version":"0.10.3","sandboxed":true}`
- `GET /api/examples` —— 示例模板（正常 `map`/`where`/`sort`/`attr` 用法）
- `POST /render` —— JSON `{"template": "...", "variables": {...}}`，把用户模板以
  `Liquid(template, from_file=False, sandboxed=True)` + 服务端上下文（`site`/`user`/`notes`/`products`）
  渲染，返回 `{"ok": true, "output": "..."}`，渲染异常返回 HTTP 400 + `{"ok": false, "error": "..."}`

无默认口令/账号（服务无鉴权）；上下文里的数据是实验固定的样例数据。

## 一键验证

```bash
# 跑 PoC（不经 repro-verify 时 nonce 用占位串；正式证据用 repro-verify，见报告 §4）
python3 poc/cve-2026-156936.py --target http://127.0.0.1:18280
# 末行应为：REPRO_VERDICT: PASS ...

# 正式复现 + 抓包 + nonce 绑定 + 回写 MANIFEST
bash <插件根>/kit/scripts/repro-verify.sh poc/cve-2026-156936.py \
  --target http://127.0.0.1:18280 --cve CVE-2026-156936 --project . \
  --capture-port 18280 --iface lo --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 会做：两端 `/health` 版本确认 → 正常模板渲染（两端一致）→ 0.10.3 沙箱直连 `{{ user.__class__ }}`
对照（被拦）→ `attr`/`map`/`where` 过滤器绕过（0.10.3 泄漏、0.10.4 为 None）→ 完整链执行
`id; hostname; echo <nonce>`（0.10.3 回显 `uid=10001(liquid)` + 容器 hostname + 本次 nonce）→
0.10.4 同一载荷被拒（HTTP 400 `TypeError: 'NoneType' object is not callable`）。

## 已知现象（不是镜像坏了）

- **PoC 开头等 1.0s、结尾等 1.5s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包
  留出排空缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- 0.10.4 对照实例对逃逸载荷会返回 HTTP 400 并在 `docker logs` 里打一行 `render error: TypeError: ...`，
  这是**预期行为**（修复后的沙箱把 `attr("__class__")` 变成 `None`，后续调用失败），不是服务故障。
- 容器内两个 Python 进程分别监听 8080/8081；健康检查每 10s 请求 `127.0.0.1:8080/health`，访问日志
  里会出现 `127.0.0.1` 的 GET `/health`。
- 镜像以非 root 用户 `liquid`（uid=10001）运行，命令执行证据里的 `uid=10001(liquid)` 即该服务账号；
  容器没有额外 capability/特权。

## 安全声明

- 该镜像是**故意包含沙箱逃逸漏洞的靶场**：0.10.3 实例在 `sandboxed=True` 下仍可被模板触发任意
  Python 代码/系统命令执行（以容器内 `liquid` 用户身份）。
- 默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0` 或用 `-P` 发布到公网/不可信网络。
- 做完实验请 `docker rm -f liquidpy_cve156936`。

## 这个环境不展示什么（边界）

- 本服务是 liquidpy **standard 模式**；实测 `attr`、`map`（`liquid_map`）、`where` 三条过滤器路径，
  公告涉及的 shopify 模式 `sort`/`reject`/`join` 未起实例实测（差异已在报告 §7 说明）；
- 未测 0.10.0–0.10.2 版本、`mode="wild"`+沙箱组合；
- 0.10.4 对照实例（18281）的流量不在 PCAP 里（抓包 filter 仅 18280）；其结论来自 PoC 实测输出；
- 未测 WAF / 鉴权 / 其他加固部署；
- 完整边界与对照表见 `REPORT-CVE-2026-156936.md` §2、§6、§7。
