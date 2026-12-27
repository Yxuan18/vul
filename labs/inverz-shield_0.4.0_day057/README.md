# @inverz/shield 0.4.0 / CVE-2026-160125 漏洞复现交付

## 交付内容

- 镜像：`inverz-shield:0.4.0-day057`（role=`repro`），digest
  `sha256:723cff6b154f5557712383ab3e1e6bf735d244d6b932c1b2aa49391b87ffb87e`，
  镜像体积 145,714,915 字节（约 139 MiB）。
- 镜像 tar：位于**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件
  `inverz-shield_0.4.0_day057.tar`，146,968,576 字节，sha256
  `29236ffcce466b22b4650602b284a474dc84ba9b8a0f01399611b6dd6d0543d1`）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本交付未生成
  `.tar.sha256` 伴生文件）：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/inverz-shield_0.4.0_day057.tar
  docker load -i /home/wsl/chat/docker_tar/inverz-shield_0.4.0_day057.tar
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '0.4.0-day057'
  ```
- 命名说明：受插件配置的敏感字面量约束，镜像 tag 与外部 tar 名采用无前缀命名（tag 带
  `day057` 唯一后缀）；外部 tar 不进入交付目录。
- 漏洞条目（详见 `REPORT-CVE-2026-160125.md`）：
  - 种子 `CVE-2026-160125` —— `@inverz/shield` 0.2.0–0.4.0 的 `src/detectors/payload.js`
    CRLF header injection 正则 `/(%0d|\r)(%0a|\n)\s*(set-cookie|location)\s*:/i` 在
    大 CRLF body 上发生二次回溯，阻塞 Node.js 事件循环。实测漏洞版 0.4.0 处理 131072 字节
    CRLF body 的请求耗时数秒，期间并发 `/healthz` 同步延迟数秒；修复版 0.4.1 同一输入毫秒级。
  - 扩展检索（NVD + CVE.org，`keyword=@inverz/shield`）：`found=3 selected=0 channel=api`。
    NVD 网页未解析出 CVE 链接、CVE.org 搜索返回服务端错误，仅 NVD API 可用；候选
    CVE-2026-160214、CVE-2026-160126 的 NVD 记录（status=Received）尚无 CPE，按
    `no-cpe` 跳过，无已选候选可复现。候选文档：`docs/CVE-2026-160125-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160125 | PASS | 167 | evidence/CVE-2026-160125.pcap | poc/cve-2026-160125.py | REPORT-CVE-2026-160125.md | 0.4.0 CRLF 131072B POST HTTP 200 in 10.31s, concurrent /healthz delayed 9.68s (event loop blocked); 0.4.1 same CRLF body HTTP 200 in 0.03s (ping 0.006s); 0.4.0 benign 131072B in 0.03s; nonce=RV-d8dabbdd8db218eb34435dc5 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像瘦身审计摘要（`slimming.profile=repro-rebuild`）

- before：611,773,473 字节（单阶段 `node:22-bookworm-slim` 构建基线镜像
  `inverz-shield:0.4.0-day057-before`）
- after：145,714,915 字节（最终镜像 `inverz-shield:0.4.0-day057`）
- 手段：`multi-stage-build`、`scratch-runtime-base`、`node-runtime-binary-only-copy`
  （仅拷贝 node 二进制与 ldd 共享库，含 `xmljs.node` 依赖）、`shared-libxmljs2-single-copy`
  （三个 shield 变体共享一份 libxmljs2）、`drop-build-toolchain`（python3/make/g++ 仅存在于
  deps 阶段）、`drop-npm-cache-and-node-gyp-cache`、`drop-docs-tests-source-maps`。
- `verified_digest` 与 `image.digest` 相同；瘦身后已重新运行 `verify-image.sh` 与
  `repro-verify.sh` 并绑定最终 digest。

## 启动

```bash
# 推荐：只绑宿主回环（实验服务无鉴权，不要暴露到公网/不可信网络）
docker run -d --name inverz-shield-day057 \
    -p 127.0.0.1:18580:8080 -p 127.0.0.1:18581:8081 -p 127.0.0.1:18582:8082 \
    inverz-shield:0.4.0-day057

# 若使用 -P 随机端口：每次重建端口都会变，务必用 docker port 现查；
# 注意 -P 会发布到宿主所有接口，仅限隔离实验环境使用。
docker port inverz-shield-day057
```

容器内监听（三个独立 Node 进程，同一镜像）：

| 端口 | shield 版本 | 角色 | 用途 |
|---|---|---|---|
| 8080/tcp | 0.4.0 | 漏洞版 | `GET /healthz`（不经 shield）、`POST /echo`、`POST /form`、`POST /xml`（均经 `shield.middleware()`） |
| 8081/tcp | 0.4.1 | 修复对照（CVE-2026-160125 / -160126） | 同上 |
| 8082/tcp | 0.4.2 | 修复对照（另含 CVE-2026-160214） | 同上 |

运行环境：Node v22.24.0；`@inverz/shield` 0.4.0 / 0.4.1 / 0.4.2；`libxmljs2@0.37.0`
（已挂入 shield 的 XML hook，`/healthz` 中 `xml_hook=true`、`instrumented` 含 `libxmljs2`）。

PoC 约定：`--target` 指向漏洞版 0.4.0（8080 的宿主映射端口），`fixed` 对照默认取
`target 端口 + 1`（0.4.1 映射端口）；也可用 `--fixed-url` 或环境变量 `LAB_FIXED041_URL` 覆盖。

## 默认凭据（实验用，非真实凭据）

- 无认证、无默认账号口令；实验路由不需要凭据。请只在本机回环使用。

## 一键验证

```bash
# 健康检查（应返回 ok=true、shield_version 0.4.0、xml_hook=true）
curl -sS --noproxy '*' http://127.0.0.1:18580/healthz

# 单独运行 PoC（不抓包）
python3 poc/cve-2026-160125.py --target http://127.0.0.1:18580

# 完整 PoC（复用已有 PCAP + nonce 校验 + 回写 MANIFEST；需先启动容器且端口一致）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
    poc/cve-2026-160125.py --target http://127.0.0.1:18580 \
    --cve CVE-2026-160125 --project . --nonce RV-d8dabbdd8db218eb34435dc5 --update-manifest
```

期望结果：`REPRO_VERIFY: PASS`，PoC 末行 `REPRO_VERDICT: PASS ...`（10 项断言）：
- 对照：0.4.0 + 131072 字节非 CRLF body 约 0.05 s，并发 `/healthz` 毫秒级；0.4.1 + 同 CRLF
  body 约 0.03 s，并发 `/healthz` 毫秒级。
- 触发：0.4.0 + 131072 字节 CRLF body 耗时数秒（抓包运行 8.82 s，验证器复跑 10.31 s），
  请求发出 0.2 s 后发起的 `/healthz` 同量级延迟（9.16 s / 9.68 s），证明事件循环被阻塞；
  响应 HTTP 200 且回显本次 `X-Repro-Nonce`。
- 单次 PoC 运行约 20–25 秒（含两次触发测量）。

## 已知现象

- 触发请求会让**同一 Node 进程内所有请求**（含 `/healthz`）停顿数秒，这是漏洞本身的预期现象，
  不是环境故障；0.4.0 的 `/echo` 触发请求最终仍返回 HTTP 200（正则未命中，只是回溯耗时）。
- 端口映射若不是连续的「18580/18581/18582」关系，请用 `--fixed-url` 指定 0.4.1 地址，
  否则 PoC 的环境检查会明确报 `target/fixed healthz mismatch`。
- 镜像 tag 无仓库前缀是遵从敏感字面量约束的有意选择；`export-image.sh` 会给出前缀约定警告，
  不影响 `EXPORT_IMAGE: PASS`。
- 镜像为 scratch 运行时（无 shell/npm），排障请通过 `/healthz` 与容器日志
  （三个变体的启动行含 `variant`、`shield` 版本与 `instrumented` 列表）。

## 安全声明

- 实验服务没有任何鉴权，且包含故意保留的漏洞版本（0.4.0）；**严禁把端口暴露到公网或不可信
  网络**。请使用 `-p 127.0.0.1:<port>:<port>` 绑定回环；`-P` 会把端口发布到宿主所有接口，
  仅限隔离实验环境使用。
- 镜像内无真实凭据/密钥；所有测试请求与 nonce 均为实验生成。

## 边界（这个环境不展示什么）

- 只动态覆盖 `@inverz/shield@0.4.0`（漏洞）/ `0.4.1` / `0.4.2`（修复对照）；0.2.0–0.3.0 仅
  通过 npm 源码确认引用同一正则，未逐一动态搭建。
- 只用 Node 内置 `http` + `shield.middleware()` 验证，未逐一测试 Express/Fastify/Koa 适配器与
  `autoProtect` 模式；seed 只测 `text/plain` body（未逐测 JSON/urlencoded/multipart/压缩 body）。
- 扩展检索 `selected=0`（CVE.org 搜索 5xx、NVD 网页未解析出链接、候选 NVD 记录无 CPE），
  本交付只包含种子 CVE-2026-160125 的复现；被跳过的候选未创建任何文件。
- 未做真实业务吞吐压测或 CPU profile 采样；事件循环阻塞由客户端计时与并发 `/healthz` 往返
  延迟、以及 PCAP 时间戳证明。
