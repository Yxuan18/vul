# eventsource 2.0.2 / CVE-2023-54430 漏洞复现交付

## 交付内容

- 镜像：`eventsource:2.0.2-day051`（role=`repro`），digest
  `sha256:e99cdb62bc49f96941835526cf38157b1d7e9c142f614b58ea7766199ab2d6a8`，
  镜像体积 131,034,107 字节（约 125 MiB）。
- 镜像 tar：位于**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件
  `eventsource_2.0.2_day051.tar`，131,126,784 字节，sha256
  `b453ac50f670376968cf5a4a6295a90dc9a1e80809b552dd9df84b7c5744d5c4`）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本交付未生成
  `.tar.sha256` 伴生文件）：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/eventsource_2.0.2_day051.tar
  docker load -i /home/wsl/chat/docker_tar/eventsource_2.0.2_day051.tar
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '2.0.2-day051'
  ```
- 漏洞条目（详见 `REPORT-CVE-2023-54430.md`）：
  - 种子 `CVE-2023-54430` —— npm `eventsource` 1.0.0–2.0.2 在 `eventSourceInitDict` 省略
    `rejectUnauthorized` 时禁用 TLS 证书校验；中间人可用任意自签证书完成连接，窃取请求头中的
    凭据（Authorization / 自定义 key / cookie 等）并注入伪造 SSE 事件。实测漏洞版 1.1.2、2.0.2，
    修复对照 2.0.3。
  - 扩展检索（NVD + CVE.org，`keyword=eventsource`）：`found=9 selected=0`，8 条候选全部被过滤
    （other-product / no-cpe / version-mismatch），无候选可复现；候选文档
    `docs/CVE-2023-54430-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2023-54430 | PASS | 131 | evidence/CVE-2023-54430.pcap | poc/cve-2023-54430.py | REPORT-CVE-2023-54430.md | eventsource 1.1.2/2.0.2 with init dict omitting rejectUnauthorized accepted attacker self-signed TLS cert, sent Authorization=Bearer ES-CRED-RV-e4ab668a400f3beda8607d87 and X-Repro-Nonce and emitted forged SSE event FORGED-SSE-RV-e4ab668a400f3beda8607d87-EVENT; 2.0.3 fixed + explicit rejectUnauthorized + no-dict + untrusted-CA controls all rejected with 0 attacker requests; trusted CA control OK; nonce=RV-e4ab668a400f3beda8607d87 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像瘦身审计摘要（`slimming.profile=repro-rebuild`）

- before：229,523,499 字节（单阶段 `node:22-bookworm-slim` 构建基线镜像
  `eventsource:2.0.2-day051-before`）
- after：131,034,107 字节（最终镜像 `eventsource:2.0.2-day051`）
- 手段：`multi-stage-build`、`scratch-runtime-base`、`node-runtime-binary-only-copy`
  （仅拷贝 node 二进制与 ldd 共享库）、`drop-npm-cli-and-cache`、`drop-docs-source-maps`、
  `drop-eventsource-tests`。
- `verified_digest` 与 `image.digest` 相同；瘦身后已重新运行 `verify-image.sh` 与
  `repro-verify.sh` 并绑定最终 digest。

## 启动

```bash
# 推荐：只绑宿主回环（HTTP 控制 API 无鉴权，不要暴露到公网/不可信网络）
docker run -d --name eventsource-day051 \
    -p 127.0.0.1:18543:8080 eventsource:2.0.2-day051

# 若使用 -P 随机端口：每次重建端口都会变，务必用 docker port 现查；
# 注意 -P 会发布到宿主所有接口，仅限隔离实验环境使用。
docker port eventsource-day051
```

容器内监听：

| 端口 | 绑定 | 用途 |
|---|---|---|
| 8080/tcp | 0.0.0.0（容器内） | HTTP 控制 API（`/healthz`、`/tls-probe`、`/run?scenario=...&nonce=...`） |
| 9443/tcp | 127.0.0.1（容器内） | 攻击者 TLS SSE 服务（自签证书，SAN=127.0.0.1/localhost） |
| 9444/tcp | 127.0.0.1（容器内） | 正常 TLS SSE 服务（证书由镜像内 lab CA 签发） |

## 默认凭据（实验用，非真实凭据）

- 控制 API 无鉴权（仅限本地实验）。
- 每次 PoC 运行会生成一次性测试凭据
  `Bearer ES-CRED-<nonce>` / `X-Api-Key: ESKEY-<nonce>`（`<nonce>` 由
  `repro-verify.sh` 通过 `REPRO_NONCE` 提供），仅用于演示请求头被窃取；不是真实账号口令。
- 镜像内不含 CA 私钥；攻击者自签证书与正常服务端证书均为实验证书。

## 一键验证

```bash
# 健康检查（应返回 ok=true、packages 1.1.2/2.0.2/2.0.3、certs.attacker_mitm.selfSigned=true）
curl -sS --noproxy '*' http://127.0.0.1:18543/healthz

# 完整 PoC（自动抓包 + nonce 校验 + 回写 MANIFEST；需先启动容器且端口一致）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
    poc/cve-2023-54430.py --target http://127.0.0.1:18543 \
    --cve CVE-2023-54430 --project . --capture-port 18543 --update-manifest

# 单独运行 PoC（不抓包；手动跑会用随机手工 nonce）
python3 poc/cve-2023-54430.py --target http://127.0.0.1:18543
```

期望结果：`REPRO_VERIFY: PASS`，PoC 末行 `REPRO_VERDICT: PASS ...`（24 项断言）：
- 触发：2.0.2 / 1.1.2 传 `{headers:{...}}`（省略 `rejectUnauthorized`）连接 9443，连接成功、
  攻击者收到 `Authorization: Bearer ES-CRED-<nonce>` 等请求头、客户端收到伪造事件
  `FORGED-SSE-<nonce>-EVENT`；2.0.2 传 `{}` 同样被绕过。
- 对照：2.0.3 同输入、2.0.2 显式 `rejectUnauthorized:true` / `https.rejectUnauthorized:true`、
  2.0.2 不传 init dict、2.0.2 开启校验但不信任该 CA，均以证书错误被拒且攻击者请求数为 0；
  2.0.2/2.0.3 提供 lab CA 时正常服务端连接成功。

## 已知现象

- 客户端与攻击者服务端之间的 TLS 流量发生在容器内回环，宿主 `dumpcap` 看不到该段明文；
  宿主 PCAP 抓到的是 PoC 经发布端口发出的控制 API 请求/响应，响应 JSON 中包含本次运行的
  泄露请求头、伪造事件与证书错误码（nonce 同时出现在请求 URL/头与响应中）。
- 证书被拒时 eventsource 的 `error` 事件 `message` 为 Node 的 OpenSSL 文案
  （`self-signed certificate` / `unable to verify the first certificate`）；它会在 1 秒后
  自动重连，harness 收到首个错误即关闭客户端，因此每次场景只记录一次错误。
- 单次 PoC 运行约 2–4 秒（含各场景的短等待与收尾标记请求）。

## 安全声明

- 镜像内的 HTTP 控制 API 没有鉴权，且 9443/9444 仅绑定容器内回环；**严禁把 8080 映射暴露到
  公网或不可信网络**。`-P` 会把端口发布到宿主所有接口，仅限隔离实验环境使用。
- 所有证书与凭据均为实验生成，不含任何真实密钥；不要在生产环境复用。

## 边界（这个环境不展示什么）

- 只动态覆盖 `eventsource@1.1.2` 与 `@2.0.2`（漏洞）及 `@2.0.3`（修复对照）；
  1.0.0–1.0.7、1.1.0–1.1.1、2.0.0–2.0.1 未逐一动态测试（源码核对 1.0.0 同一漏洞行）。
- 未测试浏览器版 `eventsource-polyfill.js` / 浏览器原生 EventSource 路径。
- 攻击者是容器内恶意 TLS SSE 服务端，不是真实公网中间人；未使用真实公网域名与公有 CA。
- 扩展检索 `selected=0`，本交付只包含种子 CVE-2023-54430 的复现；候选见
  `docs/CVE-2023-54430-nvd-candidates.md`，未尝试候选未创建任何文件。
