# MeetingFilm guns-gateway 硬编码 JWT secret 复现环境（CVE-2026-160156）

复现目标：`daydreamdev/MeetingFilm` commit `0bd94431756726c5b01cd252cdb33165b24ab276`，
`code/guns-gateway/src/main/resources/application.yml` 中 `jwt.secret: mySecret`。

## 交付物

- `REPORT-CVE-2026-160156.md` —— 复现报告（结论 PASS / 证据 / 对照 / 边界）
- `poc/cve-2026-160156.py` —— PoC（离线用硬编码 secret 伪造 HS512 JWT 访问受保护接口）
- `evidence/CVE-2026-160156.pcap` —— 53 帧抓包（`lo`，`tcp port 32998`，含本次 nonce），
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `MANIFEST.json` —— 交付契约（镜像 digest、tar sha256/bytes、slimming 审计、CVE 条目）
- `docs/CVE-2026-160156-nvd-candidates.md` —— 扩展检索候选文档（`selected=0`，无候选）

## 外部 tar（不在交付目录内）

- 位置：`/home/wsl/chat/docker_tar/meetingfilm_0bd9443_w042.tar`
- 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本包
  sha256 `a1fa902e9b93a83c4f0036181e464340d7f9e2a5437a7e7dee17f12215966d36`，276100096 bytes）：
  ```bash
  sha256sum meetingfilm_0bd9443_w042.tar
  docker load -i meetingfilm_0bd9443_w042.tar
  docker images                     # 查镜像名 meetingfilm:0bd9443-w042
  ```
- 导入后镜像 digest 应为 `sha256:14b58355c61aa8e7588ad397fa2638b569744c7941b2e282c3505f93b20bd185`
  （`docker image inspect --format '{{.Id}}' meetingfilm:0bd9443-w042`）。

## 镜像与瘦身审计

- 镜像：`meetingfilm:0bd9443-w042`，role `repro`，270,863,933 bytes
- `slimming.profile`: `repro-rebuild`；`before_bytes` 481,245,089（构建阶段镜像：maven 3.8.8 +
  依赖仓库 + 源码 + jar）→ `after_bytes` 270,863,933
- methods：`multi-stage-build`、`slim-jre-base(eclipse-temurin:8-jre-jammy)`、
  `build-tools-and-maven-repo-dropped`、`source-tree-dropped`、`non-root-user`
- 构建材料（Dockerfile、pom.xml、复制自仓库的源码）保留在 sibling `meetingfilm_0bd9443_build/build/`

## 启动

```bash
docker run -d --name meetingfilm-w042 -p 127.0.0.1::8080 meetingfilm:0bd9443-w042
docker port meetingfilm-w042 8080/tcp     # 宿主端口每次都不同（本次验证时为 32998）
```

服务监听容器内 8080；镜像内 `application.yml` 与仓库受影响 commit 的文件逐字节一致
（sha256 `3b9da2b838d0960f65a1edca82281a15aefe714cea95cece404ece1cddfe1c24`）。

## 默认凭据（演示用，非真实业务账号）

- 合法登录接口 `POST /auth`，表单参数 `userName=moviegoer`、`password=moviegoer-passwd`
  —— 该账号仅存在于最小化替代 Controller 中，用于提供「合法登录」对照组；
  真实 MeetingFilm 的用户校验在 Dubbo 后端，本镜像不包含。

## 一键验证

```bash
PORT=$(docker port meetingfilm-w042 8080/tcp | head -1 | awk -F: '{print $NF}')
python3 poc/cve-2026-160156.py --target http://127.0.0.1:$PORT
```

预期：各步 `[PASS]`，末行 `REPRO_VERDICT: PASS ...`：
- 无 token 访问 `/user/logout` → HTTP 200 但 body `{"msg":"token验证失败","status":700}`
- `POST /auth` 合法登录 → 拿到 token，用它访问 `/user/logout` → `status=0`、`userId=100001`
- 用硬编码 `mySecret` 伪造 HS512 token（`sub=forged-user-777`）→ `status=0`、
  `userId=forged-user-777`，返回 `protected`/`email`/`orderHistory`
- 错误密钥签名 token → HTTP 500 `JWT signature does not match`（被拒）

## 已知现象 / 非直觉的坑

1. **jjwt 0.9.0 的 `setSigningKey(String)` 把字符串当 Base64**：真实签名密钥是
   `base64decode("mySecret")`（6 字节）。直接拿 ASCII `mySecret` 签名会得到 HTTP 500
   `JWT signature does not match`。伪造 token 必须按 Base64 解码后的字节签名。
2. **被拒不是 401/403**：`AuthFilter` 用 `RenderUtil.renderJson` 写 `ErrorTip` 且不设 HTTP 状态码，
   「无 token」是 HTTP 200 + body `status=700`；而「签名错误」在 `getUsernameFromToken()` 未包
   try/catch，会返回 HTTP 500。断言要看 body / 数据，不要只看状态码。
3. 本镜像是最小化 JWT 校验服务（原样加载仓库 `application.yml`，原样使用仓库
   `JwtTokenUtil`/`AuthFilter`/`JwtProperties`/`WebConfig` 源码；`AuthController`/`UserController`
   用 `DemoController` 替代 Dubbo 后端），**不是完整 MeetingFilm 微服务栈**（不含 ZooKeeper/MySQL/
   Dubbo 业务模块）。复现边界详见 `REPORT-CVE-2026-160156.md` §2/§7。
4. 宿主机抓包：在本机 WSL 上 dumpcap 的 `any` 接口抓不到 loopback 流量，需要 `--iface lo`；
   且 `capture-pcap.sh` 一体化抓包在 dumpcap 启动就绪窗口内会 0 帧，建议用手工
   `capture-pcap.sh start/stop/archive` + `repro-verify.sh --nonce` 流程（报告 §4）。
5. 服务启动时需要数秒（Spring Boot 冷启动约 4 秒）；首次请求前等 `/film/films` 返回 200。

## 安全声明

演示用口令（`moviegoer`/`moviegoer-passwd`）与硬编码 JWT secret 均为弱凭据，仅供隔离实验环境使用；
**严禁把容器端口暴露到公网或不可信网络**。本镜像示例启动命令只绑定 `127.0.0.1`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160156 | PASS | 53 | evidence/CVE-2026-160156.pcap | poc/cve-2026-160156.py | REPORT-CVE-2026-160156.md | 以 application.yml 硬编码 jwt.secret='mySecret' 离线伪造 HS512 JWT (sub=forged-user-777) 访问受保护 /user/logout，AuthFilter 验签通过并返回受保护资料 (userId=forged-user-777, orderHistory)；对照: 无 token 返回 status=700 token验证失败，错误密钥签名返回 HTTP 500 JWT signature does not match，合法 /auth 登录 token 可正常访问 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
