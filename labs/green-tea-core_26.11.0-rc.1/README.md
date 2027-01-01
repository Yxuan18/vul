# @green-tea/core 26.11.0-rc.1 漏洞复现交付

## 概述

- 软件/版本：`@green-tea/core` 26.11.0-rc.1（npm 上游包 `@green-tea/core@26.11.0-rc.1`；
  公告影响范围 `< 26.11.0-rc.2`，npm 上 26.11.0-rc.1 之后的下一个版本即修复版）
- 镜像：`green-tea-core:26.11.0-rc.1`（role=`repro`），digest
  `sha256:f09d0468251c5939bca80ab4dc5fba8917f838c3b1417a45fe80e474441d02ea`，体积 232698364 字节
  （瘦身审计 profile=`repro-rebuild`：before 324950925 → after 232698364 字节）
- 单容器实验环境：`node:22-slim` + 编译后的最小 green-tea 应用 `ledger-demo`（TypeScript legacy 装饰器）。
  镜像内同时起两个 Node 进程：
  - `3000/tcp` = `@green-tea/core@26.11.0-rc.1` 漏洞实例
  - `3001/tcp` = `@green-tea/core@26.11.0-rc.2` 修复对照实例（同一份应用代码）
- 外部镜像 tar（**不在交付目录内**）：`<外部 tar 目录>/green-tea-core_26.11.0-rc.1.tar`，
  238274560 字节，sha256 `b9a28346a3c32b8ae5fe9db828439b2004d9d80f00c61f36dcece33076fdb9f7`
  （与 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 一致）
- 交付 CVE：
  - `CVE-2026-163708`（种子，PASS）—— `@green-tea/core` 的 WebSocket 升级不校验 `Origin`：
    任意站点的页面可带着已认证用户的 Cookie 打开 `@Ws` 路由并读取其数据流、以该用户身份发消息
    （跨站 WebSocket 劫持 CSWSH，CWE-1385；26.11.0-rc.2 起跨站升级返回 403）
- 详细报告：`REPORT-CVE-2026-163708.md`
- 扩展检索：`docs/CVE-2026-163708-nvd-candidates.md`（关键词 `@green-tea/core`，通道 `api`，
  命中 7 / 候选 6 / 已选 0：候选 `CVE-2026-163709`…`CVE-2026-163714` 全部因 NVD 记录无 CPE
  （`configurations: null`，仅 CNA 的 `affected` 元数据）被策略以 `no-cpe` 跳过，未选、未复现；
  同时 CVE.org 搜索当次返回 server error，已降级为 NVD API 单源）

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内）
docker load -i <外部 tar 目录>/green-tea-core_26.11.0-rc.1.tar
docker images | grep 'green-tea-core.*26.11.0-rc.1'

# 2) 启动容器（-P 随机分配宿主机端口，验证前用 docker port 现查）
docker run -dP --name green-tea-163708 green-tea-core:26.11.0-rc.1
VULN_PORT=$(docker port green-tea-163708 3000/tcp | head -1 | sed 's/.*://')   # 26.11.0-rc.1 漏洞实例
CTRL_PORT=$(docker port green-tea-163708 3001/tcp | head -1 | sed 's/.*://')   # 26.11.0-rc.2 修复对照
echo "vuln=$VULN_PORT ctrl=$CTRL_PORT"
docker logs green-tea-163708
# -> ledger-demo listening on :3000 (green-tea 26.11.0-rc.1)
# -> ledger-demo listening on :3001 (green-tea 26.11.0-rc.2)
```

镜像内应用：

- `GET /` → `200 text/html`，页面标题 `Green Tea Ledger`
- `GET /__live__` / `GET /__ready__` → green-tea 健康探针（JSON）
- `@Ws('/ledger')`（`/ws/ledger`）：**仅当 `sid` 会话 Cookie 有效时**（`@Step` 校验，缺失/无效抛出
  `Unauthorized`，WebSocket 以 close code 4401 关闭）推送账本流
  `{"kind":"balance","user":...,"balance":...,"ledger":...}`，并把客户端文本消息以
  `{"kind":"echo","as":<user>,"msg":...}` 回显（双向读写）。
- 应用会话表（演示用）：`Cookie: sid=sid-alice-8f2c91` → 用户 `u_alice`，余额 `124500.00 EUR`，
  账本 `ACME-PAYROLL-2026-11`。`createApp({ cors: { origins: ['https://app.example.com'],
  credentials: true } })` —— 典型的「已配置 CORS 白名单」部署；但 26.11.0-rc.1 的 WebSocket 升级不过 CORS。
- 只暴露 `3000/tcp` 与 `3001/tcp`；不需要特权、宿主网络、docker.sock 或额外挂载。

## 2. 复现（PoC 与证据）

```bash
# 直接跑 PoC（所有断言 + 对照组；--control-port 指向 rc.2 对照实例，也可用 GT_CONTROL_PORT）
REPRO_NONCE=RV-manual-test-0001 python3 poc/cve-2026-163708.py \
    --target http://127.0.0.1:$VULN_PORT --control-port $CTRL_PORT

# 抓包一体化验证（生成新 nonce、抓包、校验 PCAP 含 nonce、回写 MANIFEST）
GT_CONTROL_PORT=$CTRL_PORT bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-163708.py \
    --target http://127.0.0.1:$VULN_PORT --cve CVE-2026-163708 \
    --capture-filter "tcp port $VULN_PORT or tcp port $CTRL_PORT" \
    --update-manifest --project .
# 末行应为 REPRO_VERIFY: PASS

# 清理
docker rm -f green-tea-163708
```

PoC 断言（全部满足才 PASS）：

| # | 检查 | 结果 |
|---|---|---|
| 1 | 对照：跨站 `Origin`、无 Cookie → 无数据（close 4401） | PASS |
| 2 | 对照：同源 `Origin` + Cookie → 101 且收到账本流（功能正常） | PASS |
| 3 | 触发：跨站 `Origin` + Cookie → 101 且收到 `u_alice` 私有账本（CSWSH 读） | PASS |
| 4 | 触发：在该跨站连接发消息 → 以 `u_alice` 回显（CSWSH 写） | PASS |
| 5 | 修复对照：跨站 + Cookie 打 rc.2 → **403** | PASS |
| 6 | 修复对照：同源 + Cookie 打 rc.2 → 101（修复不破坏正常客户端） | PASS |

证据：`evidence/CVE-2026-163708.pcap`（55 帧，sha256
`1b523499c3e642cebd2fcef86bff53b37c6d645dbebff8e4cc2c2acba0df6d0d`，本次 nonce
`RV-63500135ed8fd89fd06c285a` 可在包内检索到）；详见 `REPORT-CVE-2026-163708.md` §5。

## 3. 镜像功能验证（verify-image.sh）

```bash
bash "$KIT/scripts/verify-image.sh" green-tea-core:26.11.0-rc.1 \
    --port 3000 --path / --expect-title "Green Tea Ledger" --expect-code 200   # VERIFY_IMAGE: PASS
bash "$KIT/scripts/verify-image.sh" green-tea-core:26.11.0-rc.1 \
    --port 3001 --path / --expect-title "Green Tea Ledger" --expect-code 200   # VERIFY_IMAGE: PASS
```

## 4. 已知现象与边界

- **Cookie 的 SameSite**：复现用原始 HTTP Upgrade 请求模拟浏览器的跨站握手（`Origin` + `Cookie`）。
  现代浏览器对 `SameSite=Lax/Strict` 的 Cookie 不会在跨站 WebSocket 握手时发送，因此实际可利用场景
  是 `SameSite=None`（或未设置 SameSite）的会话 Cookie。green-tea 的 `setCookie()` 默认 `SameSite=Lax`，
  这与公告「用户由 Cookie 认证」的前提一致但仍需注意；详见报告 §7。
- **反向代理改写 Host**：26.11.0-rc.2 把「无 Origin / 同 Host / `cors.origins` 允许」作为放行条件，
  上游 CHANGELOG 标为 Behaviour change —— 代理改写 Host 的应用需要把外部 Origin 加进 `cors.origins`。
- 未测 Deno/Bun/edge 适配器（本次仅 Node）、未测 `wss://`。详见报告 §7。
- 镜像内两个实例（rc.1 / rc.2）共用同一份应用代码，仅 `@green-tea/core` 版本不同；这是为了让
  「漏洞成立 + 修复后拒绝」的对照能在同一交付物里重跑。

## 5. 安全声明

- 本环境仅用于离线漏洞复现与验证，不面向公网或不可信网络暴露。
- 内置会话 Cookie/会话表是演示用固定值，不是任何真实系统的凭据。
- 镜像内无特权、无宿主挂载；`docker run -dP` 会发布到宿主所有接口，请在隔离实验网络中使用。

## 6. 校验

```bash
# 证据哈希
(cd evidence && sha256sum -c SHA256SUMS)
# 外部 tar（在外部 tar 目录内比对 MANIFEST 的 tar_sha256 / tar_bytes）
sha256sum <外部 tar 目录>/green-tea-core_26.11.0-rc.1.tar
# 结构门禁
bash "$KIT/scripts/delivery-check.sh" . --tar-dir <外部 tar 目录>
```

## STATUS

<!-- status.sh --write-readme 会刷新本节 -->

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163708 | PASS | 55 | evidence/CVE-2026-163708.pcap | poc/cve-2026-163708.py | REPORT-CVE-2026-163708.md | cross-origin WS upgrade with cookie accepted on 26.11.0-rc.1; read victim balance/ledger (ACME-PAYROLL-2026-11); message echoed as u_alice; 26.11.0-rc.2 refuses with 403 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
