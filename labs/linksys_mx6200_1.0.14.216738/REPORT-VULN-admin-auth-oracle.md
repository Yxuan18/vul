# 未认证 core/CheckAdminPassword3 与 nodes/setup/VerifyRouterResetCode：管理员口令/恢复码校验 oracle

**复现结果：PASS**

| 项目 | 值 |
|---|---|
| 漏洞编号 | VULN-admin-auth-oracle |
| 目标软件 | Linksys MX6200 (Velop Pro 6E) 固件 1.0.14.216738 |
| 实验镜像 | mx6200:1.0.14.216738（sha256:30a8cc61a9ef8c879fb8c485297d091eb89bcb96972168651a8f730b4c173f86） |
| 严重性（CVSS 3.1） | 5.3（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`） |
| PoC | poc/VULN-admin-auth-oracle.py |
| 证据 | evidence/VULN-admin-auth-oracle.pcap（42 帧，sha256 f264c67c33f06cd46ef689c1bbd0d456e0894174967e116ea650f1b1babf573c） |
| 本次 nonce | RV-b6bc5dbff1abf1f8 |
| 复现日期 | 2026-12-19（UTC） |
| 验证方式 | repro-verify.sh 重跑 PoC 并校验 PCAP 含本次 nonce |

## 结论

`core/CheckAdminPassword3` 未要求认证（同组的 `core/CheckAdminPassword2` 要求认证），未授权调用会把口令送进 `device.checkAdminPassword2` 校验并返回 `ErrorInvalidAdminPassword` 及 `attemptsRemaining/delayTimeRemaining`。同样，`nodes/setup/VerifyRouterResetCode` 未认证返回 `ErrorInvalidResetCode` 及 `attemptsRemaining`。实测输入错误口令返回 `ErrorInvalidAdminPassword {'attemptsRemaining': 3, 'delayTimeRemaining': 30}`，输入错误重置码返回 `ErrorInvalidResetCode {'attemptsRemaining': 3}`；对照未授权 `core/CheckAdminPassword2` 返回 `_ErrorUnauthorized`。

## 根因

`JNAP/modules/core_server.lua:122-140,238-240` 同时注册了 `CheckAdminPassword`、`CheckAdminPassword2`、`CheckAdminPassword3`；`device.lua:413-465` 的 `checkAdminPassword2` 计失败次数、按 `ADMIN_AUTH_DELAY_SCHEDULE={5,30,60,300}` 加延迟，5 次失败后锁定（`is_admin_account_locked`），并返回包含 `attemptsRemaining`/`delayTimeRemaining` 的错误对象。`JNAP/modules/setup_server.lua:56,359` 的 `VerifyRouterResetCode` 走 `device.verifyRouterResetCode`，返回 `attemptsRemaining` 或 `lockoutExpirationTime`。这两个未认证入口让攻击者可以无凭据地试探（每次只受 5 次失败上限与延迟节流约束；重置码入口的失败计数与口令计数是分开的）。

## 前置条件

无需凭据；JNAP 明文 :80 或 TLS :443。

## 对照与触发

- 对照：未授权 `core/CheckAdminPassword2 {"adminPassword":"wrong-<nonce>"}` → `_ErrorUnauthorized`（该 action 被认证保护）。
- 触发 1：未授权 `core/CheckAdminPassword3 {"adminPassword":"wrong-<nonce>"}` → `ErrorInvalidAdminPassword`，`{'attemptsRemaining': 3, 'delayTimeRemaining': 30}`。
- 触发 2：未授权 `nodes/setup/VerifyRouterResetCode {"resetCode":"WRONG-<nonce>"}` → `ErrorInvalidResetCode`，`{'attemptsRemaining': 3}`。
- 旁证：未授权 `core/GetAdminPasswordAuthStatus` → `attemptsRemaining=4`（在本 PoC 运行前，见 `VULN-jnap-unauth-info`）。

## 影响

未授权方可在线校验猜测的管理员口令与路由器恢复码，并读取剩余尝试次数/延迟语义；每次 5 次失败的错误口令限制与 5/30/60/300 秒延迟（及之后的账号锁定）可显著拖慢在线爆破，但重置码验证入口与口令入口使用独立计数，且未认证即可枚举状态。C:L 反映「可读认证状态 + 有限度口令猜测」。

## 证据与绑定

- PCAP：`evidence/VULN-admin-auth-oracle.pcap`，sha256 `f264c67c33f06cd46ef689c1bbd0d456e0894174967e116ea650f1b1babf573c`，42 帧，抓包接口 `lo0`，BPF 过滤 `tcp port 56910 or tcp port 56911`。
- 抓包窗口（UTC）：2026-12-19T04:39:58Z → 2026-12-19T04:39:59Z。
- 本次 nonce：`RV-b6bc5dbff1abf1f8`。PoC 把 `REPRO_NONCE` 以 `X-Repro-Nonce` 请求头带进明文 HTTP 请求（HTTPS 端口上的请求被 TLS 加密，故 HTTPS PoC 另向明文 HTTP 端口发一次带 nonce 的 JNAP 请求作为绑定载体）；PCAP 原始字节中可检出该 nonce。
- 复跑命令（在同一实验网关上）：

```bash
REPRO_NONCE=RV-b6bc5dbff1abf1f8 python3 poc/VULN-admin-auth-oracle.py --target http://127.0.0.1:56910
```
- 校验命令：`repro-verify.sh poc/VULN-admin-auth-oracle.py --target http://127.0.0.1:56910 --cve VULN-admin-auth-oracle --pcap evidence/VULN-admin-auth-oracle.pcap --nonce RV-b6bc5dbff1abf1f8 --report REPORT-VULN-admin-auth-oracle.md --update-manifest`（本报告撰写时已执行）。

## PoC 实测输出

```text
target=http://127.0.0.1:56910 host=127.0.0.1 http=56910 nonce=RV-b6bc5dbff1abf1f8
[PASS] control: auth-protected core/CheckAdminPassword2 without credentials -> _ErrorUnauthorized: result=_ErrorUnauthorized
[PASS] unauth core/CheckAdminPassword3 evaluates a password and returns attempt counters: result=ErrorInvalidAdminPassword output={'attemptsRemaining': 3, 'delayTimeRemaining': 30}
[PASS] unauth VerifyRouterResetCode evaluates a reset code and returns attempt/lock info: result=ErrorInvalidResetCode output={'attemptsRemaining': 3}
REPRO_VERDICT: PASS unauthenticated core/CheckAdminPassword3 returned ErrorInvalidAdminPassword {'attemptsRemaining': 3, 'delayTimeRemaining': 30} and VerifyRouterResetCode returned ErrorInvalidResetCode {'attemptsRemaining': 3}; auth-protected CheckAdminPassword2 -> _ErrorUnauthorized
```

## 边界与未验证部分

- repro-verify 重跑（同一 nonce）时计数继续递减：`CheckAdminPassword3` → `ErrorInvalidAdminPassword {'attemptsRemaining': 2, 'delayTimeRemaining': 60}`；`VerifyRouterResetCode` → `ErrorInvalidResetCode {'attemptsRemaining': 2}`；与抓包那次运行（3/30 与 3）一致地表明该未认证计数/校验 oracle 可用。
- 未在本次尝试中打到 5 次失败以观察 `ErrorAdminAccountLocked` 与 `ErrorConsecutiveInvalidResetCodeEntered` 的实测响应；这些分支来自 `device.lua:423-426,677-685` 的静态代码，未动态验证。
- 未进行真实口令爆破（默认口令由 `VULN-default-admin-creds` 单独确认）；未测 5 次/延迟是否可绕过（如换源、重置计数）。
- 实验箱中口令锁定只影响 `checkAdminPassword2/3`，不影响 Basic 认证本身（见 `device.lua` 静态分析），因此锁定不构成对合法管理员的 DoS 的验证。

## 修复建议

- `core/CheckAdminPassword3` 应与 `CheckAdminPassword2` 一样要求管理员认证（或删除该未认证入口）。
- `VerifyRouterResetCode` 若需要本地未认证使用，应加来源限制（只允许 LAN/本地链路）、全局/按源限速，并避免向未认证方返回 `attemptsRemaining`。
- 口令、恢复码两类失败计数合并或分别限速，避免并行尝试绕过。
