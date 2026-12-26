# JNAP ui/SetRemoteSetting 无认证要求：未授权可双向翻转设备远程 UI 开关

**复现结果：PASS**

| 项目 | 值 |
|---|---|
| 漏洞编号 | VULN-ui-setremotesetting-noauth |
| 目标软件 | Linksys MX6200 (Velop Pro 6E) 固件 1.0.14.216738 |
| 实验镜像 | mx6200:1.0.14.216738（sha256:30a8cc61a9ef8c879fb8c485297d091eb89bcb96972168651a8f730b4c173f86） |
| 严重性（CVSS 3.1） | 5.3（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N`） |
| PoC | poc/VULN-ui-setremotesetting-noauth.py |
| 证据 | evidence/VULN-ui-setremotesetting-noauth.pcap（70 帧，sha256 22ca9e6623135edcee4d83eda27f5bd15922be627c3456239a6a107766781829） |
| 本次 nonce | RV-785e507d27655ec4 |
| 复现日期 | 2026-12-19（UTC） |
| 验证方式 | repro-verify.sh 重跑 PoC 并校验 PCAP 含本次 nonce |

## 结论

`JNAP/modules/ui_server.lua` 的 action 表把 `ui/SetRemoteSetting` 与 `ui/GetRemoteSetting` 放在同一未鉴权模块里，未标注认证需求。未授权请求 `ui/SetRemoteSetting {"isEnabled":false}` 与 `{"isEnabled":true}` 均返回 OK，`ui/GetRemoteSetting` 读回 `isEnabled` 随之翻转；对照 `nodes/setup/GetSimpleWiFiSettings` 未授权仍返回 `_ErrorUnauthorized`。

## 根因

`JNAP/modules/ui_server.lua:10-44`：

```lua
local function SetRemoteSetting(ctx, input)
    local device = require('device')
    local sc = ctx:sysctx()
    local error = device.setRemoteUIEnabled(sc, input.isEnabled)
    return error or 'OK'
end
...
return require('libhdklua').loadmodule('jnap_ui'), {
    ['http://linksys.com/jnap/ui/GetRemoteSetting'] = GetRemoteSetting,
    ['http://linksys.com/jnap/ui/SetRemoteSetting'] = SetRemoteSetting,
    ...
}
```

该模块 actions 无认证要求（同一模块的 `ui/GetRemoteSetting` 亦未鉴权，见 `VULN-jnap-unauth-info`）。`device.setRemoteUIEnabled` 写 syscfg `ui::remote_disabled`；`etc/init.d/service_httpd/lighttpd-rainier-conf.lua` 用 `sc:getboolean('ui::remote_disabled', false)` 决定是否启用 `url.rewrite ^/ui(/.*)?$ => /ui/remote$1` 并把 `/ui/remote` 代理到云端 stunnel（`ui::remote_host` 443 / 127.0.0.1:8081）。

## 前置条件

无需凭据；JNAP 明文 :80 或 TLS :443 均可。

## 对照与触发

- 对照：未授权 `nodes/setup/GetSimpleWiFiSettings` → `_ErrorUnauthorized`。
- 触发 1：未授权 `ui/SetRemoteSetting {"isEnabled": false}` → `result=OK`。
- 读回 1：未授权 `ui/GetRemoteSetting` → `isEnabled=false`。
- 触发 2：未授权 `ui/SetRemoteSetting {"isEnabled": true}` → `result=OK`。
- 读回 2：未授权 `ui/GetRemoteSetting` → `isEnabled=true`。

## 影响

未授权攻击者可翻转设备远程访问开关（持久化到 syscfg），改变 `/ui` 的重写/代理行为；该设置通常受管理员控制。同类的 EA8100 漏洞 CVE-2026-127275 被评 10.0（S:C），但本固件上我们只能验证持久化开关状态，未能在实验箱内验证云代理链（缺少 cloud/stunnel、8082 端口未运行）——因此按已验证的影响面评为 5.3（I:L）。

## 证据与绑定

- PCAP：`evidence/VULN-ui-setremotesetting-noauth.pcap`，sha256 `22ca9e6623135edcee4d83eda27f5bd15922be627c3456239a6a107766781829`，70 帧，抓包接口 `lo0`，BPF 过滤 `tcp port 56910 or tcp port 56911`。
- 抓包窗口（UTC）：2026-12-19T04:39:53Z → 2026-12-19T04:39:54Z。
- 本次 nonce：`RV-785e507d27655ec4`。PoC 把 `REPRO_NONCE` 以 `X-Repro-Nonce` 请求头带进明文 HTTP 请求（HTTPS 端口上的请求被 TLS 加密，故 HTTPS PoC 另向明文 HTTP 端口发一次带 nonce 的 JNAP 请求作为绑定载体）；PCAP 原始字节中可检出该 nonce。
- 复跑命令（在同一实验网关上）：

```bash
REPRO_NONCE=RV-785e507d27655ec4 python3 poc/VULN-ui-setremotesetting-noauth.py --target http://127.0.0.1:56910
```
- 校验命令：`repro-verify.sh poc/VULN-ui-setremotesetting-noauth.py --target http://127.0.0.1:56910 --cve VULN-ui-setremotesetting-noauth --pcap evidence/VULN-ui-setremotesetting-noauth.pcap --nonce RV-785e507d27655ec4 --report REPORT-VULN-ui-setremotesetting-noauth.md --update-manifest`（本报告撰写时已执行）。

## PoC 实测输出

```text
target=http://127.0.0.1:56910 host=127.0.0.1 http=56910 nonce=RV-785e507d27655ec4
[PASS] control: auth-required GetSimpleWiFiSettings without credentials -> _ErrorUnauthorized: result=_ErrorUnauthorized
[PASS] trigger 1: unauth ui/SetRemoteSetting isEnabled=false -> OK: result=OK
[PASS] read 1: unauth ui/GetRemoteSetting -> isEnabled=false: isEnabled=False
[PASS] trigger 2: unauth ui/SetRemoteSetting isEnabled=true -> OK: result=OK
[PASS] read 2: unauth ui/GetRemoteSetting -> isEnabled=true: isEnabled=True
REPRO_VERDICT: PASS unauthenticated ui/SetRemoteSetting toggled the remote-UI switch both ways: isEnabled=false then true read back from ui/GetRemoteSetting; auth-required GetSimpleWiFiSettings stayed _ErrorUnauthorized
```

## 边界与未验证部分

- 只验证了 syscfg 持久化状态与 JNAP 读回；未验证 lighttpd 重写/代理到云端的实际效果（实验容器未运行 stunnel/cloud 服务，无法端到端验证 `/ui` 重写后行为或云侧影响）。
- 未验证真实设备上该开关对远程访问的实际后果。

## 修复建议

- 把 `ui/SetRemoteSetting` 标为需要管理员认证（与其它配置类 action 一致），并对其输入做合法性校验。
- 远程 UI 开关的变更应记录审计日志并通知所有者。
