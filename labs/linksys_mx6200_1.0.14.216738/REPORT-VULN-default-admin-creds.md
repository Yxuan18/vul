# 出厂默认管理员口令 admin/admin 生效且未强制修改，JNAP 管理面认证可被直接通过

**复现结果：PASS**

| 项目 | 值 |
|---|---|
| 漏洞编号 | VULN-default-admin-creds |
| 目标软件 | Linksys MX6200 (Velop Pro 6E) 固件 1.0.14.216738 |
| 实验镜像 | mx6200:1.0.14.216738（sha256:30a8cc61a9ef8c879fb8c485297d091eb89bcb96972168651a8f730b4c173f86） |
| 严重性（CVSS 3.1） | 9.8（`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`） |
| PoC | poc/VULN-default-admin-creds.py |
| 证据 | evidence/VULN-default-admin-creds.pcap（56 帧，sha256 4d423d2c110fd0c335e7d49c46af48302bc7c81a8c66828c260497d344408677） |
| 本次 nonce | RV-86c26539e49117dd |
| 复现日期 | 2026-12-19（UTC） |
| 验证方式 | repro-verify.sh 重跑 PoC 并校验 PCAP 含本次 nonce |

## 结论

固件 `etc/system_defaults:998-1001` 出厂设置 `http_admin_user=admin`、`http_admin_password=$5$jLtbrs217qUHX1kp$/W7WTVvXNiAigOkvPwKV26EjVq3qIqrnU0NmtAorEnA`（即加盐 MD5 的 `admin`）、`http_admin_is_default=1`。实测 `admin:admin` 可直接通过 JNAP 认证（`nodes/setup/GetSimpleWiFiSettings` 返回 OK 及 3 个射频设置），而无凭据/错误口令均返回 `_ErrorUnauthorized`；未认证的 `nodes/setup/IsAdminPasswordSetByUser` 返回 `false`（设备仍在使用默认口令）。

## 根因

`etc/system_defaults:998-1001` 定义了默认管理员账号；入口 `entry.sh` 用 syscfg 的 `http_admin_user`/`http_admin_password` 生成 `/tmp/.htpasswd`，lighttpd 与 JNAP 都接受这组凭据。

```text
$http_admin_user=admin
$http_admin_password=$5$jLtbrs217qUHX1kp$/W7WTVvXNiAigOkvPwKV26EjVq3qIqrnU0NmtAorEnA
$http_admin_is_default=1
```

`openssl passwd -5 -salt jLtbrs217qUHX1kp admin` 与上述哈希一致。设备没有在首次访问 JNAP 之前强制改密；`IsAdminPasswordSetByUser` 的返回值正是 `http_admin_is_default` 的状态。

## 前置条件

出厂状态（未配置、未改密）的设备；默认 `admin:admin`。

## 对照与触发

- 对照 1：无凭据 `POST /JNAP/ nodes/setup/GetSimpleWiFiSettings` → `_ErrorUnauthorized`。
- 对照 2：错误口令 `admin:wrong` → `_ErrorUnauthorized`。
- 触发：`admin:admin` 调 `nodes/setup/GetSimpleWiFiSettings` → HTTP 200，`result=OK`，返回 WiFi 配置（3 个 band）。
- 旁证：未认证 `nodes/setup/IsAdminPasswordSetByUser` → `isAdminPasswordSetByUser=false`。

## 影响

任何能访问设备 LAN/WAN 管理口的未授权方都可以用 `admin:admin` 直接获得完整管理员权限：读取无线口令、修改配置、触发 `VULN-bt-*` 的 root 命令注入（4 条 BT RCE 的前置认证即由此绕过）、修改管理员口令把合法所有者锁在外面、篡改固件/配置。属于远程无交互的完全接管路径。

## 证据与绑定

- PCAP：`evidence/VULN-default-admin-creds.pcap`，sha256 `4d423d2c110fd0c335e7d49c46af48302bc7c81a8c66828c260497d344408677`，56 帧，抓包接口 `lo0`，BPF 过滤 `tcp port 56910 or tcp port 56911`。
- 抓包窗口（UTC）：2026-12-19T04:39:51Z → 2026-12-19T04:39:52Z。
- 本次 nonce：`RV-86c26539e49117dd`。PoC 把 `REPRO_NONCE` 以 `X-Repro-Nonce` 请求头带进明文 HTTP 请求（HTTPS 端口上的请求被 TLS 加密，故 HTTPS PoC 另向明文 HTTP 端口发一次带 nonce 的 JNAP 请求作为绑定载体）；PCAP 原始字节中可检出该 nonce。
- 复跑命令（在同一实验网关上）：

```bash
REPRO_NONCE=RV-86c26539e49117dd python3 poc/VULN-default-admin-creds.py --target http://127.0.0.1:56910
```
- 校验命令：`repro-verify.sh poc/VULN-default-admin-creds.py --target http://127.0.0.1:56910 --cve VULN-default-admin-creds --pcap evidence/VULN-default-admin-creds.pcap --nonce RV-86c26539e49117dd --report REPORT-VULN-default-admin-creds.md --update-manifest`（本报告撰写时已执行）。

## PoC 实测输出

```text
target=http://127.0.0.1:56910 host=127.0.0.1 http=56910 nonce=RV-86c26539e49117dd
[PASS] control: no credentials -> _ErrorUnauthorized: result=_ErrorUnauthorized
[PASS] control: wrong password -> _ErrorUnauthorized: result=_ErrorUnauthorized
[PASS] trigger: default credential admin/admin -> OK with settings: result=OK bands=3
[PASS] unauthenticated IsAdminPasswordSetByUser reports false (default password in use): isAdminPasswordSetByUser=False
REPRO_VERDICT: PASS JNAP accepted shipped default credential admin/admin (GetSimpleWiFiSettings OK) while no/wrong credentials returned _ErrorUnauthorized; IsAdminPasswordSetByUser=false
```

## 边界与未验证部分

- 实验箱为出厂状态（syscfg 来自 `system_defaults`），未验证真实零售设备首次上电是否存在强制设密向导或随机化流程；在厂商 rootfs 静态层面未发现改密强制。
- 未在真实硬件上验证开机后 `/tmp/.htpasswd` 是否被改写。

## 修复建议

- 每台设备生成唯一随机初始口令（印在设备标签）或强制首次登录改密后再开放 JNAP。
- 不要在固件中把 `admin` 的哈希当默认值；`http_admin_is_default=1` 时应限制管理面（仅本地 onboarding 动作）直到用户设密。
- 结合修复 `VULN-bt-*` 注入，避免默认口令直接叠加 root RCE。
