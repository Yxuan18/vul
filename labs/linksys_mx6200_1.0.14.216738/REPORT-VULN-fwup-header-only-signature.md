# 固件更新“签名校验”退化为 256 字节 .LINKSYS. 头 + POSIX cksum：构造头即通过 verify_signature 进入刷写路径

**复现结果：PASS**

| 项目 | 值 |
|---|---|
| 漏洞编号 | VULN-fwup-header-only-signature |
| 目标软件 | Linksys MX6200 (Velop Pro 6E) 固件 1.0.14.216738 |
| 实验镜像 | mx6200:1.0.14.216738（sha256:30a8cc61a9ef8c879fb8c485297d091eb89bcb96972168651a8f730b4c173f86） |
| 严重性（CVSS 3.1） | 7.2（`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`，需管理员凭据）；结合 `VULN-default-admin-creds`（出厂默认 admin/admin）可无先验凭据直达，等价 PR:N → 9.8（`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`） |
| PoC | poc/VULN-fwup-header-only-signature.py |
| 证据 | evidence/VULN-fwup-header-only-signature.pcap（186 帧，sha256 f751b4cac474b65775b89548590d812ebd8bdccaa53c7da40534f13b7180afeb） |
| 本次 nonce | RV-125ee054acb4bd6e |
| 复现日期 | 2026-12-19（UTC） |
| 验证方式 | repro-verify.sh 重跑 PoC 并校验 PCAP 含本次 nonce |

## 结论

`/www/ui/cgi/jcgi.cgi` 的 `updatefirmware` 动作把上传文件交给 `/usr/sbin/update`，后者执行 `source /usr/sbin/fwcc verify_signature $FirmwareImage`。`fwcc` 的 `verify_signature()` 只有在 `/etc/fwcaps.sig` 存在时才走 GPG 验签（`verify_signature_gpg`）；本固件 rootfs（vendor 镜像原样）**没有** `/etc/fwcaps.sig`，因此走到 `verify_linksys_header()`：仅检查文件末尾 256 字节头里魔术串 `.LINKSYS.` 与头内 33-40 字节的 `img_cksum` 是否等于「去掉末尾 256 字节后的 POSIX cksum」。没有任何密码学真实性校验。

实测（经 `/jcgi/index.cgi/factory.cgi` 认证绕过 + multipart `X-JNAP-Authorization` 默认管理员 `admin:admin`）：
- 上传任意非固件字节（无 `.LINKSYS.` 头）→ 响应 `result=ErrorSignatureCheckFailed`；
- 上传带 `.LINKSYS.` 头但把 cksum 改错一位 → 仍 `ErrorSignatureCheckFailed`（证明唯一的“签名”检查就是魔术串 + cksum）；
- 上传带 `.LINKSYS.` 头且 POSIX cksum 正确的未签名镜像 → 越过 `verify_signature`，进入 `update` 的 `Update_eMMC` / `Update_NAND` 刷写分支，容器内无 mtd/mmcblk 设备，刷写步骤 `exit 1`，故响应为 `ErrorUpgradeFailed`（而非 `ErrorSignatureCheckFailed`）。

## 根因

`/usr/sbin/fwcc`：

```sh
verify_signature()
{
	if [ -f /etc/fwcaps.sig ]; then
		verify_signature_gpg  "$1"
	else
		verify_linksys_header "$1"
	fi
}
```

`verify_linksys_header()`（fwcc:18-81）只做：

```sh
magic_string="`cat $LINKSYS_HDR | cut -b 1-9`"
[ "$magic_string" != ".LINKSYS." ] && exit 2
img_cksum="`cat $LINKSYS_HDR | cut -b 33-40`"
crc1=`dd if="$1" bs="$IMAGE_LENTGH" count=1 | cksum | cut -d' ' -f1`
hex_cksum=`printf "%08X" "$crc1"`
[ "$img_cksum" != "$hex_cksum" ] && exit 2
```

而 `/etc/fwcaps.sig` 在本固件 rootfs 中不存在（`ls /etc/fwcaps*` 只有 `fwcaps.force`），所以生产构建的每次 `update` 都只做这个头部校验。`/usr/sbin/update` 通过 `source /usr/sbin/fwcc verify_signature $FirmwareImage` 继承其退出码（失败 `exit 2`），成功后才 `dd`/`nandwrite` 写内核与 rootfs 分区。

`firmware-update.lua`（luac 字节码，调用 `update <file>`）依据 `os.execute` 返回值区分：`rc/256 == 2` → `ErrorSignatureCheckFailed`；`rc/256 != 0` → `ErrorUpgradeFailed`；`rc == 0` → 继续 `switch_boot_image` 并 `setevent router_status FWUP_REBOOT`。因此响应结果可精确区分「被校验拒绝」与「已越过校验进入刷写」。

## 前置条件

- 目标 443/HTTP 端口可达；
- 管理员凭据（默认 `admin:admin` 即可；`isValidBasicAuth` 用 `sc:isvalidauth`，与 JNAP 默认口令同一套）。外层 lighttpd Basic 认证由 `/factory.cgi` 后缀绕过（`VULN-lt-auth-bypass`）；
- 固件镜像无 `/etc/fwcaps.sig`（本构建即如此）。

## 对照与触发

- 载体：明文 HTTP 端口 `core/GetDeviceInfo`（携带 nonce），200 OK。
- 对照 1：错误口令 `admin:wrong` 上传 → `ErrorUnauthorized`。
- 对照 2：任意非固件字节（无 `.LINKSYS.` 头）→ `ErrorSignatureCheckFailed`。
- 对照 3：`.LINKSYS.` 头但 cksum 错一位 → `ErrorSignatureCheckFailed`。
- 触发：`.LINKSYS.` 头 + 正确 POSIX cksum 的未签名镜像 → `ErrorUpgradeFailed`（已进入刷写步骤）。
- 服务存活：`GET /ui/local/static/favicon.ico` → 200。

## 影响

- 具备管理员凭据（默认口令 `admin:admin`）的攻击者可上传**未签名**的任意固件镜像，绕过所谓「签名校验」进入 flash 写入路径；真机上 `update` 会用 `dd`（eMMC）或 `nandwrite`（NAND）写入内核与 rootfs 分区，重启后即为攻击者的固件（持久化 root RCE）。
- 与 `VULN-lt-auth-bypass` + `VULN-default-admin-creds` 组合时，未认证攻击者可直接尝试刷写任意固件。
- 即使刷写的镜像不完整导致设备变砖，也可造成拒绝服务。

## 证据与绑定

- PCAP：`evidence/VULN-fwup-header-only-signature.pcap`，sha256 `f751b4cac474b65775b89548590d812ebd8bdccaa53c7da40534f13b7180afeb`，186 帧，抓包接口 `lo0`，BPF 过滤 `tcp port 56980 or tcp port 56981`。
- 抓包窗口（UTC）：2026-12-19T05:23:46Z → 2026-12-19T05:23:47Z。
- 本次 nonce：`RV-125ee054acb4bd6e`。PoC 把 `REPRO_NONCE` 以 `X-Repro-Nonce` 请求头带进明文 HTTP 请求（HTTPS 端口上的请求被 TLS 加密，故另向明文 HTTP 端口发一次带 nonce 的 JNAP 请求作为绑定载体）；PCAP 原始字节中可检出该 nonce。
- 复跑命令（在同一实验网关上）：

```bash
REPRO_NONCE=RV-125ee054acb4bd6e python3 poc/VULN-fwup-header-only-signature.py --target https://127.0.0.1:56981
```
- 校验命令：`repro-verify.sh poc/VULN-fwup-header-only-signature.py --target https://127.0.0.1:56981 --cve VULN-fwup-header-only-signature --pcap evidence/VULN-fwup-header-only-signature.pcap --nonce RV-125ee054acb4bd6e --report REPORT-VULN-fwup-header-only-signature.md --update-manifest`（本报告撰写时已执行）。

## PoC 实测输出

```text
target=https://127.0.0.1:56981 host=127.0.0.1 https=56981 http=56980 nonce=RV-125ee054acb4bd6e
[PASS] HTTP nonce carrier: core/GetDeviceInfo over plain HTTP: HTTP 200 result=OK
[PASS] control: wrong credential -> ErrorUnauthorized: HTTP 200 result=ErrorUnauthorized
[PASS] control: upload without .LINKSYS. header -> ErrorSignatureCheckFailed: HTTP 200 result=ErrorSignatureCheckFailed
[PASS] control: .LINKSYS. header with wrong cksum -> ErrorSignatureCheckFailed: HTTP 200 result=ErrorSignatureCheckFailed
[PASS] trigger: unsigned image with forged .LINKSYS. header passed verify_signature (ErrorUpgradeFailed = entered flashing step, not ErrorSignatureCheckFailed): HTTP 200 result=ErrorUpgradeFailed
[PASS] server alive: /ui/local/static/favicon.ico -> 200: HTTP 200
REPRO_VERDICT: PASS jcgi updatefirmware (admin:admin via /factory.cgi bypass) 把 upload 交给 update；无 .LINKSYS. 头或 cksum 错 -> ErrorSignatureCheckFailed，带 .LINKSYS. 头且 POSIX cksum 正确的未签名镜像 -> ErrorUpgradeFailed（已越过 verify_signature 进入 dd/nandwrite 刷写步骤；/etc/fwcaps.sig 不存在故只走头部校验）
```

## 边界与未验证部分

- 容器内没有 `/proc/mtd`、`/proc/boot_info/*` 与 `mmcblk` 设备，`update` 在刷写步骤 `exit 1`，因此**未动态验证**实际写分区与重启后生效；动态验证到的是「未签名镜像越过了 `verify_signature`（响应从 `ErrorSignatureCheckFailed` 变为 `ErrorUpgradeFailed`，即进入刷写分支）」。
- 未在真实硬件上用完整固件镜像验证刷写后设备可启动；攻击者需自行构造与设备分区布局匹配的镜像（本 PoC 只证明校验被绕过）。
- 走的是 `jcgi` 的 `updatefirmware` 上传路径；`service_autofwup.sh` 自动升级路径与 `/usr/sbin/check` 也调用同一 `fwcc`，未逐一动态验证。
- 容器中 `/etc/product.type=production`，`/etc/fwcaps.sig` 不存在（vendor rootfs 原样）；即真机行为依赖出厂镜像同样不含该文件。

## 修复建议

- 出厂构建应随镜像提供 `/etc/fwcaps.sig`，并在 `update`/`fwcc` 中强制走 GPG（或等价密码学）验签；生产模式禁止 `verify_linksys_header` 作为回退。
- 校验逻辑应把「校验头」与「镜像数据完整性/真实性」分离：cksum 仅用于传输完整性，不能当作签名。
- 未通过验签的镜像不得进入 `dd`/`nandwrite` 分支，也不得给出可区分「已越过校验」的细粒度错误码。
- 同时修复 `VULN-lt-auth-bypass`、`VULN-default-admin-creds`，并对固件更新要求重新输入管理员口令等二次认证。
