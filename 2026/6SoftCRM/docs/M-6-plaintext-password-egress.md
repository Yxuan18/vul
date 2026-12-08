# M-6 移动端登录把明文口令外发到厂商服务器

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.9 — `AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`) |
| **漏洞类型** | CWE-319 明文传输敏感信息 / CWE-522 凭据保护不足 |
| **前置条件** | 无（用户正常使用移动端登录即触发） |
| **影响** | 用户明文口令被 POST 到第三方域名；口令可被日志、代理、中间人留存 |
| **位置** | `src/www.Controllers/WeiXin.cs:121` |
| **PCAP** | `pcap/M6-plaintext-password-egress.pcapng`（1.6 KB） |
| **执行日志** | `pcap/M6-plaintext-password-egress.log` |
| **重放脚本** | `probe_M6.sh` |
| **状态** | 代码确认 + 请求体已在 PCAP 中捕获 |

---

## 1. 漏洞代码

`WeiXin.cs:121`，`Cate=Login / Cate=M`（手机端）/ `Cate=P`（平板端）分支：

```csharp
await sc.PostRequestData(
    "https://ms.hrtl.com.cn/App?Cate=SetUserPass",
    "HRTL_DeviceID=" + HRTL_DeviceID
  + "&OS=" + OS
  + "&CRM_U=" + UserName
  + "&CRM_P=" + PassWord          // ← 明文口令
  + "&SystemID=" + text11);
```

`PassWord` 直接来自登录请求体（`WeiXin.cs:63`），**未经任何哈希**；`UserName` 同样明文。该调用发生在 `h_Staff.Login()` 校验成功之后、建立本地会话之前 —— 也就是说**每一次正常的移动端登录，都会把用户口令原文发到厂商服务器**。

`PostRequestData`（`StrClass.cs:423`）做的是 `Uri.EscapeDataString` 后以 `application/x-www-form-urlencoded` POST —— 只是编码，不是加密。

## 2. 证据

代码行（执行日志中直接引用）：

```
await sc.PostRequestData("https://ms.hrtl.com.cn/App?Cate=SetUserPass",
    "HRTL_DeviceID=" + HRTL_DeviceID + "&OS=" + OS + "&CRM_U=" + UserName + "&CRM_P=" + PassWord + ...
```

PCAP 中该登录请求体的解码结果：

```
Cate,Data   Login,{"UserName":"mobuser","PassWord":"SecretPw!2026","Cate":"M","HRTL_DeviceID":"MOBDEV01","OS":"Android"}
```

即：用户口令明文进入应用 → 应用再用明文转发给 `ms.hrtl.com.cn`。

执行日志同时记录了一个副作用：

```
   http=000 time=22.011107s
```

本机无外网时该外发请求**挂起 22 秒直至超时**，说明这次外呼是同步阻塞的（与 H-4 同一根因）。

## 3. 危害

- **口令从单点泄露变成多点留存**：厂商服务器、其访问日志、任何中间代理、任何能看到该 HTTPS 请求的环节都持有用户口令原文；
- 用户常在多处复用口令，一旦厂商侧或其日志被入侵，影响外溢；
- 本项目全站 HTTP（见 M-9），攻击者甚至不需要破解 TLS 就能在链路上直接看到本地这段明文；
- 属于**违反密码学最佳实践**的设计缺陷：服务端已有口令哈希（`Md5Str`），完全没有必要外发原文。

## 4. 修复

1. **删除该外发调用**。若厂商侧"设备绑定"确实需要凭据，应改为：
   - 本地生成一次性绑定令牌（`HRTL_DeviceID` + 服务端签名），只上报令牌，不上报口令；
   - 或上报口令的**派生值**（如 `HMAC(server_secret, userName)`），且该值不可逆；
2. 若为历史兼容必须保留，至少改为 `PassWordHash` 字段并立即在厂商侧废弃明文入口；
3. 全站强制 HTTPS（`UseHttpsRedirection` + HSTS），并在 `HttpClient` 侧固定证书/校验证书链；
4. 审计 `StrClass.PostRequestData` 的全部 17 个调用点，确认没有其他外发敏感字段（本次已逐个检查：仅 `WeiXin.cs:121` 携带口令原文）。
