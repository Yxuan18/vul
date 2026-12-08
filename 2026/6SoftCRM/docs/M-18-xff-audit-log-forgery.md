# M-18 审计日志的来源 IP 完全取自客户端可伪造的头 → 日志可被栽赃

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`) |
| **漏洞类型** | CWE-290 认证绕过（来源伪造） / CWE-348 使用不可信来源 |
| **前置条件** | 任意已登录账号 |
| **影响** | `HR_System_Log.IP` 可写成任意值，审计追溯链被切断，还可把操作栽赃给别的 IP |
| **位置** | `src_HRTL_Public/HRTL_Public/StrClass.cs:460-484`（`GetIP()`）<br>使用：`System_Log.cs:89`（`Add`）、`:106`（`Set_Insert`） |
| **PCAP** | `pcap/M18-xff-audit-log-forgery.pcapng`（4.5 KB） |
| **执行日志** | `pcap/M18-xff-audit-log-forgery.log` |
| **重放脚本** | `probe_M18.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`StrClass.cs:460`：

```csharp
public string GetIP()
{
    string text = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
    if (!string.IsNullOrEmpty(text))
    {
        return text.Split(',')[0].Trim();      // ← 直接采信，无任何校验
    }
    string text2 = httpContext.Request.Headers["X-Real-IP"].FirstOrDefault();
    if (!string.IsNullOrEmpty(text2))
    {
        return text2.Trim();                   // ← 同样直接采信
    }
    return httpContext.Connection.RemoteIpAddress?.ToString() ?? "0.0.0.2";
}
```

问题在于**优先级顺序反了**：只有当客户端**没有**伪造头时才读真实连接地址。而 `Program.cs` 里**没有任何 `ForwardedHeaders` 中间件**来清洗/校验这两个头 —— 应用根本没部署在反向代理后面。

## 2. 实测

```
① 不带伪造头
   POST FormName=Client&Command=Delete  Data={"ClientID":"X1"}
   → 日志 IP = 127.0.0.1        （真实）

② X-Forwarded-For: 203.0.113.77
   POST FormName=Client&Command=Delete  Data={"ClientID":"X2"}
   → 日志 IP = 203.0.113.77     （完全由客户端指定）

③ X-Real-IP: 198.51.100.42
   POST FormName=Client&Command=Delete  Data={"ClientID":"X3"}
   → 日志 IP = 198.51.100.42    （同样由客户端指定）
```

三次操作的**真实来源都是 `127.0.0.1`**，但审计日志里出现了三个完全不同的 IP。

## 3. 危害

- **栽赃**：把"删除客户【重要合同】"记录到竞争对手或某个无关 IP 上，把调查引向错误方向；
- **规避**：每次请求换一个 XFF 值，日志里就出现成百上千个"不同来源"，无法用 IP 聚合做异常检测；
- **伪造内网来源**：写成 `10.0.0.5` 可冒充内网管理机，配合 M-13（日志全员可读）可向同事散布"是某台内网机器干的"；
- **使其它检测规则失效**：任何基于"同一 IP 短时间内大量删除"的告警都会被绕过；
- 与 **H-12**（日志存明文口令）+ **M-13**（日志全员可读）组成一组：写进去的内容可疑、能读到的人不受限、来源还不可信 —— 这套审计日志**在取证上基本没有价值**。

## 4. 为什么容易漏

- `GetIP()` 的名字让人以为"它负责拿到 IP"，不会去想"它取的是不是真 IP"；
- 代码里同时读了 `X-Forwarded-For` **和** `X-Real-IP`，看起来"考虑得很周全"，实际是两条伪造路径；
- 只有在部署了反向代理时这两个头才有意义 —— 本项目 `Program.cs` 无 `UseForwardedHeaders()`，直接公网暴露，两个头都纯属客户端可控输入。

## 5. 修复

```csharp
// Program.cs：只有确实在可信代理后面时才启用，并显式限定代理网段
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    o.KnownProxies.Clear();
    o.KnownNetworks.Clear();
    o.KnownNetworks.Add(new IPNetwork(IPAddress.Parse("10.0.0.0"), 8));  // 只信内网代理
});
app.UseForwardedHeaders();   // 必须放在最前面
```

```csharp
// 或更简单：不部署在代理后时，彻底忽略这两个头
public string GetIP()
    => httpContext?.Connection.RemoteIpAddress?.ToString() ?? "0.0.0.0";
```

要点：

1. **默认不信任任何转发头**；启用时必须配置 `KnownProxies`/`KnownNetworks`，否则等于把 IP 交给客户端；
2. `X-Forwarded-For` 是逗号分隔列表，正确做法是**从右往左**跳可信代理取第一个不可信地址，而不是 `Split(',')[0]`（取最左 = 取攻击者写的那个）；
3. 审计日志应同时记录**连接地址**和**声明地址**，两者不一致时打标记；
4. 本项与 L-6（首轮报告"日志不记录来源 IP"）合并看待：一条记不可信 IP，另一条根本不记，都不是可用的审计。

## 6. 顺带说明：CRLF 注入被 HTTP 层拦截

我尝试在 XFF 里带换行（`X-Forwarded-For: 1.2.3.4\r\nadmin-took-over`）以伪造整行日志，**该请求被 HTTP 解析层直接拒绝**（未产生日志），因此**日志行注入不成立**。这一点单独记录，避免后续重复尝试。
