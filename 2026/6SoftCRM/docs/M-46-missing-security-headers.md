# M-46 无任何安全响应头（CSP / X-Frame-Options / nosniff / HSTS），且 `Down.aspx` 的 `Content-Type` 与内容不符

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`) |
| **漏洞类型** | CWE-693 防护机制失效 / CWE-1021 点击劫持 / CWE-430 MIME 混淆 |
| **前置条件** | 点击劫持无需前置；nosniff 缺失需配合"能写入 HTML 内容"（C-4/C-7 已提供） |
| **影响** | 无 CSP 缓解层；可被 iframe 嵌套做点击劫持；`text/csv` 返回 HTML 内容可被嗅探执行 |
| **位置** | `src/Program.cs`（中间件管线，无任何安全头）；`Url.cs:142-153`（`Down.aspx` 的固定 `text/csv`） |
| **PCAP** | `pcap/M46-missing-security-headers.pcapng`（5.9 KB） |
| **执行日志** | `pcap/M46-missing-security-headers.log` |
| **重放脚本** | `probe_M46.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 现状：七个常见安全头，全部缺失

```
   [缺] Content-Security-Policy
   [缺] X-Frame-Options
   [缺] X-Content-Type-Options
   [缺] Strict-Transport-Security
   [缺] Referrer-Policy
   [缺] Permissions-Policy
   [缺] X-XSS-Protection
```

`Program.cs` 里 `UseHsts` / `Content-Security-Policy` / `UseCors` / `AddAntiforgery` 出现次数均为 **0**。

完整响应头只有：

```
HTTP/1.1 200 OK
Content-Length: 533
Accept-Ranges: bytes
Content-Type: text/html
Date: ...
Etag: ...
Keep-Alive: timeout=4
Last-Modified: ...
Server: Kestrel          ← 还泄露了服务器类型
```

## 2. 三个具体危害

### 2.1 缺 `X-Frame-Options` / `frame-ancestors` → 点击劫持

任何站点都可以这样嵌套本系统：

```html
<iframe src="http://127.0.0.1:8088/Index.html" style="opacity:0.01;position:absolute;top:0;left:0;width:100%;height:100%"></iframe>
<button>点击领取奖品</button>
```

用户以为自己点的是"领取奖品"，实际点到了 iframe 里的按钮。由于所有敏感操作都是**单次 POST 且无二次确认**（如 `Staff/Stop`、`Client/Transfer`、`System_Product/Delete`），一次误点即可造成实际破坏。

**触发条件最低**：只需用户访问攻击者页面，不需要任何其他前置漏洞。

### 2.2 缺 `X-Content-Type-Options: nosniff` → `Down.aspx` 的 MIME 混淆

`Down.aspx?Cate=Xls_In_csv` 把**任意文件**以固定 `text/csv` 返回（`Url.cs:151`）：

```csharp
byte[] fileContents2 = System.IO.File.ReadAllBytes(path2);
return File(fileContents2, "text/csv", text5);       // ← 硬编码 Content-Type
```

实测：

```
Content-Disposition: attachment; filename="../../Config/Systeming.config"
Content-Type: text/csv                                        ← 声明是 CSV
（实际内容：XML）
```

没有 `nosniff` 时，部分浏览器会对 `Content-Disposition: attachment` 以外的场景做 MIME 嗅探。结合 **C-4/C-7**（可向 `wwwroot` 写入任意 HTML），攻击者可以：

1. 上传/写入 `payload.html`（内容为 `<script>...</script>`）；
2. 通过 `Down.aspx?Cate=Xls_In_csv&url=payload.html` 拿到它，`Content-Type: text/csv`；
3. 若浏览器嗅探为 HTML，脚本在同源下执行 → 读取 `document.cookie`（无 `HttpOnly`，见 M-45）→ 会话接管。

**这是 C-8 从"任意文件读取"升级为"同源 XSS"的那一环。**

### 2.3 缺 CSP → 无任何纵深防御

本报告已确认存在多个"可写入同源内容"的入口（C-4 未授权上传、C-7 任意文件写）。在正常的安全设计里，CSP 是最后一层兜底：

```http
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'
```

即使攻击者成功注入 HTML，`script-src 'self'` 仍能限制外连。当前该层完全缺失。

## 3. 为什么这条容易被低估

- 安全响应头通常被当作"最佳实践"而非"漏洞"，在很多评分体系里分值很低；
- 本系统的实际风险来自**已有其他漏洞**（C-4/C-7 提供了同源写入能力），单独看这条像是"加固建议"；
- 但它有一个**独立成立**的危害：**点击劫持**。这一条不需要任何其他漏洞，只需要用户访问攻击者页面。

所以本条的定级依据是"点击劫持可独立成立" + "作为 C-4/C-7/M-45 链路的必要环节"。

## 4. 缺 `Permissions-Policy` 与 `Referrer-Policy` 的次要影响

- `Referrer-Policy` 缺失：浏览器按默认策略发送 `Referer`。本系统的 URL 中含敏感参数（如 `Down.aspx?url=<文件路径>`、`HRTL_M/Login.aspx?HRTL_DeviceID=<设备ID>`），这些会通过 `Referer` 泄露给第三方资源；
- `Permissions-Policy` 缺失：无法禁用摄像头/麦克风/地理位置 API。考虑到本系统有 `Office_GPSSign`（考勤定位）功能，应显式声明 `geolocation=(self)`。

## 5. 修复

在 `Program.cs` 的中间件管线里统一添加：

```csharp
app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Frame-Options"]            = "DENY";
    h["X-Content-Type-Options"]     = "nosniff";
    h["Referrer-Policy"]            = "no-referrer";
    h["Permissions-Policy"]         = "geolocation=(self), camera=(), microphone=()";
    h["Content-Security-Policy"]    =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
        "img-src 'self' data: blob:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'";
    if (ctx.Request.IsHttps)
        h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    h.Remove("Server");                       // 顺手去掉服务器指纹
    await next();
});
```

同时修正 `Down.aspx` 的 `Content-Type`：

```csharp
// 不要硬编码 text/csv，按实际扩展名映射，未知扩展名一律 octet-stream
string mime = Path.GetExtension(path2).ToLower() switch
{
    ".csv"  => "text/csv",
    ".xls"  => "application/vnd.ms-excel",
    ".xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    _       => "application/octet-stream"
};
return File(fileContents2, mime, text5);
```

要点：

1. **`nosniff` 必须与 `Content-Type` 正确性配套**——只加 `nosniff` 而 `Content-Type` 仍是 `text/csv`，会导致合法下载被浏览器拒绝渲染（这是正确的安全行为，但要同步修 MIME 类型）；
2. `frame-ancestors 'none'` 与 `X-Frame-Options: DENY` 应同时给（前者是现代标准，后者兼容旧浏览器）；
3. 本项目前端是 Vue SPA，CSP 落地前需确认没有内联脚本（实测 `Index.html` 只用外链 bundle，符合要求）；
4. **`Server: Kestrel` 应移除**——它确认了技术栈，便于攻击者精确选择载荷。

## 6. 与已有条目的关系

| 条目 | 本条的缓解作用（若修复） |
|---|---|
| C-4 / C-7 | `CSP script-src 'self'` 可限制注入脚本的外连；`nosniff` 阻止 MIME 嗅探执行 |
| C-8 | 配合 `nosniff` + 正确 MIME，任意文件读取无法升级为同源 XSS |
| M-45 | CSP 是一道额外屏障，与 `HttpOnly` 互补 |
| 各类 CSRF 类操作 | CSP 不防 CSRF，但 `Referrer-Policy`/`SameSite` 可辅助 |

**本条的修复成本极低（约 15 行中间件），但对已有漏洞链的阻断效果显著**——这是全报告中"性价比"最高的一处加固。
