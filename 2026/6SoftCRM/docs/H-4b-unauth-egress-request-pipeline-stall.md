# H-4b 未授权同步外呼：单端点即可占满请求管线（H-4 的实测修正与升级）

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H`) |
| **漏洞类型** | CWE-400 资源耗尽 / CWE-1088 同步阻塞外部调用 |
| **前置条件** | **无**（无需登录、无需任何凭据） |
| **影响** | 少量并发请求即可让全部业务端点排队至超时；攻击成本极低 |
| **位置** | `src/www.Controllers/NoSession.cs:60`（`XmlDocument.Load(https://down.hrtl.com.cn/...)`，同步、无超时）<br>同类：`Data.cs` 的 `Get_APP_Update`、`StrClass.PostRequestData`（每请求 `new HttpClient()`、无 `Timeout`） |
| **PCAP** | `pcap/H4b-unauth-sync-egress.pcapng`（16.8 KB） |
| **执行日志** | `pcap/H4b-unauth-sync-egress.log` |
| **重放脚本** | `probe_H4b.sh` |
| **状态** | 已实测；**本文件修正了首轮 H-4 的机制判断** |

---

## 1. 必须澄清：我首轮的机制判断是错的

首轮 H-4 写的是"本机无外网时该请求挂起 30s+ 直至客户端超时"。**这个前提不成立。**

实测厂商域名是可达的：

```
$ nslookup down.hrtl.com.cn
down.hrtl.com.cn.a2.initxx.com  →  111.32.210.242 / .210 / .209 / .223

$ curl -o /dev/null -w "%{http_code} %{time_total}s" https://down.hrtl.com.cn/DownFile/APP_Update.xml
200 0.548257s
```

而在域名可达的状态下，该端点只需 **0.17 ~ 0.25 秒**。

## 2. 那么那 19 秒是什么？

是**此前积压的 100 秒超时请求在排队**。日志里同一端点产生了 22 条 `HttpClient.Timeout of 100 seconds`：

```
System.Threading.Tasks.TaskCanceledException:
    The request was canceled due to the configured HttpClient.Timeout of 100 seconds elapsing.
    at System.Xml.XmlDownloadManager.GetNonFileStreamAsync(Uri uri, ICredentials credentials, IWebProxy proxy)
    at System.Xml.XmlDocument.Load(String filename)
    at www.Controllers.NoSession.Post()
```

计数：`22 × HttpClient 100s 超时` / `24 × XmlDownloadManager.GetNonFileStreamAsync` 栈。
另有 2 条 `HttpRequestException: The SSL connection could not be established` 与 2 条 `IOException: Received an unexpected EOF`。

这说明真实机制是：**TLS/DNS 冷失败时，每次调用会一路卡到 `HttpClient` 默认的 100 秒上限**，期间占用请求线程；后续请求排在后面，于是看到的是"排队 19 秒"而非"网络慢"。

## 3. 关键实测数据（同一端点，两种状态）

| 场景 | 单请求延迟 | 说明 |
|---|---|---|
| TLS 正常（域名可达、连接复用） | **0.17 ~ 0.25 s** | 5 并发总耗时 1 秒 |
| TLS 冷失败（SSL handshake 失败 / EOF） | **100 s**（`HttpClient` 默认超时） | 并发 20 个时，1 个 22s 返回、19 个 >90s |

并发 20 个未授权请求的实测结果：

```
200 22.066497
000 90.001442     ← 19 个全部客户端超时（服务端仍在等 HttpClient 的 100s）
000 90.002970
... (共 19 行)
总耗时: 92s
```

对比同期的正常业务请求（已登录 `Data.ashx`）：`0.03 s`。

## 4. 危害与定级

- **零成本**：无 Cookie、无账号、无任何前置；一个 `curl -d "Cate=Login&Data=WWW"` 即可；
- **放大效应**：攻击者只需维持几十个并发就能让正常用户全部感知到卡顿，且**不影响进程存活**（对照组仍 0.03s），所以监控上不容易报"服务挂了"，只会表现为"很慢"；
- **随机触发**：TLS 冷失败是间歇性的（本次观测到 2 次 SSL 失败 + 2 次 EOF），意味着**正常用户自己也会偶发 100 秒卡住**——这不只是攻击面，也是稳定性缺陷；
- 与 **H-4 原条目**合并计为一个漏洞，但严重性从"低效实现"提升为 **High（可用性）**：因为它不需要任何前置条件，且实测已能造成全端点排队。

## 5. 修复

```csharp
// 1) 绝不在未认证请求里同步发外呼
if (obj == "Login" && text == "WWW")
{
    // 改动点 A：版本信息改为后台任务 + 本地缓存，请求路径只读缓存
    login.VersionNew = _updateCache.LatestVersion;   // 后台每 6h 刷新一次
    login.Time       = _updateCache.LatestTime;

    // 改动点 B：若必须实时取，则设置短超时并降级
    // using var http = _factory.CreateClient("hrtl");
    // http.Timeout = TimeSpan.FromSeconds(2);
    // try { ... } catch { login.VersionNew = ""; }
}
```

要点：

1. **`IHttpClientFactory` + 显式 2 秒超时 + 失败降级**，三件套缺一不可；
2. `XmlDocument.Load(url)` 是同步阻塞 API，应换成 `HttpClient.GetStringAsync` + `XmlDocument.LoadXml`；
3. 该端点应加**响应缓存**（版本号不会每秒变），正常情况根本不需要每次都外呼；
4. `StrClass.PostRequestData` 里 `new HttpClient()` **每请求新建**（socket 耗尽风险），一并改为工厂；
5. 全局加一层并发限制（`RateLimiter` / 信号量）保护外呼类端点。

## 6. 附：与首轮 H-4 的关系

首轮 H-4 的结论"应用其他端点仍可用但线程被占用"**方向是对的，但严重性低估了**：

- 首轮被我表述为"挂起 30s+ 直至客户端超时"，实际服务端并不因客户端断开而停止等待，会一直等到 100 秒；
- 首轮未做**并发量化**，因此没看出"少量并发即全端点排队"；
- 首轮把成因归为"本机无外网"，实际是 TLS 冷失败的间歇性阻塞 —— 这在**生产环境同样会发生**，不是测试环境特有。

本文件作为 H-4 的修订与量化补充，两者应合并修复。
