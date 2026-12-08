# M-22 `API/Service/Service.aspx` 完全未授权即可触发提醒推送（状态篡改）

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L`) |
| **漏洞类型** | CWE-306 关键功能缺少认证 |
| **前置条件** | **无**（不需要任何凭据） |
| **影响** | 未授权推进全部到期提醒时间、清理会话表；可批量触发站内信与 WebSocket 外发 |
| **位置** | `src/www.Controllers/Url.cs:201-208`（`API` 动作）、`Url.cs:211-243`（`FormRemind_Push`） |
| **PCAP** | `pcap/M22-unauth-remind-push.pcapng`（3.5 KB） |
| **执行日志** | `pcap/M22-unauth-remind-push.log` |
| **重放脚本** | `probe_M22.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Url.cs:201`：

```csharp
[Route("API/Service/Service.aspx")]
public async Task<IActionResult> API()
{
    if (Request.Query["Cate"].ToString() == "FormRemind_Push")
    {
        FormRemind_Push();            // ← 无任何鉴权、无返回值检查
    }
    return Content("OK");
}
```

`FormRemind_Push()`（`Url.cs:211`）做了三件事：

```csharp
// ① 查出所有到期提醒（跨全部用户）
SELECT A.[ID],A.[RemindID],B.[UserName],B.[Name],A.[Content]
FROM [HR_Client_Remind] A LEFT JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID]
WHERE A.[Del]=0 AND B.[Del]=0 AND A.[NextTime]<=datetime('now','localtime') limit 0,500

// ② 逐条写站内信 + 走 WebSocket 外发
system_Message.Set_Insert("Message1", userName, content, "Client_Remind", dataID);

// ③ 把 NextTime 推进（每日 +1d / 每周 +7d / 每月 +1m / 每年 +1y / 一次 → 2099-12-31）
UPDATE [HR_Client_Remind] SET [NextTime]=DATETIME(datetime('now','localtime'),'+1 day')
WHERE Cate='每日' AND [Del]=0 AND [NextTime]<=datetime('now','localtime') AND [ID] IN (...)

// ④ 顺带清理过期会话
DELETE FROM [HR_A_Cache] WHERE [EndTime]<date('now','localtime')
```

这是一个**设计给定时任务/健康检查调用的内部端点**，但被直接暴露成无需认证的 HTTP GET。

## 2. 实测（无任何 Cookie）

```
触发前：提醒 NextTime = 2026-12-06 23:14:48（昨天，已到期）

GET /API/Service/Service.aspx?Cate=FormRemind_Push
→ OK

触发后：提醒 NextTime = 2026-12-08 23:14:48（已推进一天）
```

会话清理同样验证：

```
插入：expired (EndTime=2020-01-01) + valid (EndTime=+5day)
未授权请求后 → 剩余 ['valid']
```

**两个写操作（推进提醒时间、删除会话行）都由未授权的匿名请求完成。**

## 3. 危害

- **状态篡改**：把本应等定时任务处理的提醒全部"推进"，属于业务数据被匿名写入；
- **提醒丢失**：`一次` 类型的提醒会被直接推到 `2099-12-31`（等于永久消失），并且 `FormRemind_Push` 里的站内信推送若因任何原因失败，**提醒就此消失且不再重试**；
- **资源消耗**：每次调用最多处理 500 条，攻击者反复调用可让系统持续做 `SELECT ... LEFT JOIN` + 批量 `UPDATE`（五次 `UPDATE ... WHERE ... IN (...)` 拼接）；
- **会话表被匿名操作**：`DELETE FROM HR_A_Cache` 意味着未认证者能影响会话生命周期；
- **掩盖痕迹**：与 H-12 组合——攻击者可以反复触发本端点，产生大量 `System_Log` 噪声覆盖真实操作记录（注：本端点自身在 `catch {}` 里静默，不写日志）；
- **WebSocket 外发**：每条提醒会触发 `Public_WebSocket.SendAsync`，即**匿名请求可驱动服务器向 `wss://net.hrtl.com.cn/ws` 发送消息**（与 H-4b 同类的外部调用放大）。

## 4. .NET 的一个额外问题：`async` 方法未被 await

```csharp
private async Task FormRemind_Push()      // 返回 Task
...
if (Request.Query["Cate"].ToString() == "FormRemind_Push")
{
    FormRemind_Push();                     // ← 没有 await
}
return Content("OK");                      // ← 立即返回，任务在后台跑
```

调用方没有 `await`，所以：

- 响应总是立刻返回 `OK`，**无论推送成功与否**；
- 异常被 `FormRemind_Push` 内的 `catch {}` 完全吞掉；
- 这使攻击者无法从响应判断影响，也**使运维无法通过健康检查发现问题**。

## 5. 为什么容易漏

- URL 叫 `API/Service/Service.aspx`，像"内部服务"，审阅时容易假设它由反向代理或 IP 白名单保护（实际没有）；
- 它不返回数据（只回 `OK`），所以不在"读接口"审计清单里；
- `FormRemind_Push` 名字听起来是"推送提醒"这种无害运维动作，不易联想到写操作；
- `async` 未 `await` 导致响应与副作用无关联，动态测试时"看到 OK"就以为无影响了。

## 6. 修复

```csharp
// 1) 加认证：这是定时任务端点，应只允许内部调用
[Route("API/Service/Service.aspx")]
public async Task<IActionResult> API()
{
    // 方案 A：要求内部服务密钥（Header 比对，常量时间比较）
    if (!CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(Request.Headers["X-Service-Token"].ToString()),
            Encoding.UTF8.GetBytes(_config.ServiceToken)))
        return Unauthorized();

    // 方案 B：只允许来自本机/内网
    var ip = HttpContext.Connection.RemoteIpAddress;
    if (ip == null || !IPAddress.IsLoopback(ip)) return Forbid();

    if (Request.Query["Cate"].ToString() == "FormRemind_Push")
        await FormRemind_Push();          // ← 必须 await
    return Content("OK");
}

// 2) 把定时任务移出 web 进程（IHostedService / 系统 cron），不通过 HTTP 触发
```

要点：

1. **内部端点不能靠"URL 很冷门"来当访问控制**；
2. `async` 方法必须 `await`，否则错误与完成状态全部丢失；
3. 幂等性：同一批提醒被反复触发时应无副作用 —— 当前靠"推进 NextTime"实现幂等，但 `一次` 类型直接跳 2099 会静默丢提醒，应改为标记 `已完成` 并保留记录；
4. 若确实需要外部健康检查触发，应改为**只读**的探测端点，写操作留给真正的定时器。
