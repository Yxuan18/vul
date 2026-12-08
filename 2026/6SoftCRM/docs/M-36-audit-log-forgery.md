# M-36 `System_Log/Insert` 可指定任意操作者与任意来源 IP → 审计日志彻底不可信

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`；完整性影响是"全部审计证据失效"，取 High) |
| **漏洞类型** | CWE-117 日志注入 / CWE-290 伪造来源认证 / CWE-778 审计不充分 |
| **前置条件** | 任意已登录账号 |
| **影响** | 可写入**任意操作者、任意内容、任意来源 IP**的审计记录；审计日志从"证据"降级为"可任意编辑的文本" |
| **位置** | `src_HRTL_System/HRTL_System/System_Log.cs:98-113`（`Set_Insert`）；IP 取自 `StrClass.cs:468-478`（`GetIP`） |
| **PCAP** | `pcap/M36-audit-log-forgery.pcapng`（2.1 KB） |
| **执行日志** | `pcap/M36-audit-log-forgery.log` |
| **重放脚本** | `probe_M36.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Log.Start`（`:60-78`）暴露了 `Command=Insert`：

```csharp
if (text == "Insert") { await Set_Insert(Data); }
```

`Set_Insert`（`:98`）：

```csharp
private async Task Set_Insert(string Data)
{
    Obj_System_Log hr = sc.JsonToObj<Obj_System_Log>(Data);
    string userName = (hr.UserName.Length <= 0) ? (await sc.Get_UserName()) : hr.UserName;  // ← 请求体优先
    ...
    string text = "INSERT INTO [HR_System_Log]([UserName],[Content],[UpdateTime],[IP]) VALUES('"
                + sc.DBstr(hr.UserName)          // ← 用的是 hr.UserName（原始请求体），不是 userName
                + "','" + sc.DBstr(hr.Content)
                + "',datetime('now', 'localtime'),'" + sc.GetIP() + "')";
    d.Add_Del_Update(text);
}
```

两个问题叠加：

1. **`UserName` 优先取请求体**——`hr.UserName.Length > 0` 时就直接用它，完全不校验是否等于会话身份。注意第 104 行算出的 `userName` 变量**根本没被用于 SQL**，第 106 行用的还是 `hr.UserName`，所以即使"优先取请求体"这个逻辑被改，SQL 里仍然是原值；
2. **`IP` 来自 `sc.GetIP()`**，而 `GetIP`（`StrClass.cs:468`）**第一优先**是 `X-Forwarded-For`：

```csharp
string text = httpContext.Request.Headers["X-Forwarded-For"].FirstOrDefault();
if (!string.IsNullOrEmpty(text)) return text.Split(',')[0].Trim();      // ← 无条件采信
string text2 = httpContext.Request.Headers["X-Real-IP"].FirstOrDefault();
if (!string.IsNullOrEmpty(text2)) return text2.Trim();                   // ← 同样无条件
return httpContext.Connection.RemoteIpAddress?.ToString() ?? "0.0.0.2";
```

也就是说，审计日志的**三个核心字段（操作者、内容、来源）全部由客户端决定**；只剩 `UpdateTime` 是服务端 `datetime('now')`。

## 2. 实测

```
[setup] 审计日志已清空；emp01 已登录

emp01 → POST /AJAX/Data.ashx
        FormName=System_Log&Command=Insert
        X-Forwarded-For: 203.0.113.77
        Data={"UserName":"admin","Content":"Approved full discount for key contract"}

结果：
    ('admin', 'Approved full discount for key contract', '203.0.113.77', '2026-12-08 10:39:36')
```

一条**最低权限员工**发出的普通 POST，就在审计日志里造出了一条：

> **admin** 于 **203.0.113.77**（境外地址）批准了重要合同的**全额折扣**

这条记录在数据库层面与真实记录**完全无法区分**——同样的表、同样的字段、同样的时间戳格式，没有任何来源标识、没有签名、没有"本次写入来自客户端"的标记。

## 3. 危害

### 3.1 审计日志的证据能力归零

审计日志的唯一价值是"事后能证明谁做了什么"。现在四个维度全部失守：

| 维度 | 失守方式 | 对应条目 |
|---|---|---|
| 谁做的 | 请求体指定 `UserName` | **本条** |
| 从哪来的 | `X-Forwarded-For` 可伪造 | **本条** + M-18 |
| 记录了什么 | `Content` 任意 | **本条** |
| 记录还在不在 | 堆叠注入可清空 | M-27 / M-28 |

**四条合起来，审计日志可以写、可以读（M-13）、可以清、可以栽赃。** 它在劳动仲裁、客户纠纷、内部追责中都不具备任何证明力——而 CRM 系统里"谁改了客户归属""谁批准了这个折扣"恰恰是最常见的争议焦点。

### 3.2 定向栽赃

攻击者可以精确构造一条让某人陷入麻烦的记录：

```json
{"UserName":"某销售","Content":"修改客户信息 ... 已把 200 个客户转给自己"}
```

配合 **M-32**（真的把客户转给自己）先制造事实、再写日志指向别人，形成"事实 + 证据"的完整陷害链。

### 3.3 反向掩盖

先用 M-27/M-28 清空日志，再补写几条"正常"记录，让管理员以为系统这段时间只是没人操作——**比清空更隐蔽**，因为日志列表非空，看不出被清过。

### 3.4 与实际操作的日志混淆

系统本身在每次敏感操作后调用 `h_Log.Add(...)` 写日志。伪造记录与真实记录**在同一个表、同一批字段**，没有 `Source` 列区分，也无法通过 ID 规律区分（自增连续）。事后做取证时，唯一可用的手段是"看这条日志前后有没有对应的业务数据变化"——而这需要逐条人工核对。

## 4. 为什么容易漏

- **H-12（日志存明文口令）、M-13（日志全员可读）、M-18（IP 可伪造）三条已覆盖 `System_Log`**，容易认为"这个类审完了"。但三条都是**读侧/内容侧**问题，**"能不能写"这个最基本的问题没有人问过**；
- `System_Log.Start` 里 `Command=Insert` 这个分支看起来像"内部接口"——它确实被 `h_Log.Add(...)` 内部调用，但**同时也暴露在 `Data.ashx` 的 `FormName=System_Log` 分发上**，任何登录用户都能直接调用；
- 第 104 行那句 `string userName = ... ? await sc.Get_UserName() : hr.UserName;` **看起来像是在做"缺省用会话身份"的保护**，读代码时容易就此放心——实际上这个变量没进 SQL，是个诱饵；
- M-18 已经写了"IP 取自 X-Forwarded-For"，但结论停在"可栽赃来源"，**没有把"操作者也可以栽赃"这一半补上**，两条合起来才是完整的伪造能力。

## 5. 修复

```csharp
private async Task Set_Insert(string Data)   // 建议直接删除这个 Command 分支
{
    await h_Log.Add("客户端尝试直接写入审计日志");   // 记录这次尝试本身
    return;                                          // 审计日志不允许客户端写入
}

// Add() 内部：
public async Task Add(string Content, string UserName = "")
{
    // 1) 操作者只能来自会话（或显式的内部调用方，且需内部可信标志）
    string me = await sc.Get_UserName();
    if (me.Length == 0) return;

    // 2) 时间由服务端生成，且带时区/来源标识
    // 3) 增加 Source 列区分"业务操作"/"系统事件"
    // 4) 关键操作日志做链式哈希，防止事后篡改
}
```

要点：

1. **审计日志必须是"只追加、客户端不可写"的**——`Command=Insert` 这个入口应直接删除，内部写入走 `h_Log.Add()`；
2. **`GetIP()` 必须改为"仅在可信代理后面才读 XFF"**：检查 `RemoteIpAddress` 是否属于配置的代理网段，不属于则忽略 XFF。这是 M-18 与本条的共同修复点；
3. **审计记录应记录"写入路径"**（内部调用 vs 客户端请求），便于事后区分；
4. **对关键业务操作（改客户归属、改金额、改权限）建议做链式哈希或写入独立只追加存储**，让篡改可检测——当前这个数据库是客户端可写的，任何"加个标志位"的方案都不够。

## 6. 审计链的完整破坏路径

本报告中与审计日志相关的条目现已形成闭环：

```
M-13  审计日志全员可读          → 攻击者先摸清管理员在关注什么
M-36  可伪造任意操作者/来源      → 写入误导性记录，或栽赃他人
M-18  IP 来自 X-Forwarded-For   → （M-36 的一部分，来源伪造）
M-27  System_Search 堆叠注入     → 清空 HR_System_Log
M-28  售后/发货堆叠注入          → 同上，第二个清空入口
M-29  System_Message 子查询      → 清空站内信，切断用户侧的"我收到过通知"证据
H-12  日志存明文口令             → 读日志即可拿到历史口令
```

**六条独立漏洞，覆盖"读、写、改、删"全部四种操作。** 修复其中任何一条都不能恢复审计可信性——必须整体重建。
