# M-49 会话滑动续期无止境 + 无法批量失效：一次窃取长期有效

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`；放大 M-45/C-4/C-7 的后果) |
| **漏洞类型** | CWE-613 会话过期不充分 / CWE-384 会话管理不当 |
| **前置条件** | 已获得一份有效 `userToken`（配合 M-45 或会话固定） |
| **影响** | 会话永不过期（保持轮询即可）；`Close.aspx` 只删当前 UA 那一行，无法使全部会话失效；改密后旧会话仍有效 |
| **位置** | `StrClass.cs:64`（`Set_A_Cache` 续期）、`:88`（`Get_A_Cache` 续期）、`Url.cs:35-40`（`Close`） |
| **PCAP** | `pcap/M49-unbounded-session-renewal.pcapng`（9.4 KB） |
| **执行日志** | `pcap/M49-unbounded-session-renewal.log` |
| **重放脚本** | `probe_M49.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

会话存储在 `HR_A_Cache` 表，键为 `(Cookie, UA, Name)`。

**写入时续期**（`Set_A_Cache`，`StrClass.cs:64`）：

```csharp
"UPDATE [HR_A_Cache] SET [Value]=..., [EndTime] = datetime('now', 'localtime', '+3 day') WHERE [ID]=" + text2
```

**读取时也续期**（`Get_A_Cache`，`StrClass.cs:88`）：

```csharp
"UPDATE [HR_A_Cache] SET [EndTime]=datetime('now', 'localtime', '+3 day') WHERE [ID]=" + text2
```

设计意图显然是"3 天不活跃则过期"。但由于**每次读取都续期**，实际效果是：

> **只要攻击者保持最低频率的请求，会话永不过期。**

而且没有任何"绝对有效期"——没有"登录后 N 天强制重新认证"的机制。

## 2. 实测

```
[setup] 会话 EndTime = now+2h（模拟即将过期）
   续期前: 2026-12-08 13:02:52

发一次普通请求（System_Message/Get_ChatMessageNum）
   续期后: 2026-12-11 11:02:53      ← 被推到 now+3day

连续 5 次请求
   5 次后: 2026-12-11 11:03:25      ← 每次都在推
```

## 3. `Close.aspx` 无法使全部会话失效

`Url.cs:35`：

```csharp
[HttpGet]
[Route("Close.aspx")]
public async Task<IActionResult> Close()
{
    await sc.Set_A_Cache("HRTL_User", "");           // 只影响当前 Cookie + 当前 UA
    return Redirect(Url.Content("~/index.html#/login"));
}
```

`Set_A_Cache` 的删除条件（`StrClass.cs:56`）：

```csharp
"DELETE FROM [HR_A_Cache] WHERE [Cookie]=... AND [UA]=... AND [Name]=..."
```

**三个条件全部匹配才删。** 实测：

```
模拟: 攻击者已在另一个 UA 上复制同一 userToken
   库中行: [('empt','EmpClient/2.0',...), ('empt','OtherUA/1.0',...)]

受害者调 Close.aspx
   退出后: [('empt','OtherUA/1.0',...)]     ← 攻击者副本仍在
```

## 4. 危害

### 4.1 "登出"只是本地动作

用户点"退出"后，服务端只删了当前浏览器那一行。如果 `userToken` 已被复制（M-45 的 Cookie 窃取、或 XSS），攻击者那份**完全不受影响**，且因为是滑动续期，攻击者可以无限期使用。

### 4.2 改密不能踢掉攻击者

`Staff.Set_Update` 改 `PassWord` 后，**不会删除 `HR_A_Cache` 里的任何会话**。所以：

1. 攻击者通过 H-11 改了 admin 口令；
2. 真正的 admin 发现异常，把口令改回来；
3. **攻击者的会话仍然有效**——因为他持有的是 `userToken`，不是口令。

这使得 H-11 的"持久化接管"性质更严重：即使管理员夺回口令，攻击者的会话仍然可用。系统**没有任何"踢出所有会话"的功能**。

### 4.3 与 M-5（会话固定）的组合

M-5 已记录"登录不轮换 `userToken`"。结合本条：

1. 攻击者预先让受害者使用一个已知 `userToken`（会话固定）；
2. 受害者登录后，该 `userToken` 获得身份；
3. 因为是滑动续期，攻击者的这个 `userToken` **永久有效**；
4. 受害者即使登出，也只删自己那一行（同一 Cookie + 同一 UA——所以这条在固定场景下效果弱一些，但如果攻击者用不同 UA 访问则完全成立）。

## 5. 为什么容易漏

- 代码里确实写了 `+3 day`，**看起来像有过期策略**。要发现它被 `Get_A_Cache` 抵消，必须同时读两个方法；
- `Close.aspx` 的实现（删当前会话）符合直觉，不太会有人追问"能不能删全部"；
- 改密后旧会话仍有效这一点，需要主动测试"改密 → 用旧 Cookie 访问"才能发现，正常功能测试不会覆盖；
- 系统里没有"Sessions"管理界面，所以"踢出所有会话"这个需求没有被显式提出过。

## 6. 修复

```csharp
// 1) 加绝对有效期（例如 7 天），写入时记录，不再靠 EndTime 滑动
"INSERT INTO [HR_A_Cache]([Cookie],[UA],[Name],[Value],[EndTime],[ExpireAbs]) "
+ "VALUES(..., datetime('now','localtime','+7 day'), datetime('now','localtime','+30 day'))"

// 2) 读取时只校验、不续期（或续期但不突破 ExpireAbs）
"UPDATE [HR_A_Cache] SET [EndTime]=MIN(datetime('now','localtime','+3 day'), [ExpireAbs]) WHERE [ID]=..."

// 3) 提供"使该用户全部会话失效"
"DELETE FROM [HR_A_Cache] WHERE [Value] LIKE '<userName>$,$%'"
// 在以下时机调用：改密、停用账号、管理员手动"踢出"、检测到异常

// 4) 登录时轮换 userToken（修 M-5）
```

要点：

1. **绝对有效期是必须的**——滑动续期单独使用等于"永不过期"；
2. **改密 / 停用必须清会话**——否则权限收回不生效；
3. `HR_A_Cache.Value` 存的是 `userName$,$name` 格式，可以据此批量删除，实现成本很低；
4. 会话表应加 `CreateTime`，便于审计"这个会话是什么时候建立的"（当前只有 `EndTime`）。

## 7. 会话管理三缺陷

| 条目 | 缺陷 | 后果 |
|---|---|---|
| M-5 | 登录不轮换 `userToken` | 会话固定 |
| M-45 | Cookie 无 `HttpOnly`/`Secure`/`SameSite` | 可被 JS 读取、可跨站携带 |
| **M-49**（本条） | 滑动续期无上限 + 无法批量失效 + 改密不清会话 | 一次窃取长期有效、权限收回不生效 |

三者都源于同一个缺失：**没有把"会话"当作需要管理的安全对象**。修复应一起做——单独修任何一条，另外两条仍能让攻击者长期持有有效凭据。
