# M-52 微信 2FA 验证码未与身份绑定：为 A 申请的验证码可解锁 B 的登录

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 8.1 — `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`；2FA 被完全绕过，且部分缺陷无需任何凭据) |
| **漏洞类型** | CWE-287 认证不当 / CWE-290 认证绕过（身份欺骗）/ CWE-613 会话过期不充分 |
| **前置条件** | 一个自己可控的合法账号（用于取码）+ 目标账号的口令 |
| **影响** | 微信二次验证形同虚设；攻击者用**自己微信收到的验证码**即可通过**他人账号**的 2FA |
| **位置** | `src/www.Controllers/WeiXin.cs:181-189`（`WeiXin_Code_Send`）、`:191-215`（`WeiXin_Code_Validation`）；`src_HRTL_Public/HRTL_Public/StrClass.cs:41-73`（`Set_A_Cache`） |
| **PCAP** | `pcap/M52-weixin-2fa-not-bound.pcapng`（5.3 KB） |
| **执行日志** | `pcap/M52-weixin-2fa-not-bound.log` |
| **重放脚本** | `probe_M52.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 设计意图 vs 实际实现

系统提供"微信验证码登录"作为第二因素：用户输入账号口令后，还要输入一条发到其**绑定微信**的 6 位数字。

**设计意图：**

```
① 用户请求验证码  →  系统生成 code，绑定到"该用户"
② 系统把 code 发到该用户的微信
③ 用户提交 code    →  系统校验 code 是否属于"该用户"
   ⇒ 只有能收到该用户微信的人，才能通过
```

**实际实现（`WeiXin.cs:181`）：**

```csharp
case "WeiXin_Code_Send":
{
    string UserName = ...Form["UserName"]...;
    Random random = new Random();
    string PassWord = random.Next(100000, 999999).ToString();
    await sc.Set_A_Cache("WinXinCode", PassWord);          // ← 存进【调用者自己】的会话行
    h_Message.Send_Message_WeiXinCode(UserName, PassWord); // ← 发给【UserName】的微信
    str = "OK";
    break;
}
```

```csharp
case "WeiXin_Code_Validation":
{
    string PassWord = ...Form["UserName"]...;   // 注意：这个变量实际是目标账号
    string UserName = ...Form["PassWord"]...;   // 注意：这个变量实际是口令（见 M-24 的同类写法）
    string Name     = ...Form["Code"]...;       // 这个才是验证码
    string text8 = await sc.Get_A_Cache("WinXinCode");      // ← 取【调用者自己】的
    if (Name.Length == 6 && Name == text8) { ... h_Staff.Login(PassWord, UserName) ... }
}
```

`Set_A_Cache` / `Get_A_Cache` 的键是 **`(Cookie, UA, Name)`**——**没有 `UserName`**。

所以：

> **验证码被存进了"发起请求的那个浏览器会话"，而不是"被申请验证码的那个账号"。**

**这两个位置本来是两回事，代码把它们当成了同一个。** 只有当发起请求的人恰好就是要登录的人时，两者才偶然重合——而攻击者当然不会让它们重合。

## 2. 实测：甲账号的验证码解锁乙账号

```
[setup] empA / empB 均为启用状态且开启微信验证，口令已知

-- 步骤1: 攻击者用 Cookie=attacker 为自己（empA）申请验证码 --
    200 'OK'
    库中: Cookie=attacker  Code=340678  EndTime=2026-12-11 11:16:24
    （这个码发到了 empA 的微信，与 empB 毫无关系）

-- 步骤2: 用 empA 的码 + empB 的口令完成登录 --
    200 'Yes'
    登录后会话: [('attacker', 'HRTL_User', 'empB$,$员工B')]
```

**请求体：**

```
Cate=WeiXin_Code_Send
UserName=empA                      ← 让自己的微信收到码

Cate=WeiXin_Code_Validation
UserName=empB                      ← 目标账号
PassWord=PassB456                  ← 目标账号的口令
Code=340678                        ← empA 的码
```

服务端返回 `Yes`，并写入了 `empB` 的会话。

**这就是 2FA 完全失效：验证码只证明"请求者能收到自己的微信"，完全不能证明"请求者持有目标账号的微信"。**

## 3. 三个独立的缺陷

### 3.1 验证码不绑定身份（主缺陷）

如上所述。攻击者只需：

1. 有一个自己的账号（甚至可以是刚被创建的低权限账号）；
2. 知道目标账号的口令（H-11 可改密、H-12 日志里有明文、M-48 可爆破）；
3. 向自己要一条验证码，然后拿它去解锁目标账号。

**微信绑定这道防线在技术上等于不存在。**

### 3.2 `WeiXin_Code_Send` 完全无鉴权，可对任意用户名触发

`WeiXin.ashx` 整个文件 **0 处 `Get_UserName()`**，8 个分支全部未授权。实测无 Cookie 请求：

```
POST /AJAX/WeiXin.ashx   Cate=WeiXin_Code_Send&UserName=admin
  → 200 OK
```

系统随即向 `admin` 的微信推送一条验证码。危害：

- **消息轰炸**：无频率限制，可对任意员工反复推送；
- **社工诱导**：攻击者先触发推送，再冒充 IT 打电话说"刚给您发了个验证码，请报一下核对身份"——这是标准的 2FA 钓鱼脚本；
- **存在性探测**：配合 `Send_Message_WeiXinCode` 内部对 `WeiXin_Validation=='1' && AccountStatus=='启用' && WeiXin!=''` 的检查，可用来枚举"哪些账号开了微信验证"（虽然返回统一是 `OK`，但可结合投递行为侧信道）。

### 3.3 有效期文案与服务端实现不符：写"5 分钟"，实际 3 天

`System_Message.cs` 里飞书/微信推送的文案：

```csharp
string text5 = text3 + "：您好。您收到一条六台阶账号登陆验证码，5分钟内有效，请勿泄露！";
```

但 `Set_A_Cache` 写入的过期时间是硬编码的：

```csharp
"INSERT INTO [HR_A_Cache](... ,[EndTime]) VALUES(..., datetime('now', 'localtime', '+3 day'))"
```

实测库中：

```
Cookie=attacker  Name=WinXinCode  EndTime=2026-12-11 11:16:24     ← 申请于 2026-12-08
```

**有效期差了 864 倍。** "5 分钟"只是文案，服务端从不校验。一条被窃取/被记录的验证码在 3 天内都有效。

### 3.4 无尝试次数限制

验证码空间 `random.Next(100000, 999999)` ≈ 90 万种。校验处：

```csharp
if (Name.Length == 6 && Name == text8)
```

**没有失败计数、没有锁定、没有速率限制。** 结合良好网络条件，90 万空间在有效期内完全可枚举（虽然实际上 3.1 的缺陷让枚举变得毫无必要）。

## 4. 危害汇总

| 场景 | 结果 |
|---|---|
| 攻击者有自己的账号 + 目标口令 | **直接绕过目标账号的微信 2FA**（§3.1） |
| 攻击者无任何账号 | 可对任意员工反复推送验证码（§3.2），配合社工骗取口令与验证码 |
| 攻击者已获取一条历史验证码 | 3 天内有效（§3.3），而非文案所称 5 分钟 |
| 攻击者愿意爆破 | 90 万空间无速率限制（§3.4） |

**微信验证是本系统唯一的多因素机制。它失效意味着系统实际上只有"单因素：口令"。**

## 5. 为什么容易漏

- 代码里确实调用了 `Send_Message_WeiXinCode(UserName, ...)`，**看代码会认为"码是发给 UserName 的，当然绑定在 UserName 上"**——但存的地方是 `Set_A_Cache`，而它的键里没有 `UserName`；
- `Set_A_Cache` 这个方法名与签名（`Name, Data, HRTL_DeviceID`）看起来像通用 KV 存储，不会让人意识到"它绑定的是 Cookie"；
- 功能测试永远用同一个浏览器做"申请 → 校验"，`Cookie` 和 `UserName` 天然一致，**测不出错位**；
- `WeiXin_Code_Validation` 里变量名被交换了两次（`PassWord` 存账号、`UserName` 存口令——见 M-24 记录的同款问题），读代码时极易看错，反而掩盖了真正的问题（码的来源）；
- "5 分钟有效"这句话写在推送文案里，**很容易被当作已实现的功能**。

## 6. 修复

### 6.1 验证码必须绑定到"目标账号"，而不是"调用者会话"

```csharp
// Send：把码存到以 UserName 为键的地方
await sc.Set_A_Cache("WinXinCode:" + UserName, PassWord);      // 或直接写一张 Login_Code 表

// Validation：按提交的 UserName 取码
string code = await sc.Get_A_Cache("WinXinCode:" + UserName);
if (code.Length == 6 && submitted == code) { ... }
```

更稳妥的做法是建一张专用表：

```sql
CREATE TABLE HR_Staff_LoginCode (
    ID INTEGER PRIMARY KEY AUTOINCREMENT,
    UserName TEXT NOT NULL,
    Code TEXT NOT NULL,
    CreateTime TEXT NOT NULL,
    ExpireTime TEXT NOT NULL,      -- now + 5 minutes
    FailCount INTEGER DEFAULT 0,
    Used INTEGER DEFAULT 0
);
CREATE INDEX IX_LoginCode_User ON HR_Staff_LoginCode(UserName);
```

### 6.2 独立的短期有效期 + 单次使用

```csharp
// 写入时
ExpireTime = datetime('now','localtime','+5 minute')     // 与文案一致
// 校验时
"WHERE [UserName]=... AND [Code]=... AND [Used]=0 AND [ExpireTime] > datetime('now','localtime')"
// 校验通过后立刻
"UPDATE [HR_Staff_LoginCode] SET [Used]=1 WHERE [ID]=..."
```

### 6.3 `WeiXin.ashx` 的 `WeiXin_Code_Send` 加速率限制

```csharp
// 同一 UserName 每分钟最多 1 次，每小时最多 5 次
// 同一 IP 每小时最多 20 次
// 未登录状态下也应限制（它本身就无需登录，是最容易被滥用的入口）
```

### 6.4 失败计数与锁定

```csharp
// 同一 UserName 连续 5 次验证码错误 -> 锁定该账号 15 分钟，并作废当前验证码
```

**要点：**

1. **6.1 是根本修复**——其余三条都是辅助。不改绑定关系，加多少限制都能被 §3.1 绕过；
2. **6.2 的"单次使用"很重要**——当前验证码在校验成功后才会被清空（`await sc.Set_A_Cache("WinXinCode", "")`），但失败时不消耗，可无限次重试；
3. `WeiXin.ashx` 全部 8 个分支都缺鉴权（H-7 已记录），本次只就 `Code_Send` 的 2FA 相关影响补充说明；
4. 顺带修 M-24 记录的变量名互换——`WeiXin_Code_Validation` 里 `PassWord`/`UserName` 语义完全反了，是个长期的维护陷阱。

## 7. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| H-7 | `WeiXin.ashx` 全量未鉴权 → 本条 §3.2 是其 2FA 维度的影响 |
| H-11 | 任意登录用户可改 admin 口令 → 结合本条，改完密就能用**自己的微信码**通过 admin 的 2FA，持久接管再无阻碍 |
| M-48 | 无速率限制的登录爆破 → 拿到口令后，本条让 2FA 这道唯一的额外门槛失效 |
| H-12 | 日志存明文口令 → 提供口令来源 |
| M-24 | 变量名互换的同款代码缺陷 → 本条 §5 提到它掩盖了真正的问题 |
| 附录 F-3 | `LoginTo` 可免密切换账号 → 比本条更直接，但本条的隐蔽性更高（看起来 2FA 是生效的） |

**本条的独特价值：它让"开了微信验证 = 更安全"这个假设彻底破产。** 管理员很可能为高权限账号开启微信验证并认为这是有效的加固措施——实际上它给攻击者提供了便利（§3.2 的推送入口），而不提供任何保护。

## 8. 诚实标注

- 本条**已完整实测**：用 empA 的验证码 + empB 的口令成功登录 empB，PCAP 与日志中可见完整请求/响应与数据库状态；
- **未验证**的部分：真实环境中的微信推送是否成功（本地实例调用 `https://ws.hrtl.com.cn/WeiXin_Service.aspx`，按约束未对该域名发起攻击，也未验证其返回）。但这不影响结论——验证码的绑定关系错误发生在**本地**的 `Set_A_Cache`/`Get_A_Cache`，与推送是否成功无关；
- **未验证**：如果 `Send_Message_WeiXinCode` 因 `WeiXin_Validation != '1'` 而跳过推送，验证码**仍会被写入会话**（`Set_A_Cache` 在推送逻辑之前执行）。这意味着即使目标账号没开微信验证，攻击者的会话里也会有一个有效码——但此时 `WeiXin_Code_Validation` 里的 `h_Staff.Login` 依然会校验口令，所以这一条只是让攻击更容易，不构成独立的绕过；
- 测试用的 empA/empB 账号与全部测试会话均已清除。
