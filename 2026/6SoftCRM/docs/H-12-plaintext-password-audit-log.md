# H-12 写审计日志时把请求体原文落地 → 明文口令长期留存且全员可读

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.2 — `AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N`，跨信任域因日志经厂商/备份外流) |
| **漏洞类型** | CWE-532 敏感信息写入日志 / CWE-256 口令明文存储 |
| **前置条件** | 任意已登录账号（读取侧零权限要求） |
| **影响** | 所有经 `Staff/Insert` 创建的账号口令**永久明文留存**于 `HR_System_Log`；配合 M-13 全员可读 |
| **位置** | 写入：`src_HRTL_Staff/HRTL_Staff/Staff.cs:399`<br>落库：`src_HRTL_System/HRTL_System/System_Log.cs:89`<br>读取：`src_HRTL_System/HRTL_System/System_Log.cs:118-135` |
| **PCAP** | `pcap/H12-plaintext-password-in-audit-log.pcapng`（3.3 KB） |
| **执行日志** | `pcap/H12-plaintext-password-in-audit-log.log` |
| **重放脚本** | `probe_H12.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Staff.cs:399` —— 审计日志直接拼接**未经处理的请求体 JSON**：

```csharp
await h_Log.Add("创建员工账号信息 " + Data);   // Data = 客户端 POST 的原始 JSON
```

`Data` 就是 `{"UserName":"x","PassWord":"明文","Name":"y"}` 全文。紧接着 `System_Log.Add`（`System_Log.cs:89`）把它原样落库：

```csharp
string text2 = "INSERT INTO [HR_System_Log]([UserName],[Content],[UpdateTime],[IP]) VALUES('"
             + sc.DBstr(UserName) + "','" + sc.DBstr(Content) + "',...";
```

`DBstr` 只换 `\ ' ( )`，**不做任何敏感字段脱敏**。

`Modify` 路径同样如此（`Staff.cs` 的 `Set_Update` 亦记 `Data`），也就是说**改密操作同样会把新旧明文口令写入日志**。

## 2. 实测证据

```http
POST /AJAX/Data.ashx
Cookie: userToken=nstok
FormName=Staff&Command=Insert
Data={"UserName":"logvictim","PassWord":"SecretPw!2026","Name":"日志受害者"}
→ True
```

`HR_System_Log` 落库内容：

```
user=admin ip=127.0.0.1
content=创建员工账号信息 {"UserName":"logvictim","PassWord":"SecretPw!2026","Name":"..."}
```

随后**普通员工会话**调用 `System_Log/Get_List`（见 M-13）即可读到同一行：

```
读到日志数: 1
  admin | 创建员工账号信息 {"UserName":"logvictim","PassWord":"SecretPw!2026","Name":"..."}
```

## 3. 为什么是 High 而不是 Medium

单看"日志里有明文口令"像是个加固项，但在这个应用里它是**凭据收集的终点**：

| 组合 | 效果 |
|---|---|
| H-12 + **M-13**（日志全员可读） | 任何员工可批量导出全公司的**明文口令历史** |
| H-12 + **C-1**（未授权整库下载） | 完全未授权即可拿到全部明文口令，根本不需要登录 |
| H-12 + **C-5**（堆叠注入） | `SELECT Content FROM HR_System_Log` 一条语句带走 |
| H-12 + **H-11**（任意改密） | 攻击者改密后，管理员下次改回时**新旧两个口令都留在日志里** |

而且口令历史是**永久的**：`HR_System_Log` 没有清理机制，也没有字段级加密。用户改过的每一个口令都在这里。

**副作用**：口令常在别处复用。这实际上等价于"口令明文库存"，泄露面远超本系统。

## 4. 相同的模式还有哪些

同类"把请求体原文写进日志"的调用点（`grep 'Log.Add(.*+ Data)'` 命中 20+ 处），其中含敏感字段的：

| 位置 | 记录的敏感内容 |
|---|---|
| `Staff.cs:399` | **员工口令** |
| `Staff.cs`（`Set_Update` 内） | **员工新口令** |
| `Data_IN_OUT.cs:801` | 导入结果，可能含整表数据 |
| 各 `Client_*` 的 `Set_Insert` | 客户名、金额、联系人电话、备注 |

`log/` 目录下的异常日志亦有同类问题（见下节）。

## 5. 附：SQL 全文与堆栈也被写入 `log/`，且可未授权读取

`DB.Select` 出错时把**完整 SQL** 写进 `log/yyyy_MM_dd.txt`：

```
SELECT COALESCE(Name,'') AS a,COALESCE(strftime('%Y', UpdateTime ,[PassWord] FROM [HR_Staff] --),'') ...
Microsoft.Data.Sqlite.SqliteException: SQLite Error 1: 'near "FROM": syntax error'.
   at HRTL_Public.DB.Select(String sql)
```

我在测 `Get_Statistics` 时因此**直接读到拼装后的完整 SQL**（这对攻击者极有用：可精确校准注入）。而 `log/` 又在应用根目录下，经 **C-1** 可未授权任意读取。

所以 C-1 的实际影响不止"读数据库"，还包括：**读源码路径、读物理机信息（`Config/Systeming.config`）、读全部 SQL 与堆栈、读上述明文口令日志**。

## 6. 修复

```csharp
// 1) 绝不要把请求体原文写进日志：改为字段级白名单
await h_Log.Add($"创建员工账号信息 UserName={userName}, Name={name}");

// 2) 落库前统一脱敏（结构化日志 + 敏感键遮蔽）
private static readonly string[] Sensitive = { "PassWord", "OldPassWord", "Token", "Secret" };
string Mask(string json) => /* 用 Newtonsoft 反序列化后按 Sensitive 白名单替换为 **** */;

// 3) 数据库层加 CHECK / 触发器，禁止 HR_System_Log.Content 出现 "PassWord"
// 4) 现有存量日志需一次性清洗：UPDATE HR_System_Log SET Content=Mask(Content)
// 5) log/ 目录移出 web 根，或改为仅本地文件权限可读
```

要点：

1. **审计日志的价值是"可追溯"，不是"可回放"** —— 记录"谁在何时创建了哪个账号"足够，不需要把整个请求体抄一遍；
2. 口令、令牌类字段必须在**写入日志的入口**就遮蔽，不能依赖调用方自觉；
3. 存量数据要清洗，否则修复只对新增生效；
4. 该问题与 M-13 是一对：一个负责写进去，一个负责读出来，必须同时修。
