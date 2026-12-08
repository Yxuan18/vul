# M-21 `ListSort` 持久化 → `Get_ListPage` 的 `ORDER BY` 拼接注入

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:L`) |
| **漏洞类型** | CWE-89 SQL 注入（ORDER BY 上下文 / 二阶存储型） |
| **前置条件** | 任意已登录账号 |
| **影响** | 排序子句完全可控；`--` 注释生效可截断后续 `, [ID] DESC LIMIT ...`；可操纵读取顺序 |
| **位置** | 写入：`System_Cookie.cs:150-172`（`Set_Update`，零授权）<br>读取：`System_Cookie.cs:79-90`（`Get_SortArr`，`Split(',')` 无校验）<br>拼接：`DB.cs:111-112`（`Get_ListPage`）<br>调用：`Client.cs:657` 等 11 个模块 |
| **PCAP** | `pcap/M21-ordersort-persistent-injection.pcapng`（20.4 KB） |
| **执行日志** | `pcap/M21-ordersort-persistent-injection.log` |
| **重放脚本** | `probe_M21.sh` |
| **状态** | 已复现（**SQL 原文从异常日志完整回读**）；**修正了首轮 M-6 的判断** |

---

## 1. 修正首轮结论

首轮报告把这条列为 M-6「排序注入（持久化）」，并写：

> 本次因 `DBstr` 把括号替换导致语法错误未成功，但"用户可控字符串进 ORDER BY"结构成立，属**潜在**注入。

本轮验证后需要**上调**：`--` 注释在 ORDER BY 上下文**完全生效**，语法位置已验证可控，不必依赖括号。首轮之所以判为"未成功"，是因为当时只试了带括号的载荷（子查询/CASE），而 ORDER BY 里最有价值的其实是**截断**而非**扩增**。

## 2. 完整链路

**① 写入侧**（`System_Cookie.cs:150`，零角色检查）：

```csharp
private async Task Set_Update(string Data)
{
    Obj_System_Cookie hr = sc.JsonToObj<Obj_System_Cookie>(Data);
    string str = await sc.Get_UserName();          // 只写自己，但内容不限
    ...
    sql = "UPDATE [HR_System_Cookie] SET [Content]='" + sc.DBstr(hr.Content) + "' WHERE [UserName]='" + ...
```

`DBstr` 只换 `\ ' ( )`，**不换逗号、不换 `--`、不换空格**。

**② 读取侧**（`System_Cookie.cs:79`）：

```csharp
string text = await Get_Content(await sc.Get_UserName(), "ListSort$:$" + FormName);
if (text.Length > 0) { Arr = text.Split(','); }    // ← 直接按逗号切，无白名单
return Arr;
```

**③ 拼接侧**（`DB.cs:111`）：

```csharp
string value2 = string.IsNullOrEmpty(Order) ? "[ID] DESC" : (Order + ", [ID] DESC");
return Select($"SELECT {FieldList} FROM {TableName} WHERE {Where} ORDER BY {value2} LIMIT {value}, {PageSize}");
```

**④ 调用侧**（`Client.cs:657`，另有 10 个模块同款）：

```csharp
dB.Get_ListPage("[HR_Client]", fieldList, await Get_Where(hr),
                SortArr[0] + " " + SortArr[1], hr.PageSize, hr.PageIndex, ...);
```

## 3. 实测证据

写入 `ListSort$:$Client` = `[ID],DESC INJECTED_SYNTAX_ERROR` 后，服务端记录的 SQL：

```sql
SELECT [ID],[ClientID],[UserName],[Flag],[Name] AS ClientName,[UpdateTime] AS ClientUpdateTime
FROM [HR_Client] WHERE [Del]=0
ORDER BY [ID] DESC INJECTED_SYNTAX_ERROR, [ID] DESC
LIMIT 0, 5
→ SQLite Error 1: 'near "INJECTED_SYNTAX_ERROR": syntax error'.
```

**我注入的字符串原样出现在 `ORDER BY` 子句中** —— 位置完全可控。

写入 `[Name] DESC --` 时，实际拼出的语句变成：

```sql
ORDER BY [Name] DESC LIMIT --, [ID] DESC LIMIT 0, 5
→ SQLite Error 1: 'incomplete input'
```

`incomplete input` 而非 `near "--"`，说明 **`--` 被当作注释起始**，把后面的 `, [ID] DESC LIMIT 0, 5` 全部吞掉直到语句末尾（`--` 需要换行才结束，这里没有换行，所以吞到串末）。

## 4. 可达能力矩阵（诚实标注）

| 能力 | 结果 | 依据 |
|---|---|---|
| 语法位置可控 | ✅ **已验证** | SQL 原文含注入串 |
| `--` 注释生效 | ✅ **已验证** | `incomplete input` |
| 改变读取顺序 | ✅ 可用 | `[Name] DESC --` |
| 逗号分隔的多元素载荷 | ❌ 不可用 | `Content.Split(',')` 会拆成多个 `SortArr` 元素 |
| 子查询 `(SELECT ...)` | ❌ 不可用 | `DBstr` 把 `(` `)` 换成全角（实测 `near "（CASE"`） |
| 函数调用（时间盲注） | ❌ 不可用 | 同上，必须带括号 |
| 字符串字面量 | ❌ 不可用 | `DBstr` 把 `'` 换成 U+2019 |
| `CASE WHEN` 布尔盲注 | ❌ 不可用 | `CASE` 后需跟表达式，实测被全角括号拦截 |

**结论：确认是 ORDER BY 注入，语法位置与注释截断均已验证；但受 `DBstr` + `Split(',')` 双重限制，当前只能做到"排序表达式替换 + 查询截断"，无法直接数据外带。** 因此定 Medium，与 M-7 / M-14 同类。

## 5. 为什么仍值得单独记录

即使不能外带，这条有独立价值：

1. **持久化**：写一次 `ListSort` 就长期生效，不需要每次请求带载荷；受害者（包括管理员）打开列表就会触发；
2. **绕过所有请求级检查**：WAF/参数校验只看 `Get_List` 的请求体，而载荷早在 `System_Cookie/Update` 时就存进去了；
3. **影响 11 个模块**：`Get_SortArr` 被 `Client`、`Client_Contact`、`Client_File`、`Client_Discuss`、`Client_Sale`、`Client_Intention`、`Client_Remind`、`Client_Aftermarket_Order`、`Client_SendProduct_Order`、`Money`、`Note`、`Staff` 全部调用；
4. **顺序操纵有实际业务含义**：通过排序把特定的行顶到第一页，可配合社工（"你看第一条就是这个客户"）或诱导用户误点；
5. **DoS**：`[Name] DESC LIMIT --` 使查询永久报错，该模块列表**对所有人生效**（因为是按 `Get_UserName()` 存的，只影响自己；但见下条）；
6. **可写他人**：`System_Cookie/Update` 虽然 `Set_Update` 里用的是 `Get_UserName()`，但 `Get_Content`（M-11）可以跨用户读 —— 两者组合意味着**能读别人的排序配置**，而写只能写自己。若未来放开写他人，影响面立刻扩大。

## 6. 修复

```csharp
// 1) SortArr 必须白名单：只允许 ["[ID]"/"[Name]"/...] x ["ASC"/"DESC"]
private static readonly HashSet<string> AllowedCols = new(){ "[ID]", "[Name]", "[UpdateTime]", ... };
if (!AllowedCols.Contains(sortArr[0])) return "参数非法";
if (sortArr[1] != "ASC" && sortArr[1] != "DESC") return "参数非法";

// 2) Get_ListPage 内部再校验一次（纵深防御）
if (!Regex.IsMatch(Order, @"^(\[[A-Za-z0-9_]+\] (ASC|DESC))(,\s*\[[A-Za-z0-9_]+\] (ASC|DESC))*$"))
    Order = "[ID] DESC";
```

要点：

1. **ORDER BY 不能参数化，只能白名单** —— 这是与 WHERE 不同的地方；
2. `SortArr[1]` 虽然看起来"只能是方向词"，但代码没有任何地方强制这一点，必须显式校验；
3. `System_Cookie/Update` 零角色检查（见 H-11 附录），应至少限制只能写自己的（当前实际做到了，但依赖 `Get_UserName()` 这一巧合）；
4. 应先修 `DBstr` 的误用认知，再逐个把标识符上下文（`ColName`、`Order`、`ColName1/2`）改为白名单 —— 这三处（M-7 / M-14 / M-21）是同一个根因。
