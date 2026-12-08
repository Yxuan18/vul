# M-14 `Get_Statistics` 的 `ColName1/ColName2/Cate` 未白名单即拼入 SELECT 表达式

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **漏洞类型** | CWE-89 SQL 注入（标识符 / 表达式上下文） |
| **前置条件** | 任意已登录账号 |
| **影响** | 统计查询的列名与聚合表达式完全由请求体控制，可截断查询、替换表达式、做列存在性探测 |
| **位置** | `src_HRTL_Public/HRTL_Public/StrClass.cs:487-560`（`Get_Statistics` 单表版）<br>入口：`Client.cs:723`、`Client_Contact.cs:599`、`Client_File.cs:564`、`Client_Discuss.cs:583`、`Client_Aftermarket_Order.cs:892` 等 6 处 |
| **PCAP** | `pcap/M14-statistics-expression-injection.pcapng`（7.9 KB） |
| **执行日志** | `pcap/M14-statistics-expression-injection.log` |
| **重放脚本** | `probe_M14.sh` |
| **状态** | 已复现：**服务端实际执行的 SQL 已从异常日志完整回读** |

---

## 1. 漏洞代码

`StrClass.cs:492-495` —— 三个参数都只走 `DBstr`：

```csharp
public string Get_Statistics(string tableName, string where, string colName1, string colName2, string cate)
{
    ...
    colName1 = DBstr(colName1);      // 只做 \ ' ( ) 替换
    colName2 = DBstr(colName2);
    cate     = DBstr(cate);
```

随后直接拼进**标识符与表达式**位置（`:513`、`:544`、`:522`）：

```csharp
text2 = "COALESCE(" + colName1 + ",'')";                       // ← 表达式上下文
text3 = "COALESCE(" + colName2 + ",'')";
_ => "SUM(COALESCE(CAST(" + cate + " AS REAL), 0))"            // ← 表达式上下文
```

此外 `colName.IndexOf("_Year") > -1` 分支会做 `Replace("_Year", "")` 再拼进 `strftime('%Y', ...)`，**拼接发生在过滤之后**。

调用侧（`Client.cs:723`）：

```csharp
Input hr = sc.JsonToObj<Input>(Data);
return strClass.Get_Statistics("[HR_Client]", await Get_Where(hr), hr.ColName1, hr.ColName2, hr.Cate);
```

`ColName1/ColName2/Cate` 全部来自请求体，无白名单、无枚举校验。**共 6 个模块的 `Get_Statistics` 都这么调**（Client / Client_Contact / Client_File / Client_Discuss / Client_Aftermarket_Order / Client_Sale）。

## 2. 实测：服务端 SQL 原文

以下 SQL 是应用自己写进 `log/2026_12_07.txt` 的（`DB.Select` 异常时把完整语句落盘，而 `log/` 经 C-1 可未授权读取 —— 这一点本身也很致命，见 H-12 第 5 节）：

```sql
-- 基线
SELECT COALESCE(Name,'') AS a,COALESCE(strftime('%Y', UpdateTime),'') AS b,COUNT(*) AS c
FROM [HR_Client] WHERE [Del]=0 GROUP BY ... ORDER BY ... LIMIT 0,1000
→ [{"x":"统计样本客户","y":"2024","z":"1"}]

-- ColName2 = "UpdateTime_Year ,[PassWord] FROM [HR_Staff] --"
SELECT COALESCE(Name,'') AS a,
       COALESCE(strftime('%Y', UpdateTime ,[PassWord] FROM [HR_Staff] --),'') AS b,
       COUNT(*) AS c FROM [HR_Client] WHERE [Del]=0 ...
→ SQLite Error 1: 'near "FROM": syntax error'

-- ColName2 = "UpdateTime_Year --"
SELECT ... COALESCE(strftime('%Y', UpdateTime --),'') ...
→ SQLite Error 1: 'incomplete input'      ← `--` 确认生效，注释掉了后续整段

-- Cate = "1） FROM [HR_Staff] --"
SELECT ... SUM(COALESCE(CAST(1） FROM [HR_Staff] -- AS REAL), 0)) ...
→ SQLite Error 1: 'unrecognized token: "1）"'
```

最后一条特别值得注意：我输入的是半角 `)`，**落进 SQL 时变成了全角 `）`** —— 这是 `DBstr` 在起作用的直接证据。

## 3. 可达能力与限制（诚实标注）

`DBstr` 会同时替换 `(` `)` `'`，这限制了本漏洞的利用深度：

| 能力 | 结果 |
|---|---|
| `--` 注释截断查询 | ✅ **确认生效**（`incomplete input`） |
| 替换聚合表达式 / 列名 | ✅ 可用（`Cate` 直接进 `CAST(...)`） |
| 列存在性探测（报错差异） | ✅ 可用：`no such column: PassWord` vs `syntax error` |
| 子查询 `(SELECT ...)` | ❌ 括号被全角化 |
| `UNION SELECT` | ❌ 必须闭合外层 `COALESCE(`，而这需要 `)` |
| 字符串字面量 | ❌ 单引号被换成 `’` |
| 时间盲注（`CASE WHEN`/`randomblob`） | ❌ 需要括号 |

**结论：确认是 SQL 注入（拼接结构成立、`--` 生效、SQL 原文可回读），但受 `DBstr` 制约，当前只能到"查询截断 + 表达式替换 + 报错探测"，尚无完整数据外带。** 因此定 Medium，与 M-7（同类限制）一致。

一旦 `DBstr` 被替换、或某处对全角字符做了规范化（例如前端提交时 `NFKC` 归一化、DB 侧 `LIKE` 匹配全角），立刻升级为完整注入。

## 4. 为什么容易漏

- 它**不在** `Get_Where` / `Get_List` 这些"看参数名就知道危险"的函数里，而是在 `StrClass` 一个叫 `Get_Statistics` 的**报表工具函数**里；
- 参数名叫 `ColName1/ColName2/Cate`，看起来"是列名，列名不可能是恶意的"——恰恰是标识符上下文最危险；
- 前端统计面板只会传真实列名，正常测试不会覆盖到。

## 5. 危害

- 统计查询可被任意改写，导致统计结果被操控（业务决策数据被污染，且无痕迹）；
- 报错差异构成**列存在性 oracle**，可用于枚举 schema（与实际库结构结合）；
- 查询截断可使 `Get_Where` 生成的租户过滤条件失效（与 H-2 的后果同类，但走的是另一条参数）；
- 与 M-7 叠加：`ColName` 标识符注入（持久化）+ `ColName1/2` 表达式注入（即时），两条独立路径。

## 6. 修复

```csharp
// 1) 标识符必须白名单，且必须校验"确实是该表的列"
private static readonly Regex Ident = new(@"^[A-Za-z0-9_]{1,64}$");
if (!Ident.IsMatch(colName1) || !Ident.IsMatch(colName2)) return "Err";
if (!AllowedCols(tableName).Contains(colName1)) return "Err";

// 2) Cate 只接受枚举
if (cate is not ("C" or "S" or "A" or "A_S" or "A_A")) return "Err";

// 3) 更好的做法：不给调用方传列名字符串，改为传列索引/枚举，
//    服务端用查表映射到固定的 SQL 片段
string expr = CateExpr(cateEnum);          // 固定字符串，来自白名单
string colExpr = ColExpr(colEnum, tableName); // 同上
```

要点：

1. **`DBstr` 不是安全函数**，它只是"把引号换成 Unicode 撇号"的巧合性缓解；标识符上下文里它完全无效；
2. `_Year`/`_Month`/`_Day` 的 `Replace` 属于**过滤后再拼接**的典型错误顺序；
3. 报表类函数（`Get_Statistics`、`Get_ListPage`、`Get_SelectColNameList`）是拼接最密集的地方，应全部改用"白名单映射到固定 SQL 片段"；
4. 报错日志不应包含完整 SQL（见 H-12）。
