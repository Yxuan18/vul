# M-30 `System_Form.Get_Where` 的 Numeric 分支无限定拼接 → 筛选器注入，读→写全通

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-89 SQL 注入（数值上下文，位于共用筛选器构造函数） |
| **前置条件** | 任意已登录账号 |
| **影响** | 8 个业务字段的区间筛选可被注入；**同一 `Get_Where` 同时喂 `SELECT`/`UPDATE`/`DELETE`**，故读注入必然带来批量软删 |
| **位置** | `src_HRTL_System/HRTL_System/System_Form.cs:441-455`（`Get_Where<T>` 的 `case "Numeric"`） |
| **PCAP** | `pcap/M30-form-numeric-filter-injection.pcapng`（18.5 KB） |
| **执行日志** | `pcap/M30-form-numeric-filter-injection.log` |
| **重放脚本** | `probe_M30.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Form.Get_Where<T>` 是全站所有"列表筛选"的**共用构造函数**——11 个 `Client_*` 模块、`Money`/`Note`、`System_Product`、`System_Sale`、`Staff`、`Office_GPSSign` 都通过它把请求体里的筛选条件转成 SQL `WHERE` 片段。

它的 `Numeric` 分支（`System_Form.cs:441-455`）：

```csharp
case "Numeric":
{
    object value = Search.GetType().GetProperty(item.ColName + "A").GetValue(Search);
    if (value != null && value.ToString().Length > 0)
    {
        where = where + " AND COALESCE(CAST(" + Prefix + "[" + item.ColName + "] as REAL),0) >= "
                      + sc.DBstr(value.ToString());                      // ← 数值位置，无引号
    }
    object value2 = Search.GetType().GetProperty(item.ColName + "B").GetValue(Search);
    if (value2 != null && value2.ToString().Length > 0)
    {
        where = where + " AND COALESCE(CAST(" + Prefix + "[" + item.ColName + "] as REAL),0) <= "
                      + sc.DBstr(value2.ToString());                     // ← 同上
    }
    break;
}
```

`DBstr` 只替换 `\ ' ( )` 与 `Trim()`。在**没有引号包裹的数值位置**，它一个字符都不影响 —— 空格、`OR`、`--`、`;`、子查询全部原样进入 SQL。

对比同函数里 `DateTime`/`Date` 分支（`:428-436`）用了 `Convert.ToDateTime(...)` 强制类型，`Numeric` 分支反而**没有** `Convert.ToDecimal`——这是全函数唯一漏掉的一处类型强制。

## 2. 8 个可达字段

`HR_System_Form` 中 `Cate='Numeric'` 的记录（`probe_M30.sh` 已列出）：

| FormName | ColName | 含义 |
|---|---|---|
| `Client_Aftermarket` | `ProductNum` / `Price` | 售后数量 / 单价 |
| `Client_Intention` | `ProductNum` / `Price` | 意向数量 / 预算 |
| `Client_Sale` | `SaleMoney` | 销售费用 |
| `Client_SendProduct` | `ProductNum` | 发货数量 |
| `Money` | `Moneys` | 回款金额 |
| `Note` | `Moneys` | 应收金额 |

8 个字段 × 每个字段的 `A`（下界）与 `B`（上界）→ **16 个独立注入点**，分布在 8 个业务模块的 `Get_List` / `Get_Statistics` / `Update` / `Delete` 全部分支上。

## 3. 实测

### 3.1 读：筛选器失效，跨租户返回

```
[setup] S1=100 属 emp01，S2=200 属 boss

SaleMoneyA=500           → TotalCount = 0     （正常，无此金额）
SaleMoneyA=0 OR 1=1 --   → TotalCount = 2     （筛选失效，全部返回）
```

`emp01` 自己的名下只有 S1，但注入后返回 2 条 —— 其中 S2 属于 `boss`。注意这条路径**连 H-2 的 `Search.Share` 注入都不需要**，走的是完全合法的区间筛选参数。

### 3.2 写：同一注入点直接批量软删

`Client_Sale.Set_Delete`（`Client_Sale.cs:464-466`）：

```csharp
string text = "SELECT A.[SaleID] FROM [HR_Client_Sale] A LEFT JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID] WHERE " + await Get_Where(hr);
string sql  = "UPDATE [HR_Client_Sale] SET [Del]=1 WHERE [SaleID] IN (" + text + ")";
```

同一次注入 `SaleMoneyA=0 OR 1=1` 提交到 `Command=Delete`：

```
    注入前: [(1,'S1',100,'销售A',Del=0), (2,'S2',200,'销售B',Del=0)]
    注入后: [(1,'S1',100,'销售A',Del=1), (2,'S2',200,'销售B',Del=1)]
```

**一条请求软删全公司销售记录，含 boss 的。** 载荷里不需要 `)` 闭合 —— 应用自己在 `IN (` 后面补了右括号，`0 OR 1=1` 正好构成合法表达式。

### 3.3 为什么这是"读注入必然产生写注入"

`Get_Where` 的返回值被喂给三类语句：

| 消费方 | 示例 |
|---|---|
| `SELECT` | `Client_Sale.cs:528`（`Get_List`）、`:594`（`Get_Statistics`） |
| `UPDATE` | `Client_Sale.cs:413`（`Set_Update`） |
| `DELETE` / 软删 | `Client_Sale.cs:464`（`Set_Delete`） |

这不是巧合，而是**同一个 WHERE 片段复用**的自然结果。审计时若只测了 `Get_List`，会得出"仅信息泄露"的中危结论；一旦跟进到 `Delete`，严重性立刻跳到 High。这与 H-2 → H-13 的关系完全同构。

## 4. 危害

- **跨租户批量软删**：任意员工可清空全公司销售、售后、意向、发货、回款、应收记录；
- **8 个模块 16 个点，覆盖面远超单点注入**：M-27/M-28 是"某几个 Delete 分支"，M-30 是"所有列表模块的筛选参数"，属于基础设施级缺陷；
- **`Money` / `Note` 被批量软删 = 财务账目消失**，且这类软删在前端表现为"金额页空了"，极易被当成数据异常而非攻击；
- **同时是 oracle**：区间比较的布尔真/假可探测任意 REAL 列取值（与 M-20 的 oracle 性质相同，但入口更隐蔽）；
- 与 M-29/M-27/M-28 叠加可完成"破坏 + 清痕"闭环。

## 5. 修复

`Get_Where` 是整个模块的公共入口，改一处即覆盖 8 个模块：

```csharp
case "Numeric":
{
    object value = Search.GetType().GetProperty(item.ColName + "A").GetValue(Search);
    if (value != null && decimal.TryParse(value.ToString(), NumberStyles.Any, CultureInfo.InvariantCulture, out var lo))
    {
        where = where + " AND COALESCE(CAST(" + Prefix + "[" + item.ColName + "] as REAL),0) >= "
                      + lo.ToString(CultureInfo.InvariantCulture);      // 已确认为数字，安全
    }
    // B 分支同理
    break;
}
```

要点：

1. **类型强制是唯一正确的修法**——`DBstr` 在这类位置没有任何防护能力，不要指望"再加强一下 DBstr"；
2. **`DateTime` 分支已有 `Convert.ToDateTime`，`Numeric` 漏了**——这类"同函数内各分支防御强度不一致"是最常见的漏审形态，应逐分支核对；
3. **`Multistage_Select` / `Select` / `String` 等分支虽然没有注入，但同样缺白名单**，建议一并加"值必须属于该列的实际取值范围"校验；
4. **更需要的是把 `Get_Where` 从"拼 SQL 字符串"改为"产出 `(sqlFragment, parameters)` 二元组"**，从根上消灭这个模式。

## 6. 与已有条目的关系

| 条目 | 关系 |
|---|---|
| H-2 | `Search.Share` 注入（`Client.Get_Where` 内联的那个分支），跨租户读 |
| H-13 | H-2 的写侧（`Transfer`） |
| **M-30** | **`System_Form.Get_Where` 的 `Numeric` 分支**，与 H-2 平级的另一条独立注入路径，覆盖面是 8 个模块 × 2 个边界 |
| M-14 | `Get_Statistics` 的 `ColName`/`Cate` 表达式注入（标识符上下文），与 M-30 的数值上下文并列 |

四者是同一根因（**无参数化查询**）的四个不同上下文：值-引号内（已缓解）、值-数值位（**H-2 / M-30，未缓解**）、标识符位（M-14，未缓解）、`ORDER BY` 位（M-21，未缓解）。修复必须按上下文分别处理，不能靠单一的 `DBstr`。
