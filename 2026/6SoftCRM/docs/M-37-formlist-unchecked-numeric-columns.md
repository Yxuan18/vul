# M-37 `Check_Edit` 只校验 `HR_System_Form` 注册过的列 → 全部结构性数值列（`Group`/`Share`/`Flag`）无任何校验

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-89 SQL 注入（数值上下文，绕过校验的设计缺口） |
| **前置条件** | 任意已登录账号 |
| **影响** | `Group` / `Share` / `Flag` 等**结构性列**可注入并作用于全表；M-31（Share）同源但本条给出根因 |
| **位置** | `src_HRTL_System/HRTL_System/System_Form.cs:125-166`（`Check_Edit`）+ 各模块 `Set_Update` 的反射循环 |
| **PCAP** | `pcap/M37-formlist-unchecked-numeric-columns.pcapng`（3.5 KB） |
| **执行日志** | `pcap/M37-formlist-unchecked-numeric-columns.log` |
| **重放脚本** | `probe_M37.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 核心发现：系统里有正则校验，但它覆盖的恰好是"不危险"的那一半

`System_Form.Check_Cate`（`:708`）**确实**对 `Numeric` 做了严格正则：

```csharp
case "Numeric":
    if (Value.Length > 0 && !Regex.IsMatch(Value, "^((\\-{1})?[0-9]+(\\.[0-9]+)?)$"))
    {
        msglist.Add(new Msg { Content = Name + "只能填写数字格式" });
    }
```

这条正则**完全挡得住** `1 WHERE 1=1 --`。所以 `Price` / `ProductNum` / `SaleMoney` / `Moneys` 这些字段是安全的（实测确认）。

**问题在于 `Check_Cate` 的调用入口**——`Check_Edit`（`:125`）：

```csharp
foreach (PropertyInfo propertyInfo in properties)
{
    string ColName = propertyInfo.Name;
    object value = propertyInfo.GetValue(hr);
    if (value == null) continue;

    Obj_System_Form obj = source.Where(a => a.FormName == FormName && a.ColName == ColName && a.Name.Length > 0)
                                .FirstOrDefault();
    if (obj != null)          // ← 只有该列在 HR_System_Form 里注册过，才做校验
    {
        ...
        msglist = Check_Cate(obj.Cate, obj.Name, value.ToString(), msglist);
    }
    // obj == null -> 什么都不做，值原样进入后续的 SQL 拼接
}
```

**凡是 `HR_System_Form` 里没有注册的列，`Check_Edit` 完全跳过。** 而这些未注册的列，恰恰是全部结构性/权限相关的列。

## 2. 哪些列漏了

`probe_M37.sh` 直接从数据库读出：

```
Client_Aftermarket 的 FormList: Notes, Price, ProductEndDate, ProductName, ProductNum, Text1..Text20
Client_SendProduct 的 FormList: Handled, ProductName, ProductNum, Text1..Text20
Client            的 FormList: Name, Notes, UpdateTime, Text1..Text20
```

对比 `Obj_*` 类里的属性，**遗漏的列全是关键列**：

| FormName | 未注册但参与 `Set_Update` 反射循环的列 | 类型 | 后果 |
|---|---|---|---|
| `Client` | **`Share`** | INTEGER | 注入 → 全公司客户转公开（M-31） |
| `Client` | **`Flag`** / `FlagStr` | INTEGER / TEXT | 客户标记可被批量改写 |
| `Client_Aftermarket` | **`Group`** | INTEGER | 产品分组批量篡改 |
| `Client_SendProduct` | **`Group`** | INTEGER | 同上 |

这些列之所以没注册，是因为它们是"系统字段"——产品分组、客户共享位、标记位——**产品设计上不认为它们需要用户填**，所以没进表单配置。但 `Set_Update` 用反射遍历 `Obj_*` 的**全部属性**，包括这些。

## 3. 实测：同一张表，一个字段拦住、另一个字段放行

```
[setup] 2 条售后产品（Group=1 / Group=2）

① Price（在 FormList，Cate=Numeric）
   Data={"ID":"1","Price":"1 WHERE 1=1 --"}
   → [{"Num":1,"Content":"单价只能填写数字格式"}]          ← 被正则拦住 ✓

② Group（不在 FormList）
   Data={"ID":"1","Group":"9 WHERE 1=1 --"}
   → True
   → 改后: [(1,'P1',100.0,9), (2,'P2',200.0,9)]            ← 注入成功，且作用于全表 ✗
```

`Client_SendProduct` 的结果完全一致：`ProductNum` 被拦、`Group` 放行。

## 4. 危害

### 4.1 这是 M-31 的根因，而不是重复

M-31 记录的是 `Client/Update` 的 `Data.Share` 可注入。当时我的解释是"`Share` 是唯一不加引号的数值列"。**本轮找到了更根本的原因**：`Share` 之所以危险，不只是因为它不加引号，而是因为**它同时满足两个条件**——

1. 走无引号分支（`Set_Update` 里的 `?:` 特判）；
2. 不在 `FormList` 里（`Check_Edit` 跳过校验）。

**两个条件缺一不可。** 这就解释了为什么 `Price`（无引号但受校验）和 `Name`（有引号）都不受影响。M-31 是现象，M-37 是判据。

### 4.2 修复者最容易踩的坑

如果开发人员看到 M-31，最自然的反应是"给 `Share` 加个 `TryParse`"。这**只修了一个字段**，而 `Flag`、`Group`、以及未来任何新增的数值列都会重犯。

反过来，如果开发人员看到 `Check_Cate` 里那条 `Numeric` 正则，很可能认为"数值字段已经防住了"——**因为确实有一半字段被防住了**。

这种"部分生效的防御"比完全没有防御更危险：它会在代码审查和渗透测试中制造虚假的安全感。

### 4.3 攻击面判定规则

从本轮开始，判断"某个数值列能不能注入"有了明确判据：

```
能注入 ⟺ (该列在 Set_Update 中走无引号分支) AND (该列不在 HR_System_Form 的对应 FormList 中)
```

按这个判据全仓扫描，得出的清单就是本报告所有数值型 SQLi 的完整集合（M-25/M-27/M-28/M-30/M-31/M-32 + 本条）。

## 5. 修复

```csharp
// 方案 A（推荐）：Set_Update 的反射循环改为显式白名单
private static readonly HashSet<string> ClientWritableCols = new(StringComparer.OrdinalIgnoreCase)
{
    "Name", "Notes", "UpdateTime", "Text1", /* ... */ "Text20"
    // 注意：Share / Flag / Group 不在此列 —— 它们只能由专门的业务方法修改
};

foreach (var p in item.GetType().GetProperties())
{
    if (!ClientWritableCols.Contains(p.Name)) continue;   // 不在白名单 = 一律不拼
    ...
}

// 方案 B（最低成本）：Check_Edit 改为"未注册即拒绝"
if (obj == null)
{
    msglist.Add(new Msg { Content = "字段 " + ColName + " 不在可写列表内" });
    continue;                                              // 而不是 continue 后照常拼接
}
```

要点：

1. **`Set_Update` 用反射遍历全部属性是根因**——它让"新增一个属性"自动变成"新增一个可写列"，而开发者完全不会意识到；
2. **`Check_Edit` 的"未注册即跳过"必须改为"未注册即拒绝"**。当前的语义是"没配置就不管"，应该反过来；
3. `Share` / `Flag` / `Group` 这类列**应该有专门的业务方法**（如 `Set_Share(clientId, bool)`），带自己的权限校验，而不是混在通用的 `Update` 里；
4. **`Check_Cate` 的 `Numeric` 正则是好的，问题在于它被一个 `if (obj != null)` 挡住了**——这类"防御写在正确的位置但被外层条件短路"的缺陷，审查时要专门去找。

## 6. 与 M-31 的关系说明

| 条目 | 视角 | 修复动作 |
|---|---|---|
| **M-31** | 现象：`Data.Share='1 WHERE 1=1 --'` 让 UPDATE 全表生效 | 给 `Share` 强类型 |
| **M-37**（本条） | 判据：为什么 `Share` 能注入而 `Price` 不能 | 改 `Check_Edit` 语义 + 反射白名单 |

**只修 M-31 是不完整的。** 本条的修复能同时关闭 M-31 以及尚未发现的同类（`Flag`、`Group`、以及未来新增的任何数值列）。这也是本报告反复强调的那条方法论的又一例证：**找到"产生漏洞的机制"比找到"一个漏洞"重要得多**。
