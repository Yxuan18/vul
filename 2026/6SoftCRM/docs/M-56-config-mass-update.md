# M-56 价格配置表省略 `Search` 使 `WHERE` 退化为 `[Del]=0`：任意员工一条请求改全部产品/服务价格

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`；直接影响报价、开单与利润) |
| **漏洞类型** | CWE-862 缺少授权 / CWE-1287 未校验输入的范围（作用域由客户端决定） |
| **前置条件** | 任意已登录账号（普通员工即可，无需 admin） |
| **影响** | 全部产品售价/进价、全部售后服务费用被改成任意值；可造成"卖一件亏一件" |
| **位置** | `src_HRTL_System/HRTL_System/System_Product.cs:246-340`（`Set_Update`）、`System_Sale.cs:140-172`（`Set_Update`）；两者的 `Get_Where` 在无 `Search` 时返回 `[Del]=0` |
| **PCAP** | `pcap/M56-config-mass-update.pcapng`（8.0 KB） |
| **执行日志** | `pcap/M56-config-mass-update.log` |
| **重放脚本** | `probe_M56.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

两个模块的 `Set_Update` 结构完全一致：

```csharp
// System_Product.cs:273
string text4 = "UPDATE [HR_System_Product] SET [Del]=0";        // ← 基线 SET，不是 WHERE
if (input.Data.SellingPrice  != null) text4 += ",[SellingPrice]='"  + sc.DBstr(input.Data.SellingPrice)  + "'";
if (input.Data.PurchasePrice != null) text4 += ",[PurchasePrice]='" + sc.DBstr(input.Data.PurchasePrice) + "'";
...
text4 = text4 + " WHERE " + Get_Where(input);                   // ← 作用域由 request body 决定
d.Add_Del_Update(text4);
```

```csharp
// Get_Where（两个类同一写法）
string text = "[Del]=0";
if (hr.Search != null)                                          // ← 只在传了 Search 时才收窄
{
    if (!string.IsNullOrWhiteSpace(hr.Search.ID))
        text += " AND [ID] IN (" + sc.DBstr(hr.Search.ID) + ")";
    else if (!string.IsNullOrWhiteSpace(hr.Search.KeyWord))
        text += " AND [...] LIKE '%" + sc.DBstr(hr.Search.KeyWord) + "%'";
}
return text;                                                    // ← 不传 Search 就是 "[Del]=0"
```

组装结果：

```sql
-- 传了 Search.ID
UPDATE [HR_System_Product] SET [Del]=0,[SellingPrice]='8888.00' WHERE [Del]=0 AND [ID] IN (1)

-- 没传 Search
UPDATE [HR_System_Product] SET [Del]=0,[SellingPrice]='1.00'    WHERE [Del]=0     ← 全表
```

**`WHERE [Del]=0` 对整张表恒为真。**

## 2. 为什么这比普通的"省略参数"更严重

这条模式本身已被记录过多次（M-9 / M-12 / M-25 / M-32）。**但 `System_Product` 与 `System_Sale` 是价格配置表，改它们的效果不是"数据被改"，而是"下游所有金额计算被污染"**：

| 表 | 字段 | 下游影响 |
|---|---|---|
| `HR_System_Product` | `SellingPrice` | 售价——开单、报价、订单金额 |
| `HR_System_Product` | `PurchasePrice` | 进价——成本、毛利、库存计价 |
| `HR_System_Sale` | `SaleMoney` | 售后服务费用——服务单金额 |

关键在于：**进价与售价可以分别被改成互相矛盾的值。**

## 3. 实测

```
[setup] 调用者 = emp1（普通员工）
[setup] 产品基线: [('P000','1000.00','500.00'), ('P001','2000.00','1000.00'), ('P002','3000.00','1500.00')]
[setup] 服务基线: [('售后服务0','100.00'), ('售后服务1','200.00'), ('售后服务2','300.00')]

========== 一、产品目录（System_Product）==========
-- A. 正常更新（指定 Search.ID）— 只影响一条 --
    True
    结果: [('P000','8888.00'), ('P001','2000.00'), ('P002','3000.00')]

-- B. 省略 Search，把全部产品售价改成 1.00 --
    True
    结果: [('P000','1.00','500.00'), ('P001','1.00','1000.00'), ('P002','1.00','1500.00')]

-- C. 再把全部进价改成 99999.00 --
    True
     P000  售价=      1.00  进价=  99999.00 <<< 卖一件亏一件
     P001  售价=      1.00  进价=  99999.00 <<< 卖一件亏一件
     P002  售价=      1.00  进价=  99999.00 <<< 卖一件亏一件

========== 二、售后服务（System_Sale）==========
-- D. 正常更新（指定 Search.ID）--
    True
    结果: [('售后服务0','777.00'), ('售后服务1','200.00'), ('售后服务2','300.00')]

-- E. 省略 Search，把全部服务费用改成 0.01 --
    True
    结果: [('售后服务0','0.01'), ('售后服务1','0.01'), ('售后服务2','0.01')]
    >>> 全部服务价格被改成 0.01 <<<
```

**两条请求，每次约 40 字节，就把整个产品与服务目录的价格体系改成了"卖即亏"。**

## 4. "卖一件亏一件"为什么值得单独说

这不是夸张。步骤 B + C 组合出的状态是：

- 售价 `1.00`，进价 `99999.00`；
- 系统**没有任何交叉校验**（`SellingPrice >= PurchasePrice`）；
- 开单时按售价计价、按进价计成本，毛利为负。

后果按时间顺序：

1. **新开的单**：全部按 `1.00` 成交，账面无异常（销售看到的价格就是 1.00）；
2. **成本核算**：进价 `99999.00` 进入库存计价，毛利显示为大幅亏损；
3. **财务对账**：收入与成本都对不上，且**因为改动发生在产品目录而非具体订单上，很难定位到"是什么时候被改的"**——这正是 §5 要说的日志问题。

如果攻击者只想造成混乱而不被发现，**只改进价（不改售价）**是更隐蔽的做法：销售端的报价一切正常，只有财务侧的毛利报表出现异常。

## 5. 日志完全不记录改了什么

```csharp
// System_Product.cs Set_Update
await h_Log.Add("修改产品信息");                 // ← 没有 Data

// System_Sale.cs Set_Update
await h_Log.Add("修改售后服务设置");             // ← 没有 Data

// 对比同文件的 Set_Insert
await h_Log.Add("添加售后服务设置 " + Data);     // ← 有 Data
```

`Set_Update` 的日志**既不记录改动内容，也不记录影响行数**。所以：

- 事后审计只能看到"有人修改了产品信息"；
- 看不到改成了什么、改了几条；
- 结合 M-36（日志可伪造）与 M-28/M-29（日志可清空），这类改动**可能完全不留痕迹**。

**"改全表"这个行为本应在日志里一眼可见（影响 3 条 vs 影响 1 条），但因为日志不记行数，它与正常单条修改在审计视角下完全无法区分。**

## 6. 同类站点的完整清单

| 站点 | 参数 | 省略后 | 已记录 |
|---|---|---|---|
| `Staff/Stop` | `Search` | 停用除 admin 外全员 | M-32 |
| `Staff/Delete` | `Search` | 删除全部停用账号 | M-32 |
| `Office_GPSSign/Update` | `ToMe` | 改全员考勤 | M-25 |
| `Office_GPSSign/Delete` | `ToMe` | 删全员考勤 | M-25 |
| `Client/Delete` | `Search` | 软删全部客户 | M-12 |
| `System_Product/Delete` | `Search` | 清空产品目录 | M-9 |
| `System_Product/Update` | `Search` | **改全部价格** | **M-56** |
| `System_Sale/Update` | `Search` | **改全部服务费** | **M-56** |
| `System_Sale/Delete` | `Search` | 清空全部服务 | M-9 |
| `System_Form/ColName_Update` | `FormName` | 可注入任意表 | M-53 |

**这不是十个独立的 bug，而是同一个缺失：`Get_Where` 把"没有筛选条件"实现成"不做筛选"。**

## 7. 为什么容易漏

- `Get_Where` 的默认返回值 `"[Del]=0"` 看起来像"合理的软删过滤"，**不像"授权边界失效"**；
- 正常使用中前端一定传 `Search`（列表页总带着筛选条件），**功能测试永远走不到全表分支**；
- `System_Product/Update` 的"省略 Search"这一面**从未被单独审过**——M-9 覆盖的是 `Delete` 与"无角色检查"，M-12 覆盖的是 `System_Form` 的 `ColName_Update`；
- 日志不记录 `Data` 与影响行数，**所以即使这个改动发生过，事后也难以追溯**；
- "售价与进价之间不校验大小关系"这个点，只有在主动构造出矛盾值之后才会意识到。

## 8. 修复

### 8.1 `Get_Where` 在无有效条件时必须抛错

```csharp
private string Get_Where(Input hr)
{
    if (hr.Search == null)
        throw new ArgumentException("必须提供筛选条件");

    string text = "[Del]=0";
    bool hasCondition = false;
    if (!string.IsNullOrWhiteSpace(hr.Search.ID))      { text += " AND [ID] IN (" + sc.DBstr(hr.Search.ID) + ")"; hasCondition = true; }
    else if (!string.IsNullOrWhiteSpace(hr.Search.KeyWord)) { text += " AND [...] LIKE '%" + sc.DBstr(hr.Search.KeyWord) + "%'"; hasCondition = true; }
    if (!hasCondition)
        throw new ArgumentException("筛选条件不能为空");    // ← 挡住 Search:{} 这个变体
    return text;
}
```

**注意 `Search:{}`（空对象）这个变体**：传空对象可以绕过 `hr.Search == null` 检查，得到与省略完全相同的 `WHERE [Del]=0`。所以只加 `null` 判断不够，必须同时确认"至少有一个有效条件"。

### 8.2 写操作加 admin 门禁

```csharp
case "System_Product":
case "System_Sale":
    if (Command == "Insert" || Command == "Update" || Command == "Delete")
        if (await sc.Get_UserName() != "admin") return "";
    str = await new System_Product().Start(Command, Data);
    break;
```

读侧（`Get_List` / `Get_Content`）与导入（`XLS_In`）可保留给普通员工。

### 8.3 加价格合法性校验

```csharp
// 售价必须 >= 进价，且都必须是合法数值
decimal selling, purchase;
if (!decimal.TryParse(input.Data.SellingPrice, out selling) ||
    !decimal.TryParse(input.Data.PurchasePrice, out purchase))
    return "[{\"Content\":\"价格必须为数字\"}]";
if (selling < purchase)
    return "[{\"Content\":\"售价不能低于进价\"}]";
if (selling <= 0)
    return "[{\"Content\":\"售价必须大于 0\"}]";
```

### 8.4 日志记录影响行数

```csharp
// DB.Add_Del_Update 当前返回 bool，改成返回受影响行数
int affected = d.Add_Del_Update(text4);
await h_Log.Add("修改产品信息，影响 " + affected + " 条：" + Data);
```

**这一处改动的价值超出本条**：它让所有"全表误改"在日志里立刻显形，而不是与单条修改混在一起。

要点：

1. **8.1 是根治**——它同时修掉本报告 10 个同类站点中的 9 个；
2. **8.2 是纵深防御**——即使 8.1 被绕过，admin 门禁仍能挡住普通员工；
3. **8.3 的价值独立于 8.1/8.2**——即使攻击者只改单条（合法路径），也不该允许把进价设成高于售价；
4. **8.4 是唯一能让事后审计发现这类改动的手段**，成本极低。

## 9. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| M-9 | 覆盖了 `System_Product`/`System_Sale` 的 `Delete` 与无角色检查；**本条补充 `Update` 的全表作用域** |
| M-12 | `System_Form/ColName_Update` 的无 `WHERE` 批量更新；本条是价格配置表的同构版本 |
| M-32 / M-25 | 同一模式在人员与考勤上的实例 |
| M-53 | 该模式在标识符位置的表现 |
| M-36 / M-28 / M-29 | 日志可伪造/可清空 → 本条的改动难以追溯 |
| M-42 | 无角色模型 → 普通员工可调这两个模块的写操作 |

**本条与 M-9 的关系需要说清楚**：M-9 已经指出"这两个类零角色检查，普通员工可清空目录"，本条**不重复这一点**，而是补充一个 M-9 未覆盖的独立机制——**即使将来加了角色检查，省略 `Search` 仍会让管理员的一次误操作改掉全表**。两者的修复动作不同：M-9 修的是"谁能调"，本条修的是"调用时能碰多少行"。

## 10. 诚实标注

- 本条**已完整实测**：普通员工 emp1 用 `{"Data":{"SellingPrice":"1.00"}}` 与 `{"Data":{"PurchasePrice":"99999.00"}}` 改掉全部产品价格，用 `{"Data":{"SaleMoney":"0.01"}}` 改掉全部服务费，PCAP 与日志中完整可见；
- **未验证** `Search:{}`（空对象）这个变体——从代码看应得到相同的 `WHERE [Del]=0`，但未实际测试；
- **未验证**开单时是否真的按 `SellingPrice` 计价、按 `PurchasePrice` 计成本（未逐行审阅 `Client_SendProduct_Order` / `Client_Aftermarket_Order` 的取价与成本逻辑），因此"卖一件亏一件"这一后果是基于字段语义与常规 ERP 设计的推断；
- **未验证**产品/服务价格在已开单据中是否有快照——若单据存了价格快照，则历史单不受影响，只有新单受影响；
- 测试用的产品、服务、emp1 账号、测试会话均已清除。
