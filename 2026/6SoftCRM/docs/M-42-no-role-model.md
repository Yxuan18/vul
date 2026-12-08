# M-42 全站不存在角色/权限模型，"管理员"仅是 `userName == "admin"` 字符串比较

| 项 | 值 |
|---|---|
| **严重性** | Critical (CVSS 3.1 估算 8.8 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`；这是全部 19 条越权类条目的共同根因) |
| **漏洞类型** | CWE-862 缺失授权 / CWE-284 访问控制不当 |
| **前置条件** | 任意已登录账号 |
| **影响** | **无法表达任何权限概念**：普通员工可创建新员工账号、增删产品与销售分类、修改他人数据；且无法委托管理权 |
| **位置** | 全站；23 个业务类中 **11 个零角色判断**；数据库 28 张表**无任何角色/权限表** |
| **PCAP** | `pcap/M42-no-role-model.pcapng`（3.1 KB） |
| **执行日志** | `pcap/M42-no-role-model.log` |
| **重放脚本** | `probe_M42.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 现状：23 个业务类，11 个完全没有角色判断

```
Data_IN_OUT.cs                 0
Office_GPSSign.cs              0
Office_Memorandum.cs           0
Staff.cs                       0
System_Cookie.cs               0
System_Form.cs                 0
System_Log.cs                  0
System_Message.cs              0
System_Product.cs              0
System_Sale.cs                 0
System_Search.cs               0
Client_Aftermarket_Order.cs    1
Client_Contact.cs              1
Client_Discuss.cs              1
Client_File.cs                 1
Client_Intention.cs            1
Client_Remind.cs               1
Client_Sale.cs                 1
Client_SendProduct_Order.cs    1
Money.cs                       1
Note.cs                        1
Client.cs                      2
```

注意那 11 个"0"里包含了 `Staff`（员工管理）、`System_Product`（产品）、`System_Sale`（销售分类）、`System_Form`（表结构）、`System_Log`（审计）——**全是本该最需要权限控制的模块**。

那 12 个"1"或"2"，也不代表有角色模型，它们只是：

```csharp
string me = await sc.Get_UserName();
if (me != "admin")
{
    where += " AND ([UserName]='" + me + "' OR [Share]=1)";     // 数据隔离，不是权限
}
```

这是**数据可见性过滤**（"只看自己的客户"），不是**功能权限**（"能不能删客户"）。

## 2. 数据库里没有任何权限表

```
共 28 张表：
  HR_A_Cache, HR_Client, HR_Client_Aftermarket, HR_Client_Aftermarket_Order,
  HR_Client_Contact, HR_Client_Discuss, HR_Client_File, HR_Client_Intention,
  HR_Client_Remind, HR_Client_Sale, HR_Client_SendProduct, HR_Client_SendProduct_Order,
  HR_Money, HR_Note, HR_Office_GPSSign, HR_Office_Memorandum, HR_Staff,
  HR_System_Cookie, HR_System_Form, HR_System_Log, HR_System_Message,
  HR_System_Product, HR_System_Product_GroupIn, HR_System_Product_Parameter,
  HR_System_Sale, HR_System_Search, sqlite_sequence, ...

与角色/权限相关的:  （除 HR_System_Product_GroupIn 属误匹配外）→ 空
```

`HR_Staff` 的列：

```
ID, AccountStatus, UserName, PassWord, Name, Mobile, img, WeiXin,
WeiXin_Validation, WeiXin_Remind, APP_OS, APP_DeviceID, APP_Push,
SystemMessage, UpdateTime, Del
```

**没有 `Role` / `RoleID` / `Purview` / `Dept` 之类的列。** 员工的唯一身份属性是账号名。

## 3. 实测：最低权限员工做了两件管理员才该做的事

```
[emp01 = 普通员工，非 admin]

Staff/Insert（创建新员工账号）
   Data={"UserName":"rogue01","PassWord":"P@ss123","Name":"非法新增"}
   → True
   → 库中新增: ('rogue01', '非法新增')

System_Sale/Insert（新增销售分类）
   Data={"SaleName":"非法分类","SaleMoney":"0"}
   → True
   → 库中新增: (3, '非法分类')
```

**`rogue01` 这个账号立即可以用 `P@ss123` 登录**——emp01 凭空制造了一个可用的账号，而系统里没有任何"谁可以创建账号"的概念。

## 4. 危害

### 4.1 越权无法收口

因为没有角色模型，19 条越权类条目（M-1～M-4、M-8、M-25、M-32～M-34、M-38、M-40 等）的修复只能是"逐个方法加 `if (me != "admin") return;`"。这种修法：

- 新增一个方法就漏一次；
- 无法表达"这个员工可以看全部客户但不能删"这类真实需求；
- 无法表达"部门主管可以管理本部门员工"；
- 无法审计"谁有权做什么"。

### 4.2 无法委托，运营上不可能

真实 CRM 使用场景中，老板必然要委托：让某个人管员工、让某个人管产品目录。当前系统只有两种人——`admin`（全权）和其他人（无管理权）。**唯一的做法是把 `admin` 口令给出去**，这本身就是 H-11（可任意改 admin 口令）风险的来源。

### 4.3 "admin" 是硬编码的魔法字符串

```csharp
if (me != "admin")                 // 出现在 12 个类里
d.Add_Del_Update("... AND [UserName]<>'admin'");    // 出现在 Staff.cs / System_Product.cs
```

- 大小写：`Get_UserName()` 返回 `.ToLower()`，所以 `Admin`/`ADMIN` 都会被识别为真 admin（这是正确行为，但仅因为一处 `.ToLower()`，无其它保障）；
- 无法改名：账号 `admin` 不能重命名，否则系统失去管理员；
- 无法禁用：`Staff.Set_Stop` 里显式写了 `AND [UserName]<>'admin'`，说明"admin 不可停用"是靠散落的字符串常量保证的，不是靠模型。

### 4.4 与已有条目的关系

本报告总体结论开头写的是：

> 系统**没有可用的授权模型**。

M-42 就是这句话的完整证据链。它不是"又一个漏洞"，而是**19 条越权类条目的共同根因**。前面各条记录的是"哪一处漏了"，本条记录的是"为什么必然漏"。

## 5. 为什么容易漏（或者说：为什么容易被当成"设计如此"）

- 系统里确实有 `if (me != "admin")` 这样的代码，**看起来像有权限判断**。要发现它只是"数据可见性"而非"功能权限"，必须逐个方法看它保护的是什么；
- 11 个类完全没有角色判断，但它们的接口在正常使用中只由管理员从界面调用（前端隐藏了菜单）——**功能测试不会发现问题**；
- 数据库设计良好（28 张表、字段齐全、有软删除），表结构看起来"专业"，不容易联想到"缺少权限表"；
- 这是产品定位问题（可能是面向小微企业的轻量产品，刻意简化），容易被归入"设计取舍"而非"安全缺陷"。

**但即使接受"单管理员"的产品定位，也必须做到"非 admin 无法调用管理功能"**——而这一点在 11 个类里完全没有实现。

## 6. 修复

### 6.1 最小可行：加一张角色表 + 统一装饰器

```sql
CREATE TABLE [HR_Role] (
    [ID] INTEGER PRIMARY KEY,
    [Name] TEXT NOT NULL,              -- 管理员 / 主管 / 销售 / 只读
    [Purview] TEXT NOT NULL            -- JSON 数组：["Staff.*","System_Product.*","Client.Read"]
);
ALTER TABLE [HR_Staff] ADD COLUMN [RoleID] INTEGER NOT NULL DEFAULT 3;
```

```csharp
// Data.ashx 分发前统一校验，而不是每个方法各写一遍
switch (FormName)
{
    case "Staff":
        if (!await HasPurview($"{FormName}.{Command}")) return "";   // 统一入口
        str = await new Staff().Start(Command, Data);
        break;
    ...
}
```

### 6.2 关键：把权限判断从"每个方法"提到"分发层"

当前 `Data.ashx` 的分发结构是：

```csharp
if (!string.IsNullOrWhiteSpace(await sc.Get_UserName()))     // 唯一的门禁：已登录
{
    switch (FormName) { case "Staff": ... case "System_Product": ... }
}
```

**这是唯一需要加权限的地方。** 在 `switch` 之前加一次 `HasPurview(FormName, Command)` 判断，就能覆盖全部 23 个类的全部命令——**不需要改任何业务类**。

### 6.3 同时保留数据层归属校验

功能权限（能不能调这个接口）与数据权限（能操作哪几行）是两层，都要有：

| 层 | 现状 | 修复 |
|---|---|---|
| 功能权限 | **完全缺失**（只有 admin 字符串） | 分发层 `HasPurview` |
| 数据权限 | 部分有（`Get_Where` 的 `me OR Share=1`） | 逐方法补齐（M-34/M-40） |

## 7. 为什么这条应该排在修复优先级第一位

| 修复项 | 覆盖条目数 | 工作量 |
|---|---|---|
| **M-42：分发层加 `HasPurview`** | 覆盖全部"功能越权"类（Staff/Product/Sale/Form/Log 的写操作），约 **10 条** | ~50 行 |
| M-30：`System_Form.Get_Where` 的 Numeric 强类型 | 16 个注入点 | ~50 行 |
| M-40：11 个 `Set_Insert` 加归属校验 | 11 个模块 | ~10 行 × 11 |
| M-34：10 个 `Get_Content` 加归属校验 | 10 个模块 | ~10 行 × 10 |

M-42 的修复位于**唯一的收口点**（`Data.ashx` 的 `switch`），一行判断能挡住一整类攻击。这是本报告里"投入产出比最高"的一处。

---

## 附：本条的定位说明

本条与 M-38（非对称授权）、M-40（Insert 无归属）三者是同一件事的三个层次：

| 条目 | 层次 | 一句话 |
|---|---|---|
| **M-42**（本条） | **模型层** | 根本没有权限模型，只有 `== "admin"` |
| **M-38** | **方法层** | 同一类的读/写方法授权不一致 |
| **M-40** | **模板层** | 所有 `Set_Insert` 都缺归属校验 |

**三者的修复顺序应是 M-42 → M-38 → M-40**：先有模型，才谈得上一致性；有了一致性，模板才有意义。
