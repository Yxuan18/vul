# M-32 `Staff/Stop` 的作用域由请求体决定 → 普通员工一条请求停用全公司 + 全部客户强制易主

| 项 | 值 |
|---|---|
| **严重性** | Critical (CVSS 3.1 估算 9.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-862 缺失授权 / CWE-639 越权修改（作用域由请求体控制） |
| **前置条件** | 任意已登录账号 |
| **影响** | ① 除 `admin` 外**全员账号被停用**（无法登录）；② **全公司客户 `UserName` 被改写为攻击者**（真正易主，非共享）；③ 所有人的列表偏好被物理删除 |
| **位置** | `src_HRTL_Staff/HRTL_Staff/Staff.cs:512-538`（`Set_Stop`），作用域来自 `:606-634`（`Get_Where`） |
| **PCAP** | `pcap/M32-staff-stop-mass-takeover.pcapng`（1.8 KB） |
| **执行日志** | `pcap/M32-staff-stop-mass-takeover.log` |
| **重放脚本** | `probe_M32.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Staff.Set_Stop`（`Staff.cs:512-538`）一次执行三条语句，**三条的范围全部来自同一个 `Get_Where(input)`**：

```csharp
private async Task Set_Stop(string Data)
{
    Input input = sc.JsonToObj<Input>(Data);
    if (input.Data != null && input.Data.UserName != null)
    {
        string userName = input.Data.UserName;                       // ← "客户改归属到谁"

        string text = "SELECT [UserName] FROM [HR_Staff] WHERE [AccountStatus]='启用' AND [UserName]<>'admin' AND "
                    + Get_Where(input);                               // ← 要停用谁（由 Search 决定）

        string sql = "UPDATE [HR_Client] SET [UserName]='" + sc.DBstr(userName)
                   + "' COLLATE NOCASE WHERE [UserName] COLLATE NOCASE IN (" + text + ")";   // ① 客户易主
        d.Add_Del_Update(sql);

        sql = "DELETE FROM [HR_System_Cookie] WHERE [UserName] COLLATE NOCASE IN (" + text + ")";  // ② 删偏好
        d.Add_Del_Update(sql);

        sql = "UPDATE [HR_Staff] SET [AccountStatus]='停用' WHERE [UserName] COLLATE NOCASE IN (" + text + ")";  // ③ 停用
        d.Add_Del_Update(sql);
    }
}
```

`Get_Where`（`:606`）的初值是 `"[Del]=0"`，只有 `hr.Search != null` 时才追加条件：

```csharp
string text = "[Del]=0";
if (hr.Search != null) {
    if (!string.IsNullOrEmpty(hr.Search.ID))       text += " AND [ID] IN (...)";
    if (!string.IsNullOrEmpty(hr.Search.AccountStatus)) ...
    if (!string.IsNullOrEmpty(hr.Search.UserName)) text += " AND [UserName]='...' COLLATE NOCASE";
    if (!string.IsNullOrEmpty(hr.Search.KeyWord))  ...
}
return text;
```

**省略 `Search` 整个字段，`WHERE` 就退化成 `[Del]=0` —— 全表。** 而外层 `if` 只要求 `Data.UserName` 非空，不要求 `Search` 存在。

整个 `Staff` 类**零角色检查**（`grep -c '"admin"' Staff.cs` = 0，唯一的 `'admin'` 是 SQL 里的 `[UserName]<>'admin'` 字面量，用来保护 admin 自己不被停用——这反而说明开发者知道这是"批量操作"）。

## 2. 实测

```
[setup] 4 名员工全部「启用」，4 个客户分属 4 人
   员工: [('boss','启用'), ('emp01','启用'), ('sale1','启用'), ('sale2','启用')]
   客户: [('C1','小李客户','emp01'), ('C2','老板客户','boss'),
          ('C3','销售一客户','sale1'), ('C4','销售二客户','sale2')]
   他人偏好: [('boss','ShowCol$:$Client'), ('sale1',...), ('sale2',...)]

emp01（最低权限）→ FormName=Staff&Command=Stop
                    Data={"Data":{"UserName":"emp01"}}      ← 注意没有 Search 字段

   员工: [('boss','停用'), ('emp01','停用'), ('sale1','停用'), ('sale2','停用')]
   客户: [('C1','小李客户','emp01'), ('C2','老板客户','emp01'),
          ('C3','销售一客户','emp01'), ('C4','销售二客户','emp01')]
   他人偏好: []
```

三件事在一条请求里全部完成。

## 3. 危害

### 3.1 业务完全瘫痪

除 `admin` 外**所有账号 `AccountStatus='停用'`**。登录 SQL（`Staff.cs:133`）带 `AND [AccountStatus]='启用'`，所以所有员工**当场无法登录**，包括老板、销售、财务。而恢复路径 `Staff/Start` 同样是零角色检查的批量接口——但管理者第一反应是"系统坏了"，不会想到去调一个内部 AJAX 接口。

### 3.2 客户真正易主（比 H-13 更彻底）

`UPDATE [HR_Client] SET [UserName]='emp01'` 是**改写归属字段**，不是设共享位：

| 漏洞 | 效果 | 可否被察觉 |
|---|---|---|
| M-31（`Share=1`） | 客户"公开"，原所有者仍是原所有者 | 列表里 Share 列变化 |
| H-13（`Transfer`） | 客户改归属，但走的是正常转移逻辑（有日志、有通知） | 有转移记录 |
| **M-32（`Stop`）** | **客户改归属，走的是"停用员工"流程** | **管理员只会理解为"停用员工时系统把客户转给了操作者"，是设计要求** |

`Set_Stop` 的设计意图是"员工离职时把他的客户转给别人"——**这正是本漏洞最危险的地方：它把一次全公司范围的资产掠夺伪装成了一个完全合法的人事流程**。日志里写的是"停用员工账号"，没有任何异常。

### 3.3 抹掉所有人的工作环境

`DELETE FROM [HR_System_Cookie] WHERE [UserName] IN (...)` 物理删除所有人的列表视图、排序偏好、快捷入口配置。结合 M-21（`ListSort` 持久化注入）的读取路径，这条删除同时**清除掉了 M-21 攻击者自己留下的痕迹**——因为注入载荷正是存在 `HR_System_Cookie` 里的。

### 3.4 与已有条目的组合

1. **M-32** 停用全员 + 客户易主（本条）；
2. 此时全公司只剩攻击者和 `admin`，`admin` 若也不活跃则攻击者独占；
3. **H-11** 改 `admin` 口令 → 唯一能恢复的人也被顶掉；
4. **M-27 / M-28 / M-29** 清审计日志、清站内信；
5. 完成：**全公司客户归攻击者、全员被踢、无任何可追溯记录、管理员密码失效**。

这不是理论推演——上述每一条都在本报告中有独立 PCAP。

## 4. 为什么容易漏

- **量产级误判**：`Set_Stop` 看起来是"停用某个员工"的单条操作，`Data.UserName` 让人以为它是"目标员工"；实际上它是"客户转给谁"，**目标范围藏在 `Search` 里**——两个参数的名字与作用完全错位；
- **H-11 已覆盖 `Staff` 类**，容易认为该类已审完。但 H-11 测的是 `Command=Update` 的改密路径，`Stop`/`Start`/`Delete` 是三个独立入口，每个都有自己的作用域逻辑；
- **`[UserName]<>'admin'` 这个字面量**看起来像"权限保护"，读代码时容易产生"这里有安全考虑"的安心感，实际上它只保护一个账号；
- **`Set_Delete`（`:493`）是同一模式**：`DELETE FROM [HR_Staff] WHERE [UserName] IN (SELECT ... WHERE [AccountStatus]='停用' AND [UserName]<>'admin' AND <Get_Where>)` —— 省略 `Search` 就删掉全部已停用员工，**连账号记录带历史一起物理删除**（`HR_Staff` 无软删除）。`Set_Start`（`:539`）同理可批量启用。**三个入口必须一起修**。

## 5. 修复

```csharp
private async Task Set_Stop(string Data)
{
    if (await sc.Get_UserName() != "admin") { await h_Log.Add("越权尝试：停用员工"); return; }

    Input input = sc.JsonToObj<Input>(Data);

    // 1) 作用域必须显式给出，不允许退化为全表
    if (input.Search == null || string.IsNullOrWhiteSpace(input.Search.UserName))
        { await h_Log.Add("拒绝：停用员工的 Search 为空"); return; }

    // 2) 目标只能是单个人，且强类型/白名单
    string target = input.Search.UserName.Trim();
    if (target == "admin") return;
    if (!await StaffExists(target)) return;

    // 3) 接收方必须是真实存在的启用员工
    if (!await StaffExists(input.Data.UserName)) return;

    // 4) 全部参数化，且加事务（三条语句要么全成要么全不成）
    using var tx = d.BeginTransaction();
    ...
}
```

要点：

1. **"作用域参数缺失时不得退化为全表"** 是本条的核心修复。`Get_Where` 返回 `"[Del]=0"` 这个设计本身就危险——所有调用方都必须自己记得加条件。应改为：调用方传入的 `Search` 为 `null` 时**抛异常**，而不是返回全表条件；
2. **`Set_Start` / `Set_Delete` 同样处理**（`Staff.cs:539` / `:493`）；
3. **这类"批量操作 + 零角色检查"应统一加 admin 门禁**——停用、启用、删除员工在任何 CRM 里都不该是普通员工可做的；
4. **`Data.UserName` 这个字段名建议改名**（如 `TransferToUserName`），命名误导是这条被漏审的直接原因。

## 6. 同类模式普查

`grep -n 'WHERE " + Get_Where' ` 全仓还有以下"作用域由请求体决定"的写操作：

| 位置 | 语句 | 缺 Search 时的后果 |
|---|---|---|
| `Staff.cs:521` | `UPDATE [HR_Client] SET [UserName]=...` | 全公司客户易主（**本条**） |
| `Staff.cs:524` | `DELETE FROM [HR_System_Cookie]` | 全员偏好清空（**本条**） |
| `Staff.cs:527` | `UPDATE [HR_Staff] SET [AccountStatus]='停用'` | 全员停用（**本条**） |
| `Staff.cs:498` | `DELETE FROM [HR_Staff]` | 全部已停用员工被物理删除 |
| `Staff.cs:542` | `UPDATE [HR_Staff] SET [AccountStatus]='启用'` | 全员启用（含已离职者） |
| `System_Product.cs:364` | `DELETE FROM [HR_System_Product]` | 产品目录清空（M-9 已有 PCAP） |
| `System_Sale.cs:177` | `UPDATE [HR_System_Sale] SET [Del]=1` | 销售分类清空 |
| `System_Form.cs:711` | `UPDATE [HR_Client] SET [Share]=` | 见 M-12 |

**这 8 处是同一个设计缺陷的 8 个实例**：`Get_Where(null)` 返回 `"[Del]=0"`。修复应落在 `Get_Where` 本身，而不是逐个调用点加判断。
