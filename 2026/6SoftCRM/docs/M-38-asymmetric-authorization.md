# M-38 授权保护"非对称"——`Insert`/`Get_List` 用了会话身份，`Delete`/`Update` 完全不看归属

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`；作为跨模块的模式性缺陷，影响面远超单点) |
| **漏洞类型** | CWE-862 缺失授权（保护不完整）/ CWE-639 越权 |
| **前置条件** | 任意已登录账号 |
| **影响** | 各模块的 `Delete` / `Update` 分支可操作他人数据；是 M-8 / M-27 / M-32 / M-33 等一系列条目的共同形态 |
| **位置** | `System_Search.cs:74-84`（`Set_Delete`）为代表；`Staff.cs:493`、`System_Product.cs:355`、`System_Sale.cs:170`、`Office_Memorandum.cs:79` 等同类 |
| **PCAP** | `pcap/M38-asymmetric-authorization.pcapng`（2.9 KB） |
| **执行日志** | `pcap/M38-asymmetric-authorization.log` |
| **重放脚本** | `probe_M38.sh` |
| **状态** | 已在本地实例复现（以 `System_Search` 为例，其余同构） |

---

## 1. 核心观察：保护只加在了"先写的两个方法"上

以 `System_Search` 为例，三个方法放在同一个文件里：

```csharp
// ① Set_Insert（:57）—— 正确
private async Task Set_Insert(string Data)
{
    Obj_System_Search hr = sc.JsonToObj<Obj_System_Search>(Data);
    string str = await sc.Get_UserName();               // ← 强制用会话身份，忽略请求体
    string sql = "INSERT INTO [HR_System_Search]([UserName],...) VALUES('" + sc.DBstr(str) + "',...)";
}

// ② Get_List（:88）—— 正确
public async Task<string> Get_List(string FormName)
{
    string UserName = await sc.Get_UserName();          // ← 用会话身份过滤
    var enumerable = Alllist.Where(c => c["UserName"]?.ToString().Trim() == UserName && ...);
}

// ③ Set_Delete（:74）—— 缺失
private async Task Set_Delete(string ID)                // ← ID 就是整个请求体 Data
{
    string sql = "DELETE FROM [HR_System_Search] WHERE [ID]=" + sc.DBstr(ID);
    //                                            ↑ 没有 AND [UserName]=...
}
```

**读和写都做对了，只有删除没做。** 而且在顺序上，`Set_Insert` 和 `Get_List` 是最先实现的两个方法，`Set_Delete` 和 `Set_Update` 是后补的——这不是偶然，而是"新增方法时没有回头检查授权"的典型痕迹。

## 2. 实测

```
[setup] boss 有一条私密搜索方案（内容含"并购底价"关键字）
    [(1, '老板的私密查询', 'boss')]

emp01 自己的 Get_List：
    []                                   ← 正确，看不到 boss 的方案 ✓

emp01 提交 Delete&Data=1：
    响应 200
    after: []                            ← boss 的方案被删除 ✗
```

**同一条数据，读不到但删得掉。** 这个非对称性是最强的诊断信号：它说明代码库里有授权概念，只是没有一致地应用。

## 3. 这个模式在哪些模块重复

按同样形态（`Insert`/`Get_List` 用会话身份、`Delete`/`Update` 用请求体或裸 ID）核对全仓：

| 模块 | Insert | Get_List | Delete | Update | 备注 |
|---|---|---|---|---|---|
| `System_Search` | ✅ 会话 | ✅ 会话 | ❌ 裸 `ID` | — | **本条**，且 Delete 还有数值注入（M-27） |
| `System_Message` | ✅ 系统内调用 | ✅ 会话 | ❌ 裸 `IDList` | ❌ 裸 `IDList` | M-8 / M-29 |
| `Staff` | ✅ | ✅ | ❌ `Get_Where(null)`=全表 | ❌ `Get_Where(null)`=全表 | H-11 / M-32 |
| `System_Product` | ✅ | ✅ | ❌ `Get_Where(null)`=全表 | ❌ `Get_Where(null)`=全表 | M-9 |
| `System_Sale` | ✅ | ✅ | ❌ `Get_Where(null)`=全表 | ❌ `Get_Where(null)`=全表 | — |
| `Office_Memorandum` | ❌ 请求体 `UserName` | ❌ 请求体 `UserName` | ❌ 请求体 `UserName` | ❌ 请求体 `UserName` | M-1 / M-33（整个类都没做） |
| `Client` | ❌ 请求体 `UserName` | ✅ `Get_Where` | ❌ `Get_Where(null)` | ⚠️ 有 `Get_Where` 但 `SET` 侧可注入 | M-31 / M-37 |
| `Client_*` 9 个 | ❌ 不校验 `ClientID` | ✅ `Get_Where` | ✅ `Get_Where` | ✅ `Get_Where` | M-4 / M-34 |

**规律的形状很清楚**：`Get_List` 几乎全部做对了（因为它是每个模块最先写的、最常调的方法），而 `Delete` / `Update` / `Insert` 的错误率显著更高。

## 4. 危害

### 4.1 破坏性操作的错误率高于读取性操作

这是最值得关注的分布特征：

| 操作类型 | 授权正确率 | 出错时的后果 |
|---|---|---|
| `Get_List`（读列表） | 高（10/11 模块正确） | 信息泄露 |
| `Get_Content`（读详情） | **低（0/10 正确）** | 信息泄露（M-34） |
| `Insert` | 中 | 数据污染、伪造（M-4 / M-26） |
| `Update` | 低 | **数据篡改**（M-31 / M-32） |
| `Delete` | **低** | **数据销毁**（M-8 / M-27 / M-32 / 本条） |

**越是破坏性的操作，授权越不可靠。** 这与"开发时先做功能、权限后补、补的时候遗漏"的演进模式完全吻合。

### 4.2 审计时的陷阱

审查者打开 `System_Search.cs`（只有 105 行），看到：

- `Set_Insert` 用了 `sc.Get_UserName()` → "有授权概念"
- `Get_List` 用了 `sc.Get_UserName()` → "确实是按用户隔离的"
- `Set_Delete` 只有一个 `ID` 参数，8 行代码 → "简单直接"

**三处放在一起看，前两处的正确性会让人下意识推断第三处也正确。** 这是我本轮最容易犯的判断错误，也是 M-27 首轮被低估的原因（当时把它归类为"注入"，而没有同时识别出"无归属校验"这一面）。

### 4.3 与"零授权模型"的关系

本报告总体结论说"系统没有可用的授权模型"。**本条是对该结论的精确化**：不是完全没有，而是**有零散的、不一致的授权实践**。

这比"完全没有"更难修——因为没有统一的抽象层可以补齐，必须逐个方法核对；也更容易误判——因为随手抽一个方法看往往是对的。

## 5. 修复

### 5.1 立即：把会话身份作为数据访问层的隐式条件

```csharp
// DB 层增加"当前用户"上下文，所有写操作默认带上归属条件
public int DeleteOwned(string table, string ownerColumn, string id)
{
    string me = CurrentUser;                       // 由调用链注入，不由参数传
    string sql = me == "admin"
        ? $"DELETE FROM [{table}] WHERE [ID]=$id"
        : $"DELETE FROM [{table}] WHERE [ID]=$id AND [{ownerColumn}]=$me";
    // 参数化执行；若影响行数 0 且 me != admin，记录"越权尝试"
}
```

关键点：**归属条件不能再由每个方法的作者自己记得加**。

### 5.2 短期：给每个类做一次"三方法一致性检查"

对每个业务类，把 `Insert` / `Get_List` / `Get_Content` / `Update` / `Delete` 五个方法的授权代码摘出来并排列出，看哪些用了 `Get_UserName()`、哪些没用。**这个检查可以机械完成，不需要理解业务逻辑。**

本轮统计的 11 个模块 × 5 个方法中，不一致的组合超过 30 处。

### 5.3 长期：引入角色与数据权限模型

```csharp
// 现状：只有字符串比较
if (userName != "admin") { where += " AND [UserName]='" + me + "'"; }

// 应改为：声明式权限
[RequirePermission("Client.Delete")]
[ScopeTo("Client.OwnerUserName")]
public Task Delete(string id) { ... }
```

## 6. 本条的定位

本条**不是"又一个越权漏洞"**，而是对已有条目（M-8 / M-27 / M-32 / M-33 / M-9 / M-11）的**模式性归纳**。它的价值在于给出一个可机械执行的审计方法：

> **对每个业务类的每对"读/写"方法，比较它们是否都调用了 `sc.Get_UserName()`。**
> 只有读用了、写没用的，就是一条越权漏洞。

按这个方法重新扫描，本报告里约 18 条 IDOR/越权类条目都能在一次遍历中全部找出——比逐个 `case` 试要快得多，也不依赖对业务的理​解。

## 7. 与 M-27 的关系（自我修正）

M-27 我记录了两件事：`[ID]=` 的数值注入、以及堆叠注入清空审计日志。**当时我把"无归属校验"作为次要危害一笔带过。**

本轮重新审视：`System_Search/Delete` 的**首要**问题其实是"emp01 能删 boss 的方案"——注入只是让它从"删一条别人的"升级为"删全部的"。两者是**独立的两条**，不应合并。本条把"无归属"这一面单独提出，并说明它在全仓的系统性。
