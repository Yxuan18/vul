# M-54 低权限员工可读取全公司名册与全部系统配置：没有字段级授权，也没有角色判定

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **漏洞类型** | CWE-213 敏感信息暴露 / CWE-862 缺少授权（读侧） |
| **前置条件** | 任意已登录账号（普通员工） |
| **影响** | 拿到全部员工 UserName（爆破目标清单）、真实姓名、账号状态；拿到 `HR_System_Form` 全表（可据此精确定位可注入列） |
| **位置** | `src/www.Controllers/Data.cs:180-240`（`Get_Index` 无条件返回 `UserList`）；`src_HRTL_System/HRTL_System/System_Form.cs:44-46`（`FormName_Get_List` 无门禁） |
| **PCAP** | `pcap/M54-lowpriv-full-config-and-roster.pcapng`（16.4 KB） |
| **执行日志** | `pcap/M54-lowpriv-full-config-and-roster.log` |
| **重放脚本** | `probe_M54.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 现状：读侧完全没有授权判断

`Data.cs:79` 是唯一的门禁：

```csharp
if (!string.IsNullOrWhiteSpace(await sc.Get_UserName()))     // 已登录 = 放行
{
    switch (FormName) { ... }
}
```

`switch` 里 24 个分支中，**没有任何一个检查调用者是否为 admin**（这也是 M-42 的核心）。写侧的问题已由 M-53 记录；本条记录**读侧**。

### 1.1 `Index` 无条件返回全公司名册

`Data.cs:180-215`：

```csharp
private async Task<string> Get_Index(string Data)
{
    string Cookie_UserName = await sc.Get_UserName();
    ...
    index.UserList = await h_Staff.Get_All();        // ← 全公司员工，无任何过滤
    ...
    index.ClientShare = await h_Form.Get_Value("Other", "ClientShare", "Content");
    index.FormList    = await h_Form.FormName_Get_List(new string[2] { "Other", "Product_Set" });
    ...
}
```

`Staff.Get_All()`（`Staff.cs:255`）：

```csharp
List<Dictionary<string, object>> list2 = h_Cache.P_GetAllStaff();   // SELECT ... FROM [HR_Staff] WHERE [Del]=0
...
obj_Staff.UserName      = ...
obj_Staff.AccountStatus = ...
obj_Staff.Name          = ...
obj_Staff.img           = ...
list.Add(obj_Staff);
```

**全表、无过滤。** 每个已登录用户打开首页都会收到这份名册。

### 1.2 `System_Form/FormName_Get_List` 无门禁

`System_Form.cs:44-46`：

```csharp
case "FormName_Get_List":
{
    StrClass strClass = sc;
    result = strClass.ObjToJson(await FormName_Get_List(new string[1] { Data }));
    break;
}
```

`Data` 直接作为 `FormName` 参数。`FormName_Get_List` 内部查 `P_GetAllForm()`，返回 `HR_System_Form` 中该 `FormName` 的全部行——**包括 `Cate`、`Must`、`Default`、`Content` 这些决定校验行为的字段**。

## 2. 实测

```
[setup] 调用者 emp9 = 普通员工，AccountStatus=启用

-- A. System_Form/FormName_Get_List('Other')  HTTP 200  4750 B  22 行 --
   这是系统的全局配置表，普通员工可完整读取：
     System_Open         功能开关  = Client_Contact,Client_Remind,Client_Intention,Client_Discuss,...
     ClientRepeat        查重字段  = Client$Name
     ClientRepeatMsg     查重提示  = 4
     ClientRepeatLike    查重方式  = 1
     ClientShare         是否共享  = 1

-- B. FormName_Get_List('Client')  3 行字段定义（Cate/Default/Must/Content 全暴露）--
     Name         客户名称   Cate=String     Must=1
     UpdateTime   创建时间   Cate=DateTime   Must=1
     Notes        客户备注   Cate=LongText   Must=0

-- C. Index 接口返回的全公司名册（普通员工可见）--
     UserName=admin   Name=管理员   AccountStatus=启用
     UserName=emp01   Name=小李     AccountStatus=启用
     共 2 名员工，含 UserName / 真实姓名 / 账号状态

   同时返回: ClientShare=1  UserSN=CRM2_709489b353b046e7a224e213ace6874c
```

## 3. 危害：这份数据是其他漏洞的"瞄准镜"

单独看，这条像"信息泄露（Low）"——**但它是本报告中多条高价值攻击的必要前置**：

### 3.1 全公司 UserName 列表 = 爆破与社工的精确目标

M-48 已证实登录**无任何速率限制**、口令哈希是**截断 MD5 无盐**。但爆破需要知道"有哪些账号名"。本条直接给出：

- `UserName`：精确的账号名（大小写、命名规则都对）；
- `Name`：真实姓名（可用于社工话术、也可用于猜口令——很多人用姓名拼音）；
- `AccountStatus`：哪些账号是"启用"（值得攻击）、哪些是"停用"（无价值）。

**M-48 的"18 次/秒、无锁定"遇上本条给出的精确账号名，爆破从"盲试"变成"定向"。**

### 3.2 `HR_System_Form` 全表 = 精确定位可注入列

M-30 / M-37 的注入前提是一个精确的谓词：

> **（该列在 `Set_Update` 里走无引号分支）AND（该列未在 `HR_System_Form` 中注册）**

后半个条件**原本需要盲猜或反编译**。本条让它变成一次 API 调用：

```
GET 效果: FormName_Get_List('Client')  →  返回该表所有已注册列
推理:     未出现在返回结果里的列 = 可注入列
```

实测返回只有 3 列（`Name`/`UpdateTime`/`Notes`），而 `HR_Client` 实际有 26 列（`ClientID/UserName/Share/Flag/Text1..Text20`）——**其余 23 列全部未注册，全部可注入**。

**这条把 M-37 的发现过程从"逆向分析"降级为"调一个接口"。**

### 3.3 功能开关泄露

`Other/System_Open` 暴露了系统启用了哪些模块（联系人、提醒、意向、沟通、售后、发货、销售、资金、备忘、文档）。这让攻击者知道哪些接口有数据、值得打——而不是盲试。

### 3.4 `UserSN` 泄露

`CRM2_709489b353b046e7a224e213ace6874c` —— 这是设备/授权标识。结合附录 F-4 记录的 `HRTL_M/Login.aspx` 用 `HRTL_DeviceID` 做自动登录，这类标识的泄露值得关注（本报告未验证它能否单独用于认证，故不单独定级）。

## 4. 为什么容易漏

- `Get_Index` 是"首页数据聚合"接口，**每次打开系统都会调用**，属于最"正常"的请求，安全测试通常不会去看它的响应体里有什么；
- 前端确实需要 `UserList`（用于"所属人"下拉框、@提醒），所以返回它看起来是功能需要；**问题在于返回了"全部员工"而不是"我需要协作的那些"**；
- `FormName_Get_List` 的字段定义确实需要给前端渲染表格用；**问题在于它不区分"渲染需要的字段"与"配置项的敏感值"**（如 `System_Open`、`ClientShare`、查重规则）；
- 没有角色模型（M-42）意味着"低权限用户"这个概念在系统里不存在——**所以"低权限用户能读到什么"这个问题从未被提出**。

## 5. 修复

### 5.1 `UserList` 应按需裁剪

```csharp
// 不要返回全部员工。至少：
//   - 普通员工：只返回与自己有协作关系的人（同客户/同订单的参与人）
//   - 或返回最小字段集：UserName + Name，不含 AccountStatus
index.UserList = await h_Staff.Get_All_ForPicker();   // 新增：只给 UserName/Name/img
```

`AccountStatus` 对"选人下拉框"毫无用处，是纯粹的泄露。

### 5.2 `HR_System_Form` 的读接口分流

```csharp
// 前端渲染只需：ColName / Name / Cate / Must / Sort
// 不需要：Default / Content（配置值）/ Quick_Search / Read
public async Task<List<Obj_System_Form_Public>> FormName_Get_List_Public(string formName)
```

`Other` 这个 `FormName` 完全是配置项（`System_Open`、`ClientShare`、查重规则），**应该只允许 admin 读取**。

### 5.3 落地角色模型（M-42）

本条是 M-42 在"读侧"的具体表现。修复 M-42 时，`Data.cs` 的 `switch` 应带上权限矩阵：

```csharp
static readonly Dictionary<string, string> ReadRequiresAdmin = new() {
    ["System_Form:Other"]  = "admin",
    ["System_Log"]         = "admin",
    ["System_Cookie"]      = "self",
    ["Staff"]              = "self-or-admin",
    ...
};
```

要点：

1. **5.1 与 5.2 是低成本、可独立交付的**——即使暂时不做角色模型，也能把"全公司名册"和"全局配置"收回来；
2. **不要简单地"对普通员工隐藏 UserList"**——那会破坏 @提醒功能。正确做法是返回裁剪版；
3. `ClientShare` 这个值本身很关键（它决定 M-31 的默认行为），**当前前端也需要它**——但可以让后端在 `Get_Where` 里自己读，不必下发给客户端（这同时修掉了 M-31 的一部分成因）。

## 6. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| M-42 | 本条是"无角色模型"在读侧的落点；M-53 是写侧落点 |
| M-48 | 本条提供精确账号名 → 让无速率限制的爆破从"盲试"变"定向" |
| M-30 / M-37 | 本条提供"哪些列未注册"的完整答案 → 精确制导注入 |
| M-31 | `ClientShare` 的默认值由此泄露 |
| H-11 / C-2 | 拿到 admin 的 UserName 与真实姓名，社工话术更有说服力 |
| 附录 F-4 | `UserSN` / `DeviceID` 类标识的泄露，值得与该条合并评估 |

**本条的定位：它不是"最危险的漏洞"，但它是"让其他漏洞变得容易利用"的乘法项。** 修复它的收益不在它自己，而在于切断 M-48/M-30/M-37 的瞄准镜。

## 7. 诚实标注

- 本条**已实测**：普通员工 emp9 成功读取 `HR_System_Form` 的 `Other`（22 行）与 `Client`（3 行），并拿到全公司名册，PCAP 与日志中完整可见；
- **未验证**：前端是否真的把 `UserList` 展示给所有用户（未逐行审阅 ~6MB 前端 bundle），但这不影响结论——服务端已经下发了这些数据；
- **未验证**：是否有其他入口也返回全量员工信息（`Staff.Get_All` 的调用点未穷举）；
- 定级 Medium 而非 High：这条本身只读，不直接造成破坏；但在本系统的整体攻击链中，它的杠杆作用高于其单独定级；
- 测试用的 emp9 账号与会话已清除。
