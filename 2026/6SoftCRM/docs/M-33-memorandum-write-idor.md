# M-33 `Office_Memorandum/Update` 的 `UserName` 取自请求体 → 任意改写/物理删除他人私人备忘

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-639 越权访问（写/删侧）/ CWE-862 缺失授权 |
| **前置条件** | 任意已登录账号 + 知道目标员工账号与备忘日期 |
| **影响** | 覆盖或**物理删除**任意员工在任意日期的私人备忘录，不可恢复 |
| **位置** | `src_HRTL_Office/HRTL_Office/Office_Memorandum.cs:79-106`（`Set_Update`） |
| **PCAP** | `pcap/M33-memorandum-write-idor.pcapng`（3.2 KB） |
| **执行日志** | `pcap/M33-memorandum-write-idor.log` |
| **重放脚本** | `probe_M33.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 与 M-1 的关系：同源，不同面，危害差一级

M-1 已记录 `Office_Memorandum` 的 `Get_List` 用请求体里的 `UserName` 作为过滤条件（`Office_Memorandum.cs:118`），结论是"可越权**读**他人备忘"，定 Medium。

本轮发现 **`Set_Update` 用的是同一个 `obj_Office_Memorandum.UserName`**，但那里的分支结构让它更严重：

```csharp
private async Task Set_Update(string Data)
{
    Obj_Office_Memorandum obj = sc.JsonToObj<Obj_Office_Memorandum>(Data);
    if (string.IsNullOrWhiteSpace(obj.Memorandum_Date)) { /* 校验 */ }

    string sql;
    if (!string.IsNullOrWhiteSpace(obj.Memorandum))
    {
        // ① 先查该 (日期, 用户名) 是否存在
        sql = "SELECT [ID] FROM [HR_Office_Memorandum] WHERE [Memorandum_Date]='" + sc.DBstr(obj.Memorandum_Date)
            + "' AND [UserName]='" + sc.DBstr(obj.UserName) + "' COLLATE NOCASE";
        // ② 不存在则 INSERT，存在则 UPDATE —— 两条都用请求体的 UserName
        sql = (list2 == null || list2.Count <= 0)
            ? ("INSERT INTO [HR_Office_Memorandum]([Memorandum_Date],[Memorandum],[UserName]) VALUES('" + ... + "','" + ... + "','" + sc.DBstr(obj.UserName) + "' COLLATE NOCASE)")
            : ("UPDATE [HR_Office_Memorandum] SET [Memorandum]='" + sc.DBstr(obj.Memorandum)
               + "' WHERE [Memorandum_Date]='" + sc.DBstr(obj.Memorandum_Date)
               + "' AND [UserName]='" + sc.DBstr(obj.UserName) + "' COLLATE NOCASE");
    }
    else
    {
        // ③ Memorandum 留空 = 删除
        sql = "DELETE FROM [HR_Office_Memorandum] WHERE [Memorandum_Date]='" + sc.DBstr(obj.Memorandum_Date)
            + "' AND [UserName]='" + sc.DBstr(obj.UserName) + "' COLLATE NOCASE";
    }
```

三条语句的 `[UserName]` **全部来自请求体**，从来没有和 `await sc.Get_UserName()` 比对过。

**`Memorandum` 留空就删** 这个设计让"删除"成为最省事的一条请求：不需要知道内容，不需要读出 ID，只要知道日期即可。而 `HR_Office_Memorandum` **没有软删除字段**，`DELETE` 是物理的。

## 2. 实测

```
[setup] boss 在 2024-01-01 有一条私人备忘
    [(1, '2024-01-01', '老板并购底价：不超过 3000 万', 'boss')]

① emp01 → Command=Update，Data={"Memorandum_Date":"2024-01-01",
                                 "Memorandum":"【已作废】无需跟进","UserName":"boss"}
    → True
    [(1, '2024-01-01', '【已作废】无需跟进', 'boss')]        ← 内容被替换，UserName 仍是 boss

② emp01 → Command=Update，Data={"Memorandum_Date":"2024-01-01",
                                 "Memorandum":"","UserName":"boss"}
    → True
    []                                                      ← 物理删除，不可恢复
```

（日志中备忘内容显示为 `%XX` 转义序列，是该接口对 `Data` 做了 `Uri.UnescapeDataString` 后的落库表现，不影响结论——`Memorandum` 字段内容确实被改写，删除后确实为空。）

## 3. 危害

- **篡改而非仅是删除**：可以把别人的备忘改成任意内容，用于栽赃、误导决策。例如把"并购底价 3000 万"改成"底价 8000 万"，或把"不可接受条款"改成"已确认可接受"；
- **物理删除、不可恢复**：`HR_Office_Memorandum` 无 `Del` 字段，也没有备份接口。备忘录是员工个人记录客户线索、待办、谈判要点的地方，删除即永久丢失；
- **删除门槛极低**：只要知道**日期**（默认就是今天），`Memorandum` 留空即可。攻击者不需要知道目标员工写了什么；
- **批量性**：`Memorandum_Date` 可任意指定，逐日提交即可清空某人多年备忘；
- **完全无痕**：日志只写 `"更新备忘录《" + obj.Memorandum_Date + "》"`（`Office_Memorandum.cs:99`），**不含操作者、不含目标用户、不含操作类型**，事后无法区分是本人操作还是越权操作。

## 4. 为什么容易漏

- M-1 已经把 `Office_Memorandum` 列进报告，标了"可越权读/删"，容易认为已覆盖。但 M-1 主体讲的是 `Get_List`（读）和 `Get_Content`（按 ID 取），**`Set_Update` 的"留空即删"分支没有被单独验证**；
- `Set_Update` 里那个 `if (非空) UPDATE else DELETE` 的三元分支，读代码时注意力会集中在"分支逻辑"上，反而忽略了 `UserName` 的来源；
- 这是 `Office_*` 系列里唯一有写接口的类（`Office_GPSSign` 的写接口是另一种形态，见 M-25），模块小、外部表少，容易被低优先级处理；
- `OFFICE` 类的小巧（149 行）反而降低了警惕——通常"越小的类越安全"的直觉在这里失效。

## 5. 修复

```csharp
private async Task Set_Update(string Data)
{
    Obj_Office_Memorandum obj = sc.JsonToObj<Obj_Office_Memorandum>(Data);
    string me = await sc.Get_UserName();

    // 1) 身份只能来自会话，忽略请求体的 UserName
    obj.UserName = me;

    // 2) 日期强校验，避免拼进 SQL
    if (!DateTime.TryParseExact(obj.Memorandum_Date, "yyyy-MM-dd",
            CultureInfo.InvariantCulture, DateTimeStyles.None, out var day))
        { await h_Log.Add("非法备忘日期"); return; }

    // 3) 参数化，并把"空内容=删除"改为独立 Command，避免误操作
    //    Command=Update  只做 UPSERT
    //    Command=Delete  显式删除，并在日志中记录
}
```

要点：

1. **`obj.UserName = me;` 这一行就能堵住越权**——但必须配合"不要信任请求体任何身份字段"的全局约定；
2. **"留空即删"应拆成独立 Command**：隐式删除既容易误操作（前端字段丢失时静默删数据），也让审计日志无法区分意图；
3. **日志必须记录操作者**：当前 `h_Log.Add("更新备忘录《日期》")` 完全没有可追溯信息，应改为 `"更新备忘录 UserName=..., Date=..., 由 me 操作"`；
4. 与 **M-1** 一起修：M-1 的 `Get_List` 同样应改用会话身份，而不是接受 `input.UserName`。

## 6. 同一模式的其他实例

`obj.UserName` / `input.UserName` 直接进 SQL 的写法在 Office 模块外还有：

| 位置 | 后果 |
|---|---|
| `Office_Memorandum.cs:118`（`Get_List`） | 读他人备忘（M-1） |
| **`Office_Memorandum.cs:82/91/98`（本条）** | **改写/删除他人备忘** |
| `Client.cs:380`（`Set_Insert`） | `hr2.UserName` 可指定，向他人名下插客户（部分被 `ClientShare` 配置覆盖） |
| `Staff.cs:518`（`Set_Stop`） | 客户易主的接收方（M-32） |

**共性**：凡是业务对象上带 `UserName` 字段，代码就倾向于信任它。应在反序列化之后、进入业务逻辑之前，统一用会话身份覆写所有身份类字段——这是一处可以集中修复的点。
