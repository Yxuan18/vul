# M-25 `Office_GPSSign/Update` 无 `ToMe` 时 WHERE 退化为 `[ID]>0` → 普通员工篡改全员考勤标记

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`；考勤记录是劳动仲裁与薪资依据，完整性影响按 High 计) |
| **漏洞类型** | CWE-862 缺失授权 / CWE-639 越权修改（作用域由请求体控制） |
| **前置条件** | 任意已登录账号 |
| **影响** | 一条请求改写**全公司所有人**的考勤签到/签退标记；也可 `Delete` 删除全员考勤记录 |
| **位置** | `src_HRTL_Office/HRTL_Office/Office_GPSSign.cs:207-231`（`Set_Update`）、`:238-250`（`Set_Delete`），作用域来自 `:415-428`（`Get_Where`） |
| **PCAP** | `pcap/M25-gpssign-mass-update.pcapng`（按 `probe_M25.sh` 采集） |
| **执行日志** | `pcap/M25-gpssign-mass-update.log` |
| **重放脚本** | `probe_M25.sh` |
| **状态** | 已在本地实例复现（受影响行数 = 全表行数 2/2） |

---

## 1. 与 M-2 的关系：同一 `Get_Where`，读侧已归档，写侧未审

M-2 记录的是 `Office_GPSSign` 的 **读/删** 越权（`ToMe` 可绕 → 可看/删全员考勤）。本轮把同一个 `Get_Where` 的**写侧**补完：

`Office_GPSSign.Get_Where`（`:415`）：

```csharp
string text = "";
if (hr.ToMe == "ToMe")
{
    text += "[UserName]='" + sc.DBstr(await sc.Get_UserName()) + "' COLLATE NOCASE";   // 只看自己
}
else
{
    text += "[ID]>0";                    // ← 不是"自己的"，而是"全部"
}
if (hr.Search != null) { /* 追加筛选 */ }
return text;
```

**`ToMe` 是请求体里的一个字符串字段**，前端"只看我的"开关。不传它，`WHERE` 就是 `[ID]>0`——恒真，全表。

`Set_Update`（`:207`）与 `Set_Delete`（`:238`）**都直接把这个 `Get_Where` 当作范围**：

```csharp
private async Task Set_Update(string Data)
{
    Input input = sc.JsonToObj<Input>(Data);
    string text = "UPDATE [HR_Office_GPSSign] SET [UserName]=[UserName]";      // 空操作起始子句
    if (input.Data != null)
    {
        if (input.Data.Start_Flag != null) text += ",[Start_Flag]='" + sc.DBstr(input.Data.Start_Flag) + "'";
        if (input.Data.End_Flag   != null) text += ",[End_Flag]='"   + sc.DBstr(input.Data.End_Flag)   + "'";
    }
    text = text + " WHERE " + await Get_Where(input);                          // ← 范围由请求体决定
    if (d.Add_Del_Update(text)) await h_Log.Add("修改考勤签到小旗子标记");       // ← 日志不含操作者/目标
}
```

`Start_Flag` / `End_Flag` 是考勤的管理员标记（"正常 / 迟到 / 早退 / 请假 / 外出"等）。

**这个类 `grep -c '"admin"'` = 0**，`Set_Update` 里没有任何角色判断——而"改别人的考勤标记"在业务上显然只应是 HR/管理员的操作。

## 2. 实测

```
[setup] boss 考勤 = (正常, 正常)；emp01 考勤 = (迟到, 早退)

emp01（普通员工）→ FormName=Office_GPSSign&Command=Update
                    Data={"Data":{"Start_Flag":"正常","End_Flag":"正常"}}
                    ← 关键：请求体里没有 "ToMe" 字段

   改后:
      boss  : ('正常', '正常')      ← 被一起改掉（原本也是正常，但确实被 UPDATE 命中）
      emp01 : ('正常', '正常')      ← 自己的迟到/早退被抹平
   受影响行数: 2（全表 2 行都被改写）
```

`probe_M25.sh` 通过对比 `UPDATE` 前后的 `total_changes` 与全表行数，确认**受影响行数等于全表行数**，而非仅命中自己那一行。

（日志中标记值显示为 `%D5%FD%B3%A3` 等转义序列，是该接口对 `Data` 做 `Uri.UnescapeDataString` 后的落库表现；语义上就是"正常"这两个汉字。）

## 3. 危害

- **篡改考勤以掩盖违纪**：迟到、早退、旷工记录一键改成"正常"。这是员工最直接的作弊动机，且**只需一条请求**；
- **反向栽赃**：把自己没问题的记录改成"迟到"，或把他人的正常记录改成"旷工"，用于构陷同事、影响绩效评定；
- **劳动仲裁证据失效**：考勤记录是劳动争议中的关键证据。全表被随意改写后，**整份数据失去可信性**——即便只改了一条，也无法再证明其余记录未被改动（无审计轨迹，见下）；
- **`Delete` 直接物理删除**：`DELETE FROM [HR_Office_GPSSign] WHERE [ID]>0` 清空全部考勤历史，`HR_Office_GPSSign` 无软删除字段；
- **完全无痕**：日志只有一句固定的 `"修改考勤签到小旗子标记"`（`:228`）——不含操作者、不含目标用户、不含改前改后的值、不含受影响行数。管理员事后**无法判断是否发生过篡改**，更无法判断改了什么。

## 4. 为什么容易漏

- `ToMe` 这个字段名看起来无害（"是否只看我自己"），实际它是**唯一决定 WHERE 是"自己"还是"全部"的开关**；
- `else { text += "[ID]>0"; }` 这行看起来很怪但很容易被当作"无条件占位符"滑过——它的真实语义是"全表"；
- `SET [UserName]=[UserName]` 这个自赋值起始子句让整条 UPDATE 看起来像"只动标记不动归属"，从而显得"没那么危险"；
- **M-2 已经把 `Office_GPSSign` 列入报告**（读/删越权），容易认为该类已覆盖。但 M-2 只审了 `Get_List`/`Set_Delete` 的**越权读取与删除**，`Set_Update` 这个**改写**入口是独立分支；
- `Office_*` 模块体量小（`Office_GPSSign.cs` 主体不到 200 行），按"模块优先级"排序时容易靠后。

## 5. 修复

```csharp
private async Task Set_Update(string Data)
{
    // 1) 角色门禁：改他人考勤只能是管理员
    string me = await sc.Get_UserName();
    if (me != "admin") { await h_Log.Add("越权尝试：修改考勤标记"); return; }

    Input input = sc.JsonToObj<Input>(Data);

    // 2) 范围必须显式给出，绝不允许"缺省即全表"
    if (input.Search == null || string.IsNullOrWhiteSpace(input.Search.ID))
        { await h_Log.Add("拒绝：考勤修改范围未指定"); return; }

    // 3) ID 强类型 + 参数化
    if (!long.TryParse(input.Search.ID, out var id)) { await h_Log.Add("非法考勤 ID"); return; }

    // 4) 记录改前改后值，保证可追溯
    string before = await Get_Flags(id);
    string sql = "UPDATE [HR_Office_GPSSign] SET [Start_Flag]=$s,[End_Flag]=$e WHERE [ID]=$id";
    ...
    await h_Log.Add($"修改考勤 ID={id} 由 {me} 操作，{before} -> {after}");
}
```

要点：

1. **`Get_Where` 的 `else` 分支必须改为抛异常或返回不可满足条件**（如 `[ID]=-1`），而不是 `[ID]>0`。这个 `[ID]>0` 的写法在本项目里还有 M-32 的同款（`Get_Where` 缺 `Search` 时返回 `[Del]=0`）；
2. **`ToMe` 这类"模式开关"决定授权范围是反模式**——授权应由会话身份决定，不应由请求体字段决定；
3. **考勤记录属于高完整性要求的数据**，应改为"只追加不修改"（事件流），或至少保留完整的变更历史表；
4. **日志必须含操作者、目标、改前改后值**——当前固定字符串的日志等于没有审计能力。

## 6. 同类：`ToMe` 模式的普查

`grep -rn 'ToMe'` 全仓仅 `Office_GPSSign` 使用，影响面限于考勤模块。但**"请求体字段控制 WHERE 范围"这个模式**在本报告中已出现多次：

| 位置 | 控制字段 | 缺省时的范围 |
|---|---|---|
| **`Office_GPSSign.cs:421`** | `ToMe` | `[ID]>0` — **全表（本条）** |
| `Staff.cs:606` | `Search` | `[Del]=0` — 全表（M-32） |
| `System_Product.cs:630` | `Search` | `[Del]=0` — 全表（M-9） |
| `System_Sale.cs:288` | `Search` | `[Del]=0` — 全表 |
| `Client.cs:1048` | `Search` | `[Del]=0` + 归属过滤 — **基本安全**（因为归属过滤不在 `Search` 里） |

`Client` 系列的 `Get_Where` 之所以安全，是因为**归属条件写在 `Search` 判断之外**：

```csharp
string where = "[Del]=0";
string text = await sc.Get_UserName();
if (text != "admin") where += " AND ([UserName]='...' OR [Share]=1)";   // ← 无条件先加
if (hr.Search != null) { /* 再追加可选筛选 */ }
```

而 `Office_GPSSign` / `Staff` / `System_Product` / `System_Sale` 把**归属判断放进了 `if (Search != null)` 或 `if (ToMe == ...)` 之内**，于是"不传参数"就等于"取消授权"。

**这是一个可以一次性审计完的模式**：找出所有 `Get_Where`，检查归属条件是否在 `if` 之外。
