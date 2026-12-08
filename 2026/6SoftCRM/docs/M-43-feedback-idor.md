# M-43 `Client_Discuss/Feedback_Insert` 不校验 `DiscussID` 归属 → 可向任意客户的私密沟通记录留言

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`；可伪造"客户已确认"类记录，完整性影响为主) |
| **漏洞类型** | CWE-639 越权访问（写侧）/ CWE-862 缺失授权 |
| **前置条件** | 任意已登录账号 + 知道目标 `DiscussID` |
| **影响** | 向**任意客户**的沟通记录插入留言；`ToUserName` 可控，决定站内信通知发给谁 |
| **位置** | `src_HRTL_Client/HRTL_Client/Client_Discuss.cs:711-752`（`Feedback_Set_Insert`），SQL 在 `:734` |
| **PCAP** | `pcap/M43-feedback-idor.pcapng`（2.0 KB） |
| **执行日志** | `pcap/M43-feedback-idor.log` |
| **重放脚本** | `probe_M43.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 与 M-26 的关系：M-26 记录了现象，本条给出完整机制

M-26 已把 `Feedback_Set_Insert` 列为"客户沟通记录可伪造"（Medium）。本轮重新追踪后，需要把它的机制说清楚，并上调到 High——因为它的危害不在"插入垃圾数据"，而在**伪造业务确认**。

`Client_Discuss.cs:711`：

```csharp
private async Task<string> Feedback_Set_Insert(string Data)
{
    Obj_Client_Discuss_Re hr = sc.JsonToObj<Obj_Client_Discuss_Re>(Data);

    if (string.IsNullOrWhiteSpace(hr.DiscussID)) { list.Add(...); }
    if (string.IsNullOrWhiteSpace(hr.Content))   { list.Add(...); }

    if (list.Count == 0)
    {
        string text  = sc.DBstr(hr.DiscussID);        // ← 只检查非空，不校验归属
        string text2 = await sc.Get_UserName();       // ← 留言人正确取会话身份 ✓

        string sql = "INSERT INTO [HR_Client_Discuss_Re]([DiscussID],[UserName],[Content],[UpdateTime],[ToUserName],[Del])"
                   + " VALUES('" + text + "','" + text2 + "','" + sc.DBstr(hr.Content)
                   + "',datetime('now','localtime'),'" + sc.DBstr(hr.ToUserName) + "',0)";
        //                                    ↑ ToUserName 完全来自请求体
```

三个关键点：

1. **`UserName` 取会话身份（正确）**——所以留言会明确显示"是 emp01 写的"；
2. **`DiscussID` 只检查非空，不校验它属于哪个客户、那个客户是否属于当前用户**；
3. **`ToUserName` 来自请求体**，直接决定后续站内信发给谁：

```csharp
if (string.IsNullOrWhiteSpace(hr.ToUserName))
    h_Message.Set_Insert("Message4", hr.UserName, "【留言】...", "Client_Discuss", hr.DiscussID);
else
    h_Message.Set_Insert("Message4", hr.ToUserName, "【留言回复】...", "Client_Discuss", hr.DiscussID);
```

## 2. 实测

```
[setup] boss 在客户 C2 下有一条私密沟通记录
    [('C2','BOSSDISC','老板与客户的私密沟通：底价 3000 万')]
    emp01 看不到 C2，也看不到这条记录

emp01 → Command=Feedback_Insert
        Data={"DiscussID":"BOSSDISC",
              "Content":"[已确认] 客户同意按 1500 万成交",
              "ToUserName":""}

    → True
    留言表: [('BOSSDISC','emp01','[已确认] 客户同意按 1500 万成交','')]
```

**emp01 在完全看不到该客户的情况下，成功向 boss 的私密沟通记录插入了一条留言。**

（站内信未落库，是因为 `Staff.SystemMessage(UserName, Cate)` 要求目标员工的 `SystemMessage` 字段包含该消息类型——这是 M-26 之外的一层业务开关，不影响留言本身写入。该开关可由任意用户通过 `Staff/Update` 给自己打开，见 H-11 同类缺陷。）

## 3. 危害

### 3.1 伪造业务确认（本条的真正价值）

CRM 里"沟通记录 + 留言"是**销售过程的凭证**。一条 `[已确认] 客户同意按 1500 万成交` 的留言，在事后对账、绩效核算、甚至诉讼中都会被当作事实。

攻击者不需要能读到原记录（读不到），就可以**在原记录下面追加一条看起来是后续跟进的留言**——而原有内容的上下文让这条伪造留言显得完全合理。

### 3.2 定向制造误解

- 向他人负责的客户留言"客户要求退货"→ 误导同事；
- 留言"此客户已转交他人"→ 制造交接假象；
- 结合 **M-40**（可向任意客户 Insert 记录）可先造一整条沟通记录、再在其下留言，形成完整链条。

### 3.3 `ToUserName` 可控 → 站内信投递目标可控

留言会给 `ToUserName` 发一条 `【留言回复】...` 的站内信。攻击者可指定任何员工，制造"某人给我回复过"的印象。且系统对留言的展示通常包含"谁在什么时间回复了"，所以通知本身有相当的可信度。

### 3.4 与 M-34 的读写不对称

| 方向 | 状态 |
|---|---|
| 读沟通记录（`Get_Content`/`Get_List`） | ✅ 有归属过滤（`Get_Where`） |
| **写留言（`Feedback_Insert`）** | ❌ **无归属过滤** |

同一个父实体，读做了保护、写没做。这与 M-38（非对称授权）、M-40（Insert 无归属）是同一形状的第三次出现。

## 4. 为什么容易漏

- **M-26 已经记录了 `Feedback_Insert`**，容易认为已归档。但 M-26 当时的表述是"不校验 `DiscussID` 归属"，把它定 Medium——**没有意识到留言在业务上等价于"业务确认"**；
- `UserName` 这一列确实取的是 `sc.Get_UserName()`（`text2`），**看起来像做了身份校验**——但它只保证"留言人记录正确"，不保证"留言目标允许"；
- 这个方法是 `Client_Discuss` 的第 12 个 `case`，前 11 个都通过 `Get_Where` 做了归属校验，**最后一个特例**；
- `ToUserName` 的三元分支（空 → 发给 `hr.UserName`，非空 → 发给 `hr.ToUserName`）读起来像"回复与留言的区分"，实际是一个未校验的收件人参数。

## 5. 修复

```csharp
private async Task<string> Feedback_Set_Insert(string Data)
{
    Obj_Client_Discuss_Re hr = sc.JsonToObj<Obj_Client_Discuss_Re>(Data);
    string me = await sc.Get_UserName();

    // 1) 归属校验：DiscussID -> ClientID -> 该客户是否属于我
    string ownerSql = @"SELECT 1 FROM [HR_Client_Discuss] D
                        INNER JOIN [HR_Client] B ON D.[ClientID]=B.[ClientID]
                        WHERE D.[DiscussID]=$did AND D.[Del]=0 AND B.[Del]=0
                          AND ($admin=1 OR B.[UserName]=$me COLLATE NOCASE OR B.[Share]=1)";
    if (!await Exists(ownerSql, hr.DiscussID, me))
    {
        await h_Log.Add($"越权尝试：对非本人沟通记录 {sc.DBstr(hr.DiscussID)} 留言");
        return "Err";
    }

    // 2) ToUserName 只能是"该沟通记录下的其他参与者"，不接受任意账号
    //    或干脆取消该字段，通知始终发给客户负责人
}
```

要点：

1. **归属校验要顺着 `DiscussID → ClientID → HR_Client.UserName` 走完整链路**；
2. **`ToUserName` 应删除或白名单化**——"通知发给谁"应是业务规则，不是请求参数；
3. 本次三条同形状缺陷（M-38 非对称 / M-40 Insert 无归属 / **M-43 从表写无归属**）应合并为一个治理项：**所有接收父级 ID 的写方法，都必须先做父级归属校验**。

## 6. 从表写入的完整清单

| 方法 | 父级键 | 归属校验 | 条目 |
|---|---|---|---|
| `Client_Contact.Set_Insert` | `ClientID` | ❌ | M-40 |
| `Client_Discuss.Set_Insert` | `ClientID` | ❌ | M-40 |
| `Client_Sale.Set_Insert` | `ClientID` | ❌ | M-40 |
| `Client_File.Set_Insert` | `ClientID` | ❌ | M-4 / M-40 |
| `Money` / `Note` / `Intention` / `Remind` `.Set_Insert` | `ClientID` | ❌ | M-40 |
| `Client_Aftermarket_Order.Set_Insert` | `ClientID` | ❌ | M-40 |
| `Client_SendProduct_Order.Set_Insert` | `ClientID` | ❌ | M-40 |
| **`Client_Discuss.Feedback_Set_Insert`** | **`DiscussID`（二级父级）** | ❌ | **本条** |
| 对应 `.Set_Delete` / `.Set_Update` | 同 | ✅ `Get_Where` | — |

**11 个 `Set_Insert` + 1 个 `Feedback_Set_Insert`，无一校验父级归属。** 这是全站最一致的缺陷分布——因为它源于同一份代码模板。
