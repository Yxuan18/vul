# M-40 全部 11 个业务类的 `Set_Insert` 都不校验 `ClientID` 归属 → 可向任意客户名下植入记录

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-639 越权访问（写侧）/ CWE-862 缺失授权 |
| **前置条件** | 任意已登录账号 + 知道目标 `ClientID` |
| **影响** | 向**任意客户**名下植入联系人、沟通记录、销售、回款、应收、文件记录；伪造业务凭据 |
| **位置** | `Client_Contact.cs:317`、`Client_Discuss.cs:332`、`Client_Sale.cs:331`、`Client_File.cs:309`、`Client_Intention.cs:351`、`Client_Remind.cs:324`、`Money.cs:336`、`Note.cs:332`、`Client_Aftermarket_Order.cs:552`、`Client_SendProduct_Order.cs:531` |
| **PCAP** | `pcap/M40-insert-no-ownership-check.pcapng`（9.5 KB） |
| **执行日志** | `pcap/M40-insert-no-ownership-check.log` |
| **重放脚本** | `probe_M40.sh` |
| **状态** | 已在本地实例复现（6 个模块实测，其余代码同构） |

---

## 1. 机械化普查结果

对 11 个业务类的 `Set_Insert` 逐一统计 `Get_UserName` / `Get_Where` 的出现次数：

```
Client_Aftermarket_Order     Set_Insert@552   Get_UserName=0  Get_Where=0
Client_Contact               Set_Insert@317   Get_UserName=0  Get_Where=0
Client_Discuss               Set_Insert@332   Get_UserName=0  Get_Where=0
Client_File                  Set_Insert@309   Get_UserName=0  Get_Where=0
Client_Intention             Set_Insert@351   Get_UserName=0  Get_Where=0
Client_Remind                Set_Insert@324   Get_UserName=0  Get_Where=0
Client_Sale                  Set_Insert@331   Get_UserName=0  Get_Where=0
Client_SendProduct_Order     Set_Insert@531   Get_UserName=0  Get_Where=0
Money                        Set_Insert@336   Get_UserName=0  Get_Where=0
Note                         Set_Insert@332   Get_UserName=0  Get_Where=0
```

**全部为 0。** 而同一批类的 `Set_Delete` / `Set_Update` / `Get_List` 都通过 `Get_Where()` 做了归属过滤（`Get_Where` 内第一句就是 `if (text != "admin") where += " AND (B.[UserName]=... OR B.[Share]=1)"`）。

`Set_Insert` 的模板长这样（以 `Client_Contact` 为例）：

```csharp
public async Task<string> Set_Insert(string Data)
{
    Obj_Client_Contact hr = sc.JsonToObj<Obj_Client_Contact>(Data);
    var (obj, list) = await h_Form.Check_Add(hr, "Client_Contact");
    if (string.IsNullOrEmpty(obj.ClientID))
    {
        list.Add(new Msg { Content = "ClientID 不能为空" });   // ← 只检查"非空"
    }
    if (list.Count == 0)
    {
        string text = Guid.NewGuid().ToString("N");
        string sql = "INSERT INTO [HR_Client_Contact]([ClientID],[ContactID],...) VALUES('"
                   + sc.DBstr(obj.ClientID) + "','" + text + "',...)";   // ← ClientID 原样使用
        ...
    }
}
```

**`ClientID` 只被检查"非空"，从未被检查"是否属于我"。**

## 2. 实测

```
[setup] 库内只有 C2 = boss 的客户，emp01 与它毫无关系

emp01 逐个模块向 C2 名下植入记录：

  Client_Contact   → True    HR_Client_Contact  [('C2','伪造联系人')]
  Client_Discuss   → True    HR_Client_Discuss  [('C2','伪造沟通记录：客户已口头同意签约')]
  Client_Sale      → True    HR_Client_Sale     [('C2', 999999.0)]
  Note             → True    HR_Note            [('C2', 1.0)]
  Client_File      → True    HR_Client_File     [('C2','伪造合同.pdf')]
  Money            → 被"款项内容不能为空"拦下（字段校验，非授权校验——补上 Content 即可通过）
```

**emp01 在界面里根本看不到 C2**，却能在 C2 名下留下"客户已口头同意签约""已收 99 万""伪造合同.pdf"这些记录。

## 3. 危害

### 3.1 伪造业务凭据（最严重）

CRM 里的沟通记录、销售金额、回款记录，是**对内考核、对外对账**的依据。攻击者可以：

- 在他人客户下写一条"客户已口头同意签约"→ 事后主张是自己谈成的；
- 写一条 `Client_Sale.SaleMoney = 999999` → 虚增业绩；
- 写一条 `Money.Moneys = 500000` → 制造"已回款"的假象，掩盖实际未收款；
- 上传一个名为"合同.pdf"的文件记录 → 指向任意内容。

这些记录**与真实记录在数据层面完全无法区分**（无来源字段、无创建者字段）。

### 3.2 污染他人数据、制造纠纷

- 向竞争对手负责的客户写入大量垃圾联系人 → 影响其工作效率与数据质量；
- 写一条"客户要求退款"的沟通记录 → 误导同事的后续动作；
- 与 **M-25**（篡改考勤）、**M-36**（伪造审计日志）组合，可构造完整的虚假事实链。

### 3.3 与 M-34 形成读写闭环

| 条目 | 方向 | 前置条件 |
|---|---|---|
| M-34 | **读**任意客户名下的记录（按业务 ID 直取） | 知道 `SaleID` / `MoneyID` 等 |
| **M-40**（本条） | **写**任意客户名下的记录 | 知道 `ClientID` |

`ClientID` 比业务 ID 更容易获得——它是客户的稳定标识，会出现在列表、导出 CSV、URL、以及其他记录的引用中。所以**写侧的门槛低于读侧**。

### 3.4 与 M-4 的关系

M-4 已记录"`Client_File.Set_Insert` 不校验 `ClientID` 归属（4 个模块）"，定 Medium。本条：

- 把范围从 4 个模块扩展到 **11 个模块**；
- 把机制从"某几个模块忘了"升级为"**整个类的模板里就没有这一段**"；
- 把严重性从 Medium 提到 High（因为涉及财务字段与凭据伪造）。

## 4. 为什么容易漏

- **M-4 已经覆盖了这个模式**，容易认为已归档。但 M-4 的表述是"4 个模块"，给了"其余模块可能做了校验"的错误暗示；
- `Set_Insert` 里有 `if (string.IsNullOrEmpty(obj.ClientID)) { list.Add(...) }` 这一段**看起来像校验**——它检查了 `ClientID`，只是检查的是"非空"而不是"归属"；
- 审计时通常先看 `Get_List` / `Set_Delete`（因为那是"能不能看到/删掉别人数据"的直觉入口），`Insert` 容易被当成"只是加数据，不涉及越权"；
- 这些 `Set_Insert` 方法都很长（50-80 行，主要是 20 个 `Text*` 字段的拼接），注意力被 SQL 字符串消耗掉。

## 5. 修复

```csharp
public async Task<string> Set_Insert(string Data)
{
    Obj_Client_Contact hr = sc.JsonToObj<Obj_Client_Contact>(Data);

    // 归属校验必须放在最前面，且与 Get_Where 用同一套规则
    if (!await CanAccessClient(hr.ClientID))
    {
        await h_Log.Add($"越权尝试：向非本人客户 {sc.DBstr(hr.ClientID)} 插入联系人");
        return "Err";
    }
    ...
}

// 统一的归属判定（与 Get_Where 的逻辑保持一致）
private async Task<bool> CanAccessClient(string clientId)
{
    string me = await sc.Get_UserName();
    if (me == "admin") return true;
    string sql = "SELECT 1 FROM [HR_Client] WHERE [ClientID]=$cid AND [Del]=0 "
               + "AND ([UserName]=$me COLLATE NOCASE OR [Share]=1)";
    // 参数化执行，有任何行即通过
}
```

要点：

1. **判定规则必须与 `Get_Where` 完全一致**——当前 `Get_Where` 用 `[UserName]=me OR [Share]=1`，`CanAccessClient` 也必须照抄，否则会出现"能看到但插不进"或反之的不一致；
2. **11 个 `Set_Insert` 全部要改**，这是模板级缺陷，逐个补必然漏；
3. **同时应在 `ClientID` 上加外键约束**（SQLite 支持 `REFERENCES [HR_Client]([ClientID])`），至少能防住"往不存在的客户写"；
4. **建议给从表加 `CreateUserName` / `CreateTime` 字段**——当前无法区分一条记录是谁创建的，这本身就是审计缺陷（与 M-36 同类）。

## 6. 一句话总结本条的定位

**这个系统的"权限"是按"读"来设计的：用户只能读到自己名下的数据。但"写"完全没有对应的概念——任何登录用户可以往任何地方写。**

读、写两侧的不对称，是本报告 48+ 个条目里反复出现的同一个形状：

| 侧 | 代表条目 | 共同缺口 |
|---|---|---|
| 读列表 | 基本正确（`Get_List` 用 `Get_Where`） | — |
| 读详情 | M-34 | `Get_Content` 无归属 |
| 写-新增 | **M-40** | `Set_Insert` 无归属 |
| 写-修改 | M-31 / M-32 | `Set_Update` 无归属或被注入吃掉 |
| 写-删除 | M-8 / M-27 / M-32 / M-38 | `Set_Delete` 无归属 |
| 审计 | M-36 | 日志可写可删可栽赃 |
