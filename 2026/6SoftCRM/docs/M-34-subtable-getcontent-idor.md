# M-34 9 个业务子表的 `Get_Content` 全部只按业务 ID 取 → 知道 ID 即越权读全文

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`；因覆盖面 9 个模块且含手机号/邮箱等 PII，取 High 上界) |
| **漏洞类型** | CWE-639 越权访问 (IDOR) |
| **前置条件** | 任意已登录账号 + 知道目标业务 ID |
| **影响** | 读取任意客户名下的销售/售后/意向/沟通/提醒/文件/回款/应收/联系人的**完整记录**，含手机号、邮箱、金额、合同内容 |
| **位置** | `Client_Contact.cs:608`、`Client_Sale.cs:603`、`Client_Intention.cs:652`、`Client_Discuss.cs:592`、`Client_Remind.cs:615`、`Money.cs:578`、`Note.cs:570`、`Client_Aftermarket_Order.cs:901`、`Client_SendProduct_Order.cs:882` |
| **PCAP** | `pcap/M34-subtable-getcontent-idor.pcapng`（6.9 KB） |
| **执行日志** | `pcap/M34-subtable-getcontent-idor.log` |
| **重放脚本** | `probe_M34.sh` |
| **状态** | 已在本地实例复现（4 个模块实测，其余 5 个代码同构） |

---

## 1. 漏洞代码

10 个 `Client_*` / `Money` / `Note` 类的 `Get_Content` 是**同一份模板复制出来的**：

```csharp
private async Task<string> Get_Content(string SaleID)          // Client_Sale.cs:603
{
    string text = "[ID],[SaleID],[ClientID]" + await h_Form.Get_SelectColNameList("Client_Sale", null, "");
    Obj_Client_Sale obj = new Obj_Client_Sale();
    string sql = "SELECT " + text + " FROM [HR_Client_Sale] WHERE [SaleID]='" + sc.DBstr(SaleID) + "' AND [Del]=0";
    //                          ↑ 只有 [SaleID] 和 [Del]=0，没有 join [HR_Client]，没有 [UserName]
    List<Dictionary<string, object>> list = d.Select(sql);
    if (list != null && list.Count > 0)
    {
        ...
        obj.ClientName = h_Client.Get_Name(obj.ClientID);      // 顺手把客户名也带出来了
        obj = await h_Form.Select_To_ColName(obj, "Client_Sale", list, 0, null);
        OutStr = sc.ObjToJson(obj);
    }
    return OutStr;
}
```

逐模块的实际 SQL（`probe_M34.sh` 已全部列出）：

| 文件 | 行 | WHERE 子句 |
|---|---|---|
| `Client_Contact.cs` | 608 | `WHERE [ContactID]='…' AND [Del]=0` |
| `Client_Sale.cs` | 603 | `WHERE [SaleID]='…' AND [Del]=0` |
| `Client_Intention.cs` | 652 | `WHERE [IntentionID]='…' AND [Del]=0` |
| `Client_Discuss.cs` | 592 | `WHERE [DiscussID]='…' AND [Del]=0` |
| `Client_Remind.cs` | 615 | `WHERE [RemindID]='…' AND [Del]=0` |
| `Money.cs` | 578 | `WHERE [MoneyID]='…' AND [Del]=0` |
| `Note.cs` | 570 | `WHERE [NoteID]='…' AND [Del]=0` |
| `Client_Aftermarket_Order.cs` | 901 | `WHERE [OrderID]='…' AND [Del]=0` |
| `Client_SendProduct_Order.cs` | 882 | `WHERE [OrderID]='…' AND [Del]=0` |
| `Client_File.cs` | 573 | `WHERE [FileID]='…' AND [Del]=0`（`Get_UserName` 只用于别的判断，**不是**归属过滤） |

**没有一处 join `[HR_Client]` 去校验归属。** 而同一批类的 `Get_List` / `Set_Delete` / `Set_Update` 都通过 `Get_Where()` 正确带了 `B.[UserName]=me OR B.[Share]=1`（或对应的 join）——**只有 `Get_Content` 这一条路径漏掉了**。

## 2. 实测

```
[setup] 4 条记录全部挂在 boss 的 C2「老板机密客户」名下
    HR_Client_Sale      : BOSSSALE,    8888,    "机密合同内容"
    HR_Money            : BOSSMONEY,   500000,  收款人"张总", 备注"机密"
    HR_Client_Intention : BOSSINTENT,  10×5000, "关键谈判点"
    HR_Client_Contact   : BOSSCONTACT, "王总", 13900000000, boss@target.com

emp01（与 C2 毫无关系）→ Command=Get_Content&Data=<业务ID>

    Client_Sale      / BOSSSALE    → {"ClientID":"C2","ClientName":"老板机密客户","SaleMoney":"8888","Content":"机密合同内容",...}
    Money            / BOSSMONEY   → {"ClientID":"C2","ClientName":"老板机密客户","Moneys":"500000","Payee":"张总",...}
    Client_Intention / BOSSINTENT  → {"ClientID":"C2","ClientName":"老板机密客户","ProductName":"意向产品",...}
    Client_Contact   / BOSSCONTACT → {"ClientID":"C2","ClientName":"老板机密客户","Name":"王总","Mobile":"13900000000","Email":"boss@target.com",...}
```

4 个模块全部返回 boss 名下的完整内容，**包括联系人手机号与邮箱**。

## 3. 危害

- **PII 泄露**：`Client_Contact` 返回姓名、手机、固话、QQ、邮箱 —— 这是《个人信息保护法》定义的敏感个人信息，泄露后果直接落在客户身上；
- **商业机密泄露**：`Client_Sale.Content` / `Notes` 是合同与报价细节，`Money` 是回款金额与收款人，`Client_Intention` 是谈判要点与预算上限；
- **附带客户名**：每个 `Get_Content` 都调用了 `h_Client.Get_Name(obj.ClientID)`，所以即便攻击者不知道 `ClientID` 对应哪个客户，返回值里也直接给出客户名 —— **ID → 客户身份的映射是免费附赠的**；
- **覆盖面是 9 个模块**，远超 M-3（`Client_File` 单点）。这是本报告里覆盖面最广的单一 IDOR；
- **前置条件"知道业务 ID"并不高**：
  - `SaleID` / `MoneyID` / `IntentionID` 等是 `Guid.NewGuid().ToString("N")`（32 位十六进制），不可猜——**但**它们会出现在导出 CSV（M-10）、XLS 导入报告（M-19）、以及 `Get_List` 的返回体里；
  - 更要紧的是 **`Get_List` 的 `Search.Share` 注入（H-2）与 `Numeric` 筛选注入（M-30）都可以直接列出他人记录的完整字段**，不需要先拿到 ID。所以本条的独立价值在于：**它是 H-2 / M-30 修复后的残留通道**——即使把筛选器注入全部堵死，只要 ID 以任何方式泄漏（日志、截图、导出文件、离职员工的浏览器缓存），越权读就依然成立。

## 4. 为什么容易漏

- **"按 ID 取详情"直觉上像安全的**：多数人认为 ID 是随机 Guid，不可枚举就等于安全。这是把"不可枚举"当成了"授权"——一旦 ID 从任何侧信道泄漏，防线即为零；
- **M-3 已覆盖 `Client_File.Get_Content`**，容易认为"这个模式已经归档"。但 M-3 只测了 `Client_File` 一个类，没有做同构普查；
- **`Get_List` 都做对了**（有 `Get_Where`），对比之下更容易相信整个类都做了归属校验；
- 这 10 个方法是 `ILSpy` 反编译后**结构完全一致**的复制粘贴模板，逐个读会迅速失去注意力；
- 攻击面无"注入特征"，在只做 SQLi 扫描的流程里完全不出现。

## 5. 修复

给每个 `Get_Content` 加统一的归属条件（`Client_File` 的 `FileID` 分支同样适用）：

```csharp
private async Task<string> Get_Content(string SaleID)
{
    string me = await sc.Get_UserName();
    string sql = @"SELECT A.* FROM [HR_Client_Sale] A
                   INNER JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID]
                   WHERE A.[SaleID]=$sid AND A.[Del]=0 AND B.[Del]=0
                     AND ($isAdmin=1 OR B.[UserName]=$me COLLATE NOCASE OR B.[Share]=1)";
    using var cmd = d.CreateCommand(sql);
    cmd.Parameters.AddWithValue("$sid", SaleID);
    cmd.Parameters.AddWithValue("$me", me);
    cmd.Parameters.AddWithValue("$isAdmin", me == "admin" ? 1 : 0);
    ...
}
```

要点：

1. **归属条件必须与同类的 `Get_Where` 完全一致**——当前 `Get_List` 用 `B.[UserName]=me OR B.[Share]=1`，`Get_Content` 却两者都没有，这个不一致本身就是最强的"改坏了"信号；
2. **10 处必须一起改**，逐个打补丁必然漏；
3. **更好的做法**：在 `DB` 层提供一个 `Select_Owned(table, idColumn, id, me)` 帮助方法，让"按 ID 取详情"这件事只有一种写法；
4. **ID 不可枚举不能作为安全假设**——业务 ID 会经由导出、日志、前端缓存、第三方集成多渠道流出，必须当作公开值处理。

## 6. 与其他条目的关系

| 条目 | 关系 |
|---|---|
| M-3 | `Client_File.Get_Content` 单点，被本条吸收为其中一个实例 |
| M-4 | 从表 `Set_Insert` 不校验 `ClientID`（写侧） |
| H-2 / M-30 | 通过筛选器注入**列出**他人记录（不需要 ID） |
| **M-34** | 通过**业务 ID** 直接取单条（不需要注入）；是 H-2/M-30 修复后的残留通道 |
| M-7 | 列名标识符注入，可把任意列塞进 `Get_Content` 的 SELECT 列表，扩大本条泄露的字段范围 |

三者的入口不同、修复方式不同，但都指向同一个缺失的抽象：**这个应用没有任何"行级授权"概念**。
