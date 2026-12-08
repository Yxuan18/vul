# M-55 从表 `ClientID` 可任意指定：跨用户污染他人客户 + 制造不可清理的孤儿记录

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.4 — `AV:N/AC:L/PR:L/UI:R/S:U/C:N/I:H/A:N`；需受害者查看客户卡片才生效) |
| **漏洞类型** | CWE-639 授权绕过（IDOR）/ CWE-20 输入校验不当（不校验外键存在性）/ CWE-1050 数据库约束缺失 |
| **前置条件** | 任意已登录账号；攻击目标客户只需 `ClientID`（可由 M-54 枚举或业务中自然获得） |
| **影响** | 向他人客户的联系人/沟通/意向/回款等子表注入伪造记录（业务诈骗注入点）；制造永久无法清理的孤儿数据 |
| **位置** | `src_HRTL_Client/HRTL_Client/Client_Contact.cs:354-376`（`Set_Insert`）；同类模式分布在全部 9 个从表模块；数据库层 28 表 0 外键 |
| **PCAP** | `pcap/M55-subtable-clientid-unchecked.pcapng`（26.1 KB） |
| **执行日志** | `pcap/M55-subtable-clientid-unchecked.log` |
| **重放脚本** | `probe_M55.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 三层缺陷叠加

这条不是单一缺陷，而是**应用层 + 数据库层 + 级联逻辑**三处同时缺失，单独看任何一层都不算严重，合起来才构成实际问题。

### 1.1 应用层：`ClientID` 只检查非空，不检查归属

`Client_Contact.Set_Insert`（`Client_Contact.cs:354-376`）：

```csharp
Obj_Client_Contact hr2 = (await h_Form.Check_Add(hr, "Client_Contact")).Item1;
if (string.IsNullOrEmpty(hr2.ClientID))
{
    msglist.Add(new Msg { Num = ..., Content = "ClientID 不能为空" });   // ← 唯一的检查
}
...
string text2 = Guid.NewGuid().ToString("N");        // ContactID 服务端生成（这点是对的）
string sql = "INSERT INTO [HR_Client_Contact]([ClientID],[ContactID],[Name],...)"
           + " VALUES('" + sc.DBstr(hr2.ClientID) + "','" + text2 + "',...";
//                          ↑ 直接来自请求体
```

**`ClientID` 只有两个检查：非空、格式符合（由 `Check_Add` 的字段注册决定）。没有第三条：这个客户是否属于调用者。**

对比 `Client.Set_Insert`（父表）——那里的 `ClientID` 是服务端生成的：

```csharp
string ClientID = Guid.NewGuid().ToString("N");     // 客户端无法指定
```

**所以父表的 ID 是安全的，但从表引用父表时完全不验证。** 这与 M-40（所有 `Set_Insert` 不校验归属）是同一根源，但 M-55 多了一层：**即使不越权，也可以引用一个根本不存在的父记录。**

### 1.2 数据库层：28 张表，0 个外键，0 个 `UNIQUE` 约束

```
PRAGMA foreign_key_list(每张表)  →  全部为空
sqlite_master 中 UNIQUE 关键字   →  全部为 False
```

`HR_Client_Contact.ClientID` 只是一列普通文本，**数据库层面不知道它应该指向 `HR_Client.ClientID`**。

更值得注意的是 `UNIQUE` 的全缺席：所有业务 ID（`ClientID`/`ContactID`/`FileID`/`OrderID`/`ProductCode`/`DiscussID`/`MoneyID`/`NoteID`/`SaleID`/`IntentionID`/`RemindID`）**都没有唯一约束**。

目前唯一性只靠两处保证：

1. 服务端用 `Guid.NewGuid().ToString("N")` 生成 —— 但这只对"正常路径"有效；
2. `HR_Staff.UserName` 靠 `Staff.Set_Insert` 里的一次 `SELECT ... COLLATE NOCASE` 查重 —— 这是**应用层的 check-then-act，存在竞态**（见 §5.2）。

### 1.3 级联逻辑：孤儿记录永远删不到

子表记录的清理全靠"删客户时级联"（`Client_Contact.cs:334`）：

```csharp
string sql = "UPDATE [HR_Client_Contact] SET [Del]=1 WHERE [ClientID] IN (" + ClientWhere + ")";
//                                                                        ↑
// ClientWhere 通常是：SELECT [ClientID] FROM [HR_Client] WHERE ...
```

**子查询只覆盖 `HR_Client` 中实际存在的 `ClientID`。** 孤儿记录的 `ClientID` 在 `HR_Client` 里查不到，于是**任何"删客户"操作都不会触碰它们**。

## 2. 实测

```
[setup] empA / empB 均已登录；两个用户各自独立

-- 步骤1: empA 正常创建自己的客户 --
    True
    ClientID = 850e57fef0fa4797aca349bc7761fc13（服务端 Guid，不可指定）
    HR_Client 中: [('850e57...', '真实客户A', 'empA')]

-- 步骤2: empB 把一条'联系人'塞进 empA 的客户 --
    True
    库中该 ClientID 下的联系人:
      [('649aaf...', '植入联系人-假冒财务', '13800138000')]

-- 步骤3: empA（受害者）视角读自己的客户与联系人 --
    empA 的客户列表: ['真实客户A']
    empA 看到该客户下的联系人: [('植入联系人-假冒财务', '13800138000')]
    >>> empA 从未创建这条联系人，但它在 empA 的客户卡片里正常显示 <<<

-- 步骤4: 孤儿记录（ClientID 在 HR_Client 中不存在）也被完全接受 --
    True
    库中: [('GHOST_NOT_EXIST_0001', '孤儿联系人')]
    HR_Client 中该客户存在? 0  <- 无外键，接受

-- 步骤5: 孤儿记录无法被任何'删客户'级联清到 --
    孤儿记录数 = 4

-- 步骤6: 全库外键核查 --
    外键总数 = 0
```

**empB 与 empA 之间没有任何数据关系——`Client.Get_Where` 的归属过滤（`[UserName]=自己 OR [Share]=1`）在父表上是正常工作的。问题在于 `Client_Contact` 根本不查父表。**

## 3. 危害

### 3.1 业务诈骗注入点（本条最实际的危害）

联系人表格展示的是 **姓名 / 电话 / 邮箱 / 备注**——这是销售与客户之间最容易产生金钱往来的位置。

场景：

1. 攻击者（同行、离职员工、任何有账号的人）知道目标客户的 `ClientID`（业务协作中自然可得，或经 M-54 枚举）；
2. 向该客户下插入一条联系人：`{"Name":"财务部-王会计","Mobile":"13800138000"}`；
3. 销售打开客户卡片，看到"财务部-王会计"这个联系人，理所当然地认为是客户方的人；
4. 后续对账、催款、打款沟通全部走这个号码。

**这不是数据泄露，而是主动向受害者注入伪造的商业信息。** 同类的可注入子表还有：`Client_Discuss`（沟通记录）、`Client_Intention`（意向）、`Client_Remind`（提醒）、`Client_Sale`（销售）、`Client_File`（文档）、`Money`（回款）、`Note`（备忘）。

**往 `Client_Discuss` 里插一条"客户确认收到货款"，或往 `Money` 里插一条回款记录，都可能直接影响财务判断。**

### 3.2 孤儿记录 = 永久残留

孤儿记录有三个特点：

- **无法通过业务操作清理**（级联只覆盖存在的父记录）；
- **无法通过"删客户"清理**（同上）；
- **占用存储、干扰统计**（`Get_Statistics` 的 `COUNT(*)`/`SUM` 若不带 join 条件会被计入）。

攻击者可以无限量插入。配合 M-39/M-41（无容量限制、日志无上限），可作为一种低频但持久的资源消耗手段。

### 3.3 与 M-40 的区别

M-40 记录的是"`Set_Insert` 不校验归属"，指的是**请求体里的 `UserName` 字段被采信**（可以代替别人创建数据）。

M-55 是**另一个维度**：`ClientID` 指向的父记录不被校验。两者可以叠加使用，但根因不同——M-40 是"身份字段可伪造"，M-55 是"引用字段可伪造"。M-55 还揭示了**数据库层零约束**这个更底层的问题。

## 4. 为什么容易漏

- `ClientID` 非空检查看起来像是"已经校验过了"，**很容易被当成充分的输入校验**；
- 子表的越权通常只在"读"侧被发现（M-34 记录越权读），**写侧的引用校验很少被检查**；
- 数据库无外键这件事在代码审阅里完全看不见——需要单独 `PRAGMA foreign_key_list` 才能发现，而这类检查不在常规代码审计的路径上；
- 级联删除的 SQL 看起来写得很正常（`WHERE ClientID IN (SELECT ... FROM HR_Client)`），**只有想到"父记录可能不存在"才会发现它漏了孤儿**；
- 测试时如果只用一个账号操作，`ClientID` 永远是自己刚创建的那个，**跨用户污染测不出来**。

## 5. 修复

### 5.1 从表 `Set_Insert` 必须验证父记录存在且可访问

```csharp
// Client_Contact.Set_Insert 中
if (string.IsNullOrEmpty(hr2.ClientID))
    msglist.Add(new Msg { Content = "ClientID 不能为空" });

// 新增：父记录必须存在，且调用者有访问权
else
{
    string myName = await sc.Get_UserName();
    string checkSql = "SELECT COUNT(*) FROM [HR_Client] WHERE [ClientID]='"
                    + sc.DBstr(hr2.ClientID) + "' AND [Del]=0";
    if (myName != "admin")
        checkSql += " AND ([UserName]='" + sc.DBstr(myName) + "' COLLATE NOCASE OR [Share]=1)";
    if (Convert.ToInt32(d.Select(checkSql)[0].Values.First()) == 0)
        msglist.Add(new Msg { Content = "客户不存在或无访问权限" });
}
```

**这个检查应该做成一个共用方法**，因为 9 个从表模块都要用（`Client_Contact` / `Client_Discuss` / `Client_Intention` / `Client_Remind` / `Client_Sale` / `Client_File` / `Client_Aftermarket_Order` / `Client_SendProduct_Order` / `Money` / `Note`）。

### 5.2 数据库层加约束

```sql
-- 1) 唯一性（防止业务 ID 重复导致 WHERE xxx= 命中多行）
CREATE UNIQUE INDEX UX_HR_Client_ClientID    ON HR_Client(ClientID);
CREATE UNIQUE INDEX UX_HR_Staff_UserName     ON HR_Staff(UserName);      -- COLLATE NOCASE
CREATE UNIQUE INDEX UX_HR_Client_File_FileID ON HR_Client_File(FileID);
-- ... 其余 11 个业务 ID 同理

-- 2) 外键（SQLite 需 PRAGMA foreign_keys = ON 才生效）
CREATE TABLE HR_Client_Contact (
    ...
    FOREIGN KEY (ClientID) REFERENCES HR_Client(ClientID) ON DELETE CASCADE
);
```

**关键：SQLite 的外键默认关闭**，必须在每次连接时执行 `PRAGMA foreign_keys = ON`。当前 `DB.Select` / `Add_Del_Update` 每次都新建连接，所以需要在 `DB` 类里统一开启。

### 5.3 级联删除改为直接按 ClientID 处理全部记录

即使加了外键，也应该让"删客户"对子表的影响是确定的：

```sql
-- 现在的写法漏掉孤儿；改成按父表范围删除，且显式包含已软删的父记录
UPDATE [HR_Client_Contact] SET [Del]=1
WHERE [ClientID] IN (SELECT [ClientID] FROM [HR_Client] WHERE <条件>);
-- 外加一次性清理历史孤儿：
DELETE FROM [HR_Client_Contact]
WHERE [ClientID] NOT IN (SELECT [ClientID] FROM [HR_Client]);
```

要点：

1. **5.1 是必须的**——数据库约束是兜底，应用层的授权校验不能省（否则 admin 与普通用户的行为无法区分）；
2. **5.2 的 `UNIQUE` 优先级高于外键**——它能同时关掉 §5.2 提到的 `Staff.Set_Insert` 竞态问题（当前是 check-then-act，并发下可创建同名账号）；
3. 加外键前必须先清理存量孤儿数据，否则 `PRAGMA foreign_keys=ON` 后相关写入会失败；
4. **`UNIQUE` 索引会让现有的重复数据建索引失败**——上线前必须先去重。

## 6. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| M-40 | 同为 `Set_Insert` 缺校验，但 M-40 是身份字段可伪造，本条是引用字段可伪造 |
| M-34 | 子表越权**读**；本条是子表越权**写**，两者互补 |
| M-43 | `Feedback_Set_Insert` 可向任意 `DiscussID` 写——与本题同构，可并入统一修复 |
| M-54 | 提供 `ClientID` 的获取途径（虽然是 `HR_Client` 的 ID，业务中也不难拿到） |
| M-03 / M-04 | 早期记录的 `Client_File` 越权读/写，本质同类 |
| M-39 / M-41 | 孤儿记录 + 无容量限制 → 持久资源消耗 |

**本条的独特价值：它第一次把"数据库层零约束"这个问题摆出来。** 前面 54 条都聚焦在应用层代码，而这里揭示的是——即使应用层写对了，这套 schema 也没有任何最后一道防线。28 张表 0 外键、0 唯一约束，意味着任何一处应用层校验漏洞都直接变成数据完整性问题。

## 7. 诚实标注

- 本条**已完整实测**：empB 成功向 empA 的客户插入联系人，且 empA 视角可见；孤儿记录被接受且无法级联清理；全库外键数为 0；
- **未逐一实测**其余 8 个从表模块（`Client_Discuss` / `Client_Intention` / `Client_Remind` / `Client_Sale` / `Client_File` / `Client_Aftermarket_Order` / `Client_SendProduct_Order` / `Money` / `Note`）——这些模块的 `Set_Insert` 代码同构（同样是"`ClientID` 仅检查非空 + 服务端生成子 ID"），但受各自 `HR_System_Form` 字段校验影响，未逐一跑通；
- **未验证**孤儿记录对 `Get_Statistics` 的具体影响程度（`Get_Statistics` 的各重载是否带 join 条件取决于调用方，需要逐模块确认）；
- **未验证** `Staff.Set_Insert` 的 check-then-act 竞态能否实际并发触发（需要并发压测，本次未做）；
- 定级 Medium：跨用户污染需要受害者主动查看客户卡片才生效，属于"需要交互"，故未定 High；
- 测试用的 empA/empB 账号、客户、联系人、会话均已清除。
