# M-51 停用/删除账号不撤销会话：系统没有"踢人"能力，权限收回完全失效

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`；被辞退员工可继续操作，管理员夺回口令也无效) |
| **漏洞类型** | CWE-613 会话过期不充分 / CWE-672 凭据在生命周期后仍有效 |
| **前置条件** | 已有一份有效 `userToken`（任何账号），且该账号已被停用或删除 |
| **影响** | 停用/删除账号后，其旧会话仍可读写全部业务数据；管理员无任何手段使其失效 |
| **位置** | `StrClass.cs:75-99`（`Get_A_Cache` 不复查 `HR_Staff`）；`Staff.cs:512-538`（`Set_Stop` 不清会话）；`Staff.cs:493-510`（`Set_Delete` 不清会话） |
| **PCAP** | `pcap/M51-deactivation-no-session-revoke.pcapng`（8.5 KB） |
| **执行日志** | `pcap/M51-deactivation-no-session-revoke.log` |
| **重放脚本** | `probe_M51.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 核心缺陷：会话校验不复查账号状态

整套系统的每次请求都只做一件事来确认身份（`StrClass.cs:75-99`）：

```csharp
public async Task<string> Get_A_Cache(string Name)
{
    string sql = "SELECT [ID],[Value] FROM [HR_A_Cache] "
               + "WHERE [Cookie]='" + DBstr(userToken) + "' "
               + "AND [UA]='" + DBstr(text) + "' "
               + "AND [Name]='" + DBstr(Name) + "' "
               + "AND [EndTime] > date('now', 'localtime')";
    List<Dictionary<string, object>> list = d.Select(sql);
    if (list != null && list.Count > 0)
    {
        // 续期
        d.Add_Del_Update("UPDATE [HR_A_Cache] SET [EndTime]=datetime('now','localtime','+3 day') WHERE [ID]=" + text2);
        result = list[0]["Value"].ToString();
    }
    return result;
}
```

**只查 `HR_A_Cache`，从不 join `HR_Staff`。** 因此它回答的问题只有"这个 `userToken` 是什么时候发出去的"，而不是"这个 `userToken` 现在是否还应该有效"：

- 不查 `HR_Staff.AccountStatus`（停用标记）；
- 不查 `HR_Staff.Del`（删除标记）；
- 不查账号是否还存在。

`Data.cs:79` 的唯一鉴权就是这一句：

```csharp
if (!string.IsNullOrWhiteSpace(await sc.Get_UserName()))    // ← 会话存在 = 有权限
```

**换句话说：`HR_Staff` 表里的状态字段只影响"能不能登录"，不影响"登录后还能不能操作"。**

## 2. 全仓只有一处会话清理，且不按人清

```
grep -rn 'HR_A_Cache' src_HRTL_Staff/ src_HRTL_System/ src/www.Controllers/
  →  Url.cs:237:  DELETE FROM [HR_A_Cache] WHERE [EndTime]<date('now','localtime')
```

**仅有一处，且只删"已过期的行"。** 这一处是纯粹的家务清理，与"权限收回"无关。

`Staff.Set_Stop`（`Staff.cs:512-538`）——停用账号时需要做的三件事，它做了两件：

```csharp
string text = "SELECT [UserName] FROM [HR_Staff] WHERE [AccountStatus]='启用' AND [UserName]<>'admin' AND " + Get_Where(input);

// ① 把该员工的客户转移给接收人          ← 做了
d.Add_Del_Update("UPDATE [HR_Client] SET [UserName]='" + sc.DBstr(userName) + "' COLLATE NOCASE WHERE [UserName] COLLATE NOCASE IN (" + text + ")");

// ② 清掉该员工的 HR_System_Cookie（那是"记住密码"用的免登录凭据）
d.Add_Del_Update("DELETE FROM [HR_System_Cookie] WHERE [UserName] COLLATE NOCASE IN (" + text + ")");

// ③ 把 HR_Staff.AccountStatus 改成'停用'  ← 做了
d.Add_Del_Update("UPDATE [HR_Staff] SET [AccountStatus]='停用' WHERE [UserName] COLLATE NOCASE IN (" + text + ")");

// ✗ 缺失：DELETE FROM [HR_A_Cache] WHERE [Value] LIKE '<userName>$,$%'
```

`Set_Delete`（`Staff.cs:493-510`）同样：

```csharp
string sql = "DELETE FROM [HR_Staff] WHERE [UserName] IN (" + text + ")";
d.Add_Del_Update(sql);
h_Cache.CacheFile_Set("P_GetAllStaff");
// ✗ 缺失：会话清理
```

**值得注意的是第 ② 步**：开发者想到了"清除该员工的免登录 Cookie"，说明"停用时要清理凭据"这个念头是存在过的——但清错了对象。`HR_System_Cookie` 是"记住密码"的自动登录凭据，而 `HR_A_Cache` 是当前活跃会话；前者少清一次用户下次登录会失败，后者不清则**已登录的会话永久有效**。真正需要清的那个表被漏掉了。

## 3. 实测

```
[setup] emp02 已登录（会话 empt02），admin 已登录

-- 步骤1: 确认 emp02 会话有效 --
    读: 200 '0'

-- 步骤2: admin 停用 emp02（Staff/Stop）--
    HR_Staff.AccountStatus = ('停用',)          ← 状态改了
    HR_A_Cache 中 emp02 的会话行数 = 1          ← 会话还在

-- 步骤3: 用"已被停用"账号的旧 Cookie 继续访问 --
    读: 200 '0'                                 ← 正常读
    写: 200 'True'                              ← 正常写！
    DB 中新建的客户: [('dcbcfcbe...','停用后创建','admin')]

-- 步骤4: 物理删除 emp02 后再试 --
    HR_Staff 中 emp02 行数 = 0                  ← 账号已不存在
    已删账号读: 200 '0'
    已删账号写: 200 'True'
    DB 中新建的客户: [('83fcffdf...','幽灵创建','admin')]  ← 幽灵也能写数据
```

**账号在 `HR_Staff` 里已经不存在了，`userToken` 依然能创建客户。**

（注：步骤 3/4 里新建客户的 `UserName` 是 `admin`，那是因为本轮请求体里显式传了 `{"UserName":"admin"}` 而系统采信了它——这是 M-40 的问题。此处只借它证明"写入确实成功了"。）

## 4. 危害场景

### 4.1 离职员工的"幽灵账号"

这是最现实的场景，也是本条最危险的地方：

1. 员工 A 提出离职，IT 在系统里"停用"其账号；
2. A 的浏览器里 `userToken` 还在，且因为是滑动续期（M-49），**只要 A 偶尔发一次请求就永不过期**；
3. A 在离职后仍可：读全部客户资料、导出客户名单（`PageSize>2000` 走导出分支）、创建/修改/删除客户、读全部消息与日志；
4. 即使 IT 把 A 的账号**物理删除**，上述能力依然保持——因为凭据存在另一张表里。

**"停用账号"在管理界面上看起来是一个完整的动作（状态变成"停用"、客户被转走），实际上没有收回任何访问权。**

### 4.2 入侵响应完全失效

结合 M-49 已记录的"改密不清会话"：

| 管理员以为做了 | 实际效果 |
|---|---|
| 改口令 | 旧会话仍有效（M-49 §4.2） |
| 停用账号 | 旧会话仍有效——**读、写都可用**（本条） |
| 删除账号 | 旧会话仍有效——**读、写都可用**（本条） |
| 让用户点"退出" | 只删当前浏览器那一行（M-49 §3） |
| —— | 系统**没有**"踢出所有会话"的功能 |

发现被入侵后的标准响应动作，**在这个系统里一个都不管用**。攻击者只要拿到过一次 `userToken`，此后无论管理员做什么，访问权都不会被收回。

### 4.3 与 H-11（改 admin 口令）的叠加

H-11 已证实任意登录用户可把 `admin` 的口令改掉。攻击者改密后：

- 真正的管理员无法登录（口令已被改）；
- 管理员即使通过数据库或备份恢复口令，攻击者的会话仍在；
- 管理员想"停用 admin"来阻止攻击者——**但 `Set_Stop` 的 SQL 里写死了 `[UserName]<>'admin'`，admin 根本停不掉**：

```csharp
string text = "SELECT [UserName] FROM [HR_Staff] WHERE [AccountStatus]='启用' AND [UserName]<>'admin' AND " + Get_Where(input);
```

**所以 admin 被接管后，系统内不存在任何收回手段。** 唯一的办法是直接操作数据库删 `HR_A_Cache`。

## 5. 为什么容易漏

- `Get_A_Cache` 的方法名与职责看起来完全合理——"根据 token 查会话"，没人会期望它去 join 用户表；
- `Set_Stop` 里**确实有一条 `DELETE FROM [HR_System_Cookie]`**，粗看会以为"停用时清凭据了"，但它清的是另一个表（免登录 Cookie，不是活跃会话）；
- "停用"这个操作的语义在界面上是完整的（状态变了、客户转走了），功能测试不会去试"停用后旧 Cookie 还能不能用"；
- 系统没有会话管理界面，所以"能不能踢人"这个需求从未被显式提出；
- 账号删除后会话仍有效这一点，只有在**主动用旧 Cookie 重放**时才能发现。

## 6. 修复

### 6.1 最小修复：`Get_A_Cache` 复查账号状态

```csharp
string sql = "SELECT c.[ID], c.[Value] FROM [HR_A_Cache] c "
           + "INNER JOIN [HR_Staff] s ON s.[UserName] = (SELECT ... 从 c.[Value] 取出 userName) "
           + "WHERE c.[Cookie]=... AND c.[UA]=... AND c.[Name]=... "
           + "AND c.[EndTime] > date('now','localtime') "
           + "AND s.[Del]=0 AND s.[AccountStatus]='启用'";
```

`HR_A_Cache.Value` 的格式是 `userName$,$name`，可用 SQLite 的 `substr`/`instr` 切出 `userName` 再 join。注意 `Set_A_Cache` 里对 `Value` 做过 `DBstr`，比较时需保持一致。

### 6.2 根本修复：停用/删除/改密时主动清会话

```csharp
// Staff.cs Set_Stop / Set_Delete 中补上（text 变量已可用）
d.Add_Del_Update("DELETE FROM [HR_A_Cache] WHERE [Value] LIKE ... ");   // 按 userName 批量删

// 改密（Staff.Set_Update 里检测到 PassWord 变化时）同样要清
```

因为 `value` 列是 `userName$,$name` 格式，可以直接按前缀匹配；或在 `HR_A_Cache` 加一个 `UserName` 列，索引更清晰。

### 6.3 补一个"会话管理"入口

管理员需要能看到"当前在线会话"并逐个踢出。这是入侵响应的基础能力，缺失它意味着任何凭据泄露都不可逆。

要点：

1. **6.1 与 6.2 都要做**——6.1 保证"状态变了立刻生效"，6.2 保证"清理是显式的、可审计的"；
2. **`Set_Stop` 里 `[UserName]<>'admin'` 这个硬编码需要重新审视**：它本意是防误停 admin，但代价是 admin 无法被停用——在 admin 被接管时这是致命的（见 §4.3）。合理的做法是"允许停用 admin，但要求二次确认 + 强制至少保留一个启用状态的 admin"；
3. 会话表应加 `CreateTime` 与 `UserName` 列，当前只有 `EndTime`，连"这个会话什么时候建立的"都查不到。

## 7. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| M-49 | 滑动续期无止境 → 本条中"旧会话"实际上永远不过期 |
| M-45 | Cookie 无 `HttpOnly` → 会话易被窃取，而窃取后无法收回 |
| M-5 | 登录不轮换 token → 会话固定 |
| H-11 | 改 admin 口令 → 本条使攻击者会话不可撤销，接管变成永久 |
| **M-51**（本条） | 权限收回机制完全缺席 |

**会话管理至此形成完整的四缺陷画像**：

| 缺陷 | 后果 |
|---|---|
| 不可轮换（M-5） | 会话固定 |
| 不可 `HttpOnly`（M-45） | 易被窃取 |
| 不可过期（M-49） | 窃取后长期有效 |
| **不可收回（M-51）** | **发现后也无法补救** |

前三条是"让攻击者更容易拿到并保持会话"，第四条是"让防守方无法止损"。**第四条在实际入侵响应中的代价最高**——它意味着一旦凭据泄露，事件就没有终点。

## 8. 诚实标注

- 本条**已实测**：停用后旧 Cookie 可读可写、物理删除后旧 Cookie 仍可读可写，PCAP 与日志中完整可见；
- 测试中第一次尝试"停用"失败，原因是我用了一个虚构的 `admin` 会话，而 `Set_Stop` 内层要求 `Get_UserName()=="admin"` 通过——补了真实 admin 会话后成功。这一点不影响结论；
- 测试用的 `emp02` 账号与所有测试会话、测试客户均已清除。
