# M-29 `System_Message/Set_Del` 的 `IDList` 无归属校验 + 数值 `IN()` 上下文 → 一条请求清空全公司站内信

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-89 SQL 注入（数值上下文）/ CWE-639 越权访问 |
| **前置条件** | 任意已登录账号 |
| **影响** | 删除**全公司所有人**的站内信；批量标已读 |
| **位置** | `src_HRTL_System_Message/HRTL_System_Message/System_Message.cs:179-196`（`Set_Del` / `Set_Read`），SQL 在 `:181` 与 `:194` |
| **PCAP** | `pcap/M29-message-idlist-subquery.pcapng`（3.1 KB） |
| **执行日志** | `pcap/M29-message-idlist-subquery.log` |
| **重放脚本** | `probe_M29.sh` |
| **状态** | 已在本地实例复现 |

> **与 M-8 的关系**：M-8 记录的是"无归属校验（IDOR）"这一面，编号落在 Medium。本轮发现**同一个 `IDList` 还构成 SQL 注入**——不需要猜他人消息 ID，`1 OR 1=1` 或一个子查询就能覆盖全表。两者同源不同面，M-29 的这个面危害更高，因此单独成文并把结论上调到 High。

---

## 1. 漏洞代码

`System_Message.cs:179` 与 `:192`：

```csharp
private async Task Set_Del(string IDList)
{
    d.Add_Del_Update("DELETE FROM [HR_System_Message] WHERE [ID] IN (" + sc.DBstr(IDList) + ")");
    await h_Log.Add("删除系统提醒,消息ID:" + sc.DBstr(IDList));
}

private void Set_Read(string IDList)
{
    d.Add_Del_Update("UPDATE [HR_System_Message] SET [Look]=1 WHERE [ID] IN (" + sc.DBstr(IDList) + ")");
}
```

`IDList` 就是请求体的 `Data`（`Data.ashx` 里 `Command=Set_Del&Data=<原样字符串>`）。三个条件同时成立：

1. **没有 `[UserName]` 归属条件** —— 同文件的 `Set_AllDel`（`:167`）和 `Set_AllRead`（`:153`）都正确带了 `WHERE [UserName]='<会话用户>'`，只有这两个按 ID 批量的没有；
2. **`IN (...)` 是数值列表上下文**，`DBstr` 对空格、运算符、`;` 完全不处理；
3. **多语句默认开启** + **子查询可在 `IN()` 里直接写**。

## 2. 实测

### 2.1 布尔注入（不依赖括号）

```
[setup] 3 条消息（2 条属于 boss，1 条属于 emp01）
    [(1,'老板机密一','boss'), (2,'小李消息','emp01'), (3,'老板机密二','boss')]

emp01 → FormName=System_Message&Command=Set_Del&Data=1 OR 1=1
    [(2,'小李消息','emp01'), (3,'老板机密二','boss')]   ← ID=1 与 ID=2 被删（1 OR 1=1 为真）
```

注意 `,` 让 `IN (1 OR 1=1)` 变成 `IN (1)`：**`OR` 在逗号分隔列表里的行为不如子查询直观**，所以真正干净的载荷是下一条。

### 2.2 子查询（最干净的形态，载荷本身是合法 SQL）

```
    before: 3 条（含 2 条 boss 的）
    Data = SELECT [ID] FROM [HR_System_Message]
    after : []      ← 全表清空
```

`IN (SELECT [ID] FROM [HR_System_Message])` 是**完全合法的 SQL**，不需要 `OR`、不需要括号、不需要引号、不需要 `--`。攻击者甚至可以加 `WHERE [UserName]<>'我'` 只删别人的、留下自己的，把破坏伪装成"别人的消息自己消失了"。

### 2.3 `Set_Read` 同样

`UPDATE ... SET [Look]=1 WHERE [ID] IN (SELECT [ID] FROM [HR_System_Message])` —— 把全公司的未读提醒全部静默标记为已读，让所有人错过客户提醒与审批通知，且**界面上没有任何异常**。

## 3. 危害

- **业务通知通道被打断**：站内信是客户提醒（`FormRemind_Push`）、审批、交接的唯一载体。清空后，超期未跟进的客户提醒、到期合同、交接事项全部消失，且 `HR_System_Message` **没有软删除字段**（物理 `DELETE`），**不可恢复**；
- **静默性极强**：`Set_Read` 形态下用户看到的是"消息都没了"，和"我自己读完了/删完了"在界面上无法区分，管理员很难意识到是攻击；
- **一条请求、零成本、全公司**：不需要枚举 ID，不需要知道任何业务数据；
- **与 M-13 / M-27 / M-28 叠加成完整擦除链**：先用 M-13 读审计日志，用 M-29 清站内信，再用 M-27/M-28 清审计日志，最后用 H-11 改 admin 口令 —— 全程无痕迹；
- **同源另一面（M-8）**：即使不注入，直接猜 ID 也能删他人消息。所以修复必须是"加归属条件 **且** 参数化"两条一起，只做一条仍可绕。

## 4. 为什么容易漏

- `IN (" + sc.DBstr(IDList) + ")` 这个写法看起来"已经转义过了"，而且 `IDList` 名字暗示"逗号分隔的数字"，很容易被判为"数值列表，安全"；
- 同文件的 `Set_AllDel` / `Set_AllRead` **写得很正确**（有 `WHERE [UserName]`），对照之下容易认为整类都做了归属校验；
- 首轮把 `System_Message` 归入 M-8（IDOR，Medium）后就关掉了这个类，没有回头测注入面；
- `IN (SELECT ...)` 这种"不用括号"的载荷在常规 SQLi 清单里不常见，容易被 `--` 失败的尝试误导。

## 5. 修复

```csharp
private async Task Set_Del(string IDList)
{
    string me = await sc.Get_UserName();
    // 1) 强类型白名单：只接受逗号分隔的整数
    var ids = IDList.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                     .Select(s => long.TryParse(s, out var v) ? v : (long?)null)
                     .ToList();
    if (ids.Any(i => i == null)) { await h_Log.Add("非法消息 ID 列表"); return; }

    // 2) 参数化 + 归属条件，二者缺一不可
    var pars = ids.Select((_, i) => "$id" + i).ToList();
    string sql = "DELETE FROM [HR_System_Message] WHERE [UserName]=$me AND [ID] IN ("
               + string.Join(",", pars) + ")";
    using var cmd = d.CreateCommand(sql);
    cmd.Parameters.AddWithValue("$me", me);
    for (int i = 0; i < ids.Count; i++) cmd.Parameters.AddWithValue(pars[i], ids[i].Value);
    cmd.ExecuteNonQuery();
}
```

要点：

1. **`Set_Del` 和 `Set_Read` 都必须改**——只改一个，另一个仍是全表入口；
2. **归属条件不能省**：加了参数化但不加 `[UserName]=$me`，攻击者枚举 ID 仍能删他人消息（M-8）；
3. **`IN()` 列表是数值上下文的典型代表**，本项目里还有 17 处同款（`Client_Sale`、`Office_GPSSign`、`Staff`、`System_Product`… 见 M-30 的普查），应统一改为参数化，而不是逐个打补丁；
4. **`Add_Del_Update` 应拒绝多语句**（见 M-28 §5.3）——本条的堆叠能力由此关闭。
