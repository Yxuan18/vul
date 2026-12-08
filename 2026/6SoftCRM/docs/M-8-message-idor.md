# M-8 `System_Message` 可读/删他人站内消息

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.4 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:L`) |
| **漏洞类型** | CWE-639 越权访问 (IDOR) |
| **前置条件** | 任意已登录账号 |
| **影响** | 把他人消息标记已读、删除他人消息 |
| **位置** | `src_HRTL_System_Message/HRTL_System_Message/System_Message.cs:175-195` |
| **PCAP** | `pcap/M8-message-idor.pcapng`（3.1 KB） |
| **执行日志** | `pcap/M8-message-idor.log` |
| **重放脚本** | `probe_M8.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Message.cs:175-195`：

```csharp
case "Set_Del":
    d.Add_Del_Update("DELETE FROM [HR_System_Message] WHERE [ID] IN (" + sc.DBstr(IDList) + ")");   // ← 无 [UserName] 条件
case "Set_Read":
    d.Add_Del_Update("UPDATE [HR_System_Message] SET [Look]=1 WHERE [ID] IN (" + sc.DBstr(IDList) + ")");  // ← 同上
```

对比同文件的 `Set_AllRead` / `Set_AllDel`（`:153` / `:167`）——它们都正确地带了 `WHERE [UserName]='<会话用户>'`。**只有按 ID 批量的这两个漏了归属条件。**

`IDList` 直接来自请求体 `Data`，`IN (...)` 是数值上下文，`DBstr` 只需处理引号——但这里根本不需要绕过什么，因为**没有任何归属校验**。

## 2. 利用与证据

```http
# 甲的会话，把乙的消息(ID=2) 标记已读
POST /AJAX/Data.ashx
Cookie: userToken=msgtok        # msg_a
FormName=System_Message&Command=Set_Read&Data=2

# 删除乙的消息
FormName=System_Message&Command=Set_Del&Data=2
```

执行日志：

```
-- 初始状态 --
    [(1, 'msg_a', 0), (2, 'msg_b', 0)]
-- 甲把乙的消息(ID=2) 标为已读 --
    [(1, 'msg_a', 0), (2, 'msg_b', 1)]
-- 甲删除乙的消息(ID=2) --
   删除后: [(1, 'msg_a')]
```

## 3. 危害

- 可**销毁**他人的系统提醒（客户提醒、审批通知、交接消息）—— 让同事错过关键业务通知；
- 可把他人未读消息静默标为已读，掩盖通知；
- 消息内容本身没有泄漏（`Get_List` 有正确的归属过滤），所以定 Medium 而非 High；
- 与 **M-2**（删考勤）性质类似：都是"破坏性操作无归属校验"。

## 4. 修复

```csharp
// 统一加归属条件，不要因为"按 ID 批量"就跳过
d.Add_Del_Update("UPDATE [HR_System_Message] SET [Look]=1 WHERE [UserName]='"
    + sc.DBstr(await sc.Get_UserName()) + "' AND [ID] IN (" + sc.DBstr(IDList) + ")");
```

要点：
1. `IDList` 还应逐项 `int.TryParse` 校验，避免数值上下文注入（参见 C-5）；
2. 建议把"当前用户"作为数据访问层的隐式条件，避免每处手写时漏掉；
3. 对 `Set_Del` / `Set_Read` 增加"影响行数"校验，越权时返回错误而非静默成功。
