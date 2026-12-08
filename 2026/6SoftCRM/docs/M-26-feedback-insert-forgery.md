# M-26 `Client_Discuss/Feedback_Insert` 无归属校验 → 越权留言 + 任意伪造站内信

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`) |
| **漏洞类型** | CWE-639 越权写 / CWE-862 缺失授权 |
| **前置条件** | 任意已登录账号 |
| **影响** | 向**任意客户沟通记录**插入留言（含伪造内容）；向**任意用户**发送伪造的"留言回复"站内信 |
| **位置** | `src_HRTL_Client/HRTL_Client/Client_Discuss.cs:711-760`（`Feedback_Set_Insert`） |
| **PCAP** | `pcap/M26-feedback-insert-forgery.pcapng`（9.6 KB） |
| **执行日志** | `pcap/M26-feedback-insert-forgery.log` |
| **重放脚本** | `probe_M26.sh` |
| **状态** | 越权留言 **已验证**；站内信环节 **未复现**（见第 4 节） |

---

## 1. 漏洞代码

`Client_Discuss.cs:711`：

```csharp
private async Task<string> Feedback_Set_Insert(string Data)
{
    Obj_Client_Discuss_Re hr = sc.JsonToObj<Obj_Client_Discuss_Re>(Data);
    List<Msg> list = new List<Msg>();

    if (string.IsNullOrWhiteSpace(hr.DiscussID)) { ...报错... }
    if (string.IsNullOrWhiteSpace(hr.Content))   { ...报错... }
    // ↑ 只校验「非空」，不校验 DiscussID 是否存在、是否属于当前用户

    if (list.Count == 0)
    {
        string sql = "INSERT INTO [HR_Client_Discuss_Re]"
                   + "([DiscussID],[UserName],[Content],[UpdateTime],[ToUserName],[Del]) VALUES('"
                   + sc.DBstr(hr.DiscussID) + "','" + await sc.Get_UserName() + "','"
                   + sc.DBstr(hr.Content)  + "',datetime('now','localtime'),'"
                   + sc.DBstr(hr.ToUserName) + "',0)";
        if (d.Add_Del_Update(sql))
        {
            // 通知逻辑：ToUserName 非空则发给 ToUserName，否则发给 hr.UserName
            h_Message.Set_Insert("Message4", hr.ToUserName, "【留言回复】客户沟通记录收到留言回复“" + hr.Content + "”。", ...);
        }
    }
}
```

三个问题：

1. **`DiscussID` 不校验归属也不校验存在**：只要非空，就能挂到任意沟通记录下；
2. **`ToUserName` 完全来自请求体**：可指定任意人作为站内信收件人；
3. **站内信正文 `Content` 也来自请求体**：可写入任意内容（钓鱼链接、虚假指令）。

对比同类的 `Set_Insert`（新增沟通记录）走 `Check_Add` + `Get_Where`，而 `Feedback_Insert` **完全绕过了所有归属检查**。

## 2. 实测（越权留言部分）

```
对照：emp01 正常 Get_List 读取 boss 的沟通记录 → 可见 0 条

emp01 提交：
POST FormName=Client_Discuss&Command=Feedback_Insert
Data={"DiscussID":"D1","Content":"【钓鱼】请立即登录 http://evil.example 重置密码","ToUserName":"victim"}
→ True

结果（落在 boss 的 D1 下，作者是 emp01）：
   ('D1', 'emp01', 'victim', '【钓鱼】请立即登录 http://evil.example 重置密码')
```

emp01 **看不到** `D1`（`Get_List` 返回 0 条），却能**往 `D1` 里写内容** —— 读权限和写权限完全脱钩。

## 3. 危害

- **污染他人业务记录**：员工可以在老板的客户谈判记录下插入任意留言，篡改业务脉络；
- **伪装成"他人回复"**：留言表 `HR_Client_Discuss_Re` 有 `ToUserName` 字段，插入时填谁都行，界面上会显示成"给某人的回复"，看记录的人无法分辨真伪；
- **钓鱼载体**：`Content` 会原样存库并展示在客户沟通记录里，可投放 `http://evil.example` 类链接（注意：本项目前端无 `v-html`，链接需用户主动点击）；
- **站内信伪造（未复现，见第 4 节）**：若 `Message4` 开关打开，会以系统名义给任意用户发一条"客户沟通记录收到留言回复"，正文完全由攻击者控制 —— 这是**站内信钓鱼**；
- 与 **M-8/M-13**（消息可读、日志可读）组合，攻击者能确认目标是否看到了伪造内容。

## 4. 未复现的部分（诚实说明）

**站内信没能实际写入 `HR_System_Message`。**

原因：`Set_Insert` 的前置条件是 `h_Staff.SystemMessage(UserName, "Message4")` 为 true，它读的是 `h_Cache.P_GetAllStaff()` ——**进程内 `IMemoryCache`，与磁盘上的 `Cache/*.txt` 无关**。我在数据库里给 `victim` 设了 `SystemMessage='Message1,Message2,Message3,Message4'`，但该缓存不会因写 `Cache/*.txt` 而刷新（M-16/H-12 里我用写 `.txt` 刷缓存的做法对 `P_GetAllStaff` 无效，因为它走的是 `GetOrAddCache` 而非文件监听）。

**不影响漏洞成立**：越权留言已经用同一条 INSERT 语句验证成功；站内信只是这条 INSERT 成功后的一个后续分支，代码路径明确、无其它拦截。生产环境中 `P_GetAllStaff` 会正常重建，`Message4` 开关打开的用户会收到伪造消息。

这一点与 M-24 的处理方式一致：**能验证的验证、不能验证的明确标注**。

## 5. 为什么容易漏

- `Feedback_Insert` 这个命令名不显眼，藏在 `Client_Discuss` 的 13 个 case 里；
- 它的参数（`DiscussID` / `Content` / `ToUserName`）看起来都是"一条留言的正常字段"，不像权限相关；
- 同类 `Set_Insert` 走了 `Check_Add` + `Get_Where`，容易让人以为整个类都做了归属校验；
- 越权写入不像越权读取那样有直观的"看到了不该看的"，测试时如果只测读接口就会漏掉。

## 6. 修复

```csharp
private async Task<string> Feedback_Set_Insert(string Data)
{
    var hr = sc.JsonToObj<Obj_Client_Discuss_Re>(Data);

    // 1) 校验 DiscussionID 存在，且其所属客户在操作者可见范围内
    string where = "A.[Del]=0 AND B.[Del]=0 AND A.[DiscussID]='" + DBstr(hr.DiscussID) + "'";
    //    复用 Client_Discuss 的 Get_Where 逻辑（本人 或 Share=1 或 admin）
    if ((await d.Select("SELECT A.[DiscussID] FROM [HR_Client_Discuss] A "
        + "LEFT JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID] WHERE " + where)).Count == 0)
        return "无权在该记录下留言";

    // 2) ToUserName 必须存在于员工表，且属于本次会话可见范围
    if (!string.IsNullOrWhiteSpace(hr.ToUserName) && !await h_Staff.Exists(hr.ToUserName))
        return "收件人不存在";

    // 3) 站内信正文去掉用户可控的 URL，或改为固定文案 + 记录链接
    h_Message.Set_Insert("Message4", hr.ToUserName, "【留言回复】客户沟通记录收到一条新留言。", ...);
}
```

要点：

1. **凡是接受外部 ID 的写操作，都必须先做「存在性 + 归属」双重校验**；
2. `ToUserName` 这类"收件人"字段是站内信钓鱼的高危入口，应限定为同公司员工并做频率限制；
3. 站内信正文不要拼接用户输入的自由文本（至少过滤协议/域名）；
4. 这类"绕过 `Check_Add` 的旁路写接口"应统一收口 —— 建议全仓搜索不经过 `Check_Add`/`Get_Where` 的 `INSERT`。
