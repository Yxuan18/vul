# M-3 `Client_File.Get_Content` 无归属校验（按 `FileID` 直取）

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 4.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`) |
| **漏洞类型** | CWE-639 越权访问 (IDOR) |
| **前置条件** | 任意已登录账号 + 知道/猜到目标 `FileID` |
| **影响** | 读取他人客户文档的元数据（文件名、签署人、所属客户名） |
| **位置** | `src_HRTL_Client/HRTL_Client/Client_File.cs:573-598` |
| **PCAP** | 与 M-4 共用 `pcap/M3M4-client-file-idor.pcapng`（11.1 KB） |
| **执行日志** | `pcap/M3M4-client-file-idor.log` |
| **重放脚本** | `probe_M3.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Client_File.cs:573-598`：

```csharp
private async Task<string> Get_Content(string FileID)
{
    string text = "[ID],[ClientID],[FileID]" + await h_Form.Get_SelectColNameList("Client_File", null, "");
    // ← 只有 FileID 一个条件，没有 JOIN HR_Client 做归属校验
    string sql = "SELECT " + text + " FROM [HR_Client_File] WHERE [FileID]='" + sc.DBstr(FileID) + "' AND [Del]=0";
    List<Dictionary<string, object>> list = d.Select(sql);
    if (list != null && list.Count > 0)
    {
        ...
        obj_Client_File.ClientName = h_Client.Get_Name(obj_Client_File.ClientID);
        ...
```

对比同文件的 `Get_List`（`:489`）与 `Set_Update`（`:386`）—— 它们都通过 `Get_Where` 走了

```sql
FROM [HR_Client_File] A LEFT JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID]
WHERE A.[Del]=0 AND B.[Del]=0 AND (B.[UserName]='<me>' COLLATE NOCASE OR B.[Share]=1)
```

**只有 `Get_Content` 漏掉了这层校验。** 这是单点遗漏，不是设计问题，所以修起来很直接。

## 2. 利用与证据

`FileID` 是 32 位 GUID（`Set_Insert` 里 `Guid.NewGuid().ToString("N")`），不可枚举 —— 但会出现在列表接口、导出、日志、前端 DOM、分享链接中，一旦泄露即可直取。

```http
# ① 甲按自己的身份查文档列表 → 看不到乙的
POST /AJAX/Data.ashx
Cookie: userToken=mematok      # memo_a
FormName=Client_File&Command=Get_List
Data={"PageIndex":1,"PageSize":10}
→ 可见文档数: 0

# ② 用乙的 FileID 直取
FormName=Client_File&Command=Get_Content
Data=FILE_B_SECRET
→ {"ID":"1","ClientID":"CID_B","ClientName":"乙的客户",
   "FileID":"FILE_B_SECRET","FileName":"乙的机密合同.pdf","Signatory":"乙"}
```

执行日志：

```
-- 甲按自己的身份查文档列表 (应为空) --
可见文档数: 0
-- 甲用乙的 FileID 直取文档元数据 --
{"ID":"1","ClientID":"CID_B","ClientName":"乙的客户","FileID":"FILE_B_SECRET",
 "FileName":"乙的机密合同.pdf","Signatory":"乙"}
```

归因很清晰：同一身份下 `Get_List` 返回 0 条，`Get_Content` 却返回了他人的完整记录。

## 3. 危害

- 泄露文件名本身即高价值：`XX公司-合同-2026.pdf`、`XX项目-报价单.xlsx` 这类命名直接暴露商业关系与金额线索；
- 同时泄露所属客户名与签署人，可用于拼凑客户图谱；
- 为 **M-4**（向他人客户挂文档）提供"试探哪个 `ClientID`/`FileID` 有效"的探测手段；
- 单独看是信息泄露（不影响数据完整性），故定 Medium。

## 4. 修复

```csharp
private async Task<string> Get_Content(string FileID)
{
    string text = "A.[ID],A.[ClientID],A.[FileID]" + await h_Form.Get_SelectColNameList("Client_File", null, "A.");
    // 复用统一的归属过滤
    string where = await Get_Where(new Input { Client_Search = null });   // A.[Del]=0 AND B.[Del]=0 AND (归属)
    string sql = "SELECT " + text + " FROM [HR_Client_File] A LEFT JOIN [HR_Client] B ON A.[ClientID]=B.[ClientID]"
               + " WHERE A.[FileID]='" + sc.DBstr(FileID) + "' AND " + where;
```

- 所有按 ID 直取的方法都应走同一个归属过滤，**不要各写各的 SQL**；
- 建议在数据访问层强制注入归属条件（如 EF 全局查询过滤器），从机制上避免单点遗漏；
- 对 `FileID` 之类不可枚举标识，仍不能替代授权校验（防的是泄露而非枚举）。
