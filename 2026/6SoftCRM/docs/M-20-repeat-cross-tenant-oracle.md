# M-20 `Client/Repeat` 查重 SQL 无租户过滤 → 跨租户客户存在性 oracle

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **漏洞类型** | CWE-203 通过响应差异造成信息暴露 / CWE-639 越权 |
| **前置条件** | 任意已登录账号 |
| **影响** | 探测**任意员工私有客户名**是否存在，并得到**归属人姓名**；可批量枚举 |
| **位置** | `src_HRTL_Client/HRTL_Client/Client.cs:934-1046`（`Repeat`）<br>查重 SQL：`:990`（Client）/`:965`（Client_Contact）<br>响应构造：`:1026-1034` |
| **PCAP** | `pcap/M20-repeat-cross-tenant-oracle.pcapng`（10.4 KB） |
| **执行日志** | `pcap/M20-repeat-cross-tenant-oracle.log` |
| **重放脚本** | `probe_M20.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Repeat` 的用途是"新建客户时检查是否重名"，但它用来查重的 SQL **完全没有归属或共享条件**：

`Client.cs:990`：

```csharp
stringBuilder.Append("SELECT [Name],[UserName],[Del],[Share]  FROM [HR_Client] WHERE [Del]=0 AND [ID] <> "
                   + sc.DBstr(ID) + "   AND (");
// 后面是 "[Name]='<输入的客户名>'" 或 "[Name] LIKE '%<输入>%'"
```

对比同类的 `Get_List`（`Get_Where`）都带 `AND ([UserName]='我' OR [Share]=1)`，**唯独查重这条没有任何过滤**。

而查询命中后的响应里，直接带出归属人：

`Client.cs:1026-1034`：

```csharp
case "4":
    string userName = row["UserName"].ToString();
    str = "该客户信息至少与 " + await h_Staff.Get_Name(userName) + " 记录的客户有重复";   // ← 给出归属人姓名
    break;
case "3":   // 配置为该值时连客户名一起给出
    str = "该客户信息至少与 " + text + " 记录的客户 【 " + name2 + " 】 有重复";
```

当前实例的配置是：

```
ClientRepeat    = Client$Name     （按客户名比较）
ClientRepeatLike= 2               （LIKE '%..%' 模糊匹配）
ClientRepeatMsg = 4               （报"与 XX 记录的客户有重复"）
```

## 2. 实测

```
对照：emp01 正常 Get_List 能看到的客户 → 0 个（boss 的私有客户不可见）

emp01 探测已存在的私有客户名 "ProjectFalcon"：
POST FormName=Client&Command=Insert  Data={"Name":"ProjectFalcon"}
→ [{"Num":1,"Content":"该客户信息至少与 boss 记录的客户有重复"}]

emp01 探测不存在的名字 "ZZRandomNoSuch123"：
→ True
```

两种响应截然不同：**"有重复 + 归属人 boss"** vs **"True"（创建成功）**。这就是一个干净的布尔 oracle。

## 3. 危害

- **跨租户存在性探测**：普通员工能确认某个客户名是否存在于公司里，即使那是老板的私有客户；
- **泄露归属**：`ClientRepeatMsg=4` 直接告知"是 **boss** 记录的"；若配置为 `3` 还会带出客户名本身；
- **模糊枚举**：`ClientRepeatLike=2` 使用 `LIKE '%输入%'`，所以可以**用片段暴力猜全名** —— 输入 `绝密`、`并购`、`项目` 等常见词，逐个确认是否存在，逐步拼出完整客户名（本实例因中文编码问题未能验证，见第 5 节）；
- **竞争情报**：能探知竞争对手/同事在跟进哪些客户（先确认名字是否存在，再决定是否去抢）；
- 与 **M-13（日志全员可读）** 叠加可交叉验证：先探存在性，再从日志里找对应操作记录；
- 与 **H-13（Transfer 批量接管）** 组合：先用 oracle 定位高价值客户名，再决定是否发起接管。

## 4. 为什么容易漏

- 这个函数叫 `Repeat`（查重），语义上是"防重复"，审阅时容易认为"它只是查一下有没有重名，不返回数据"；
- 它**确实不返回客户列表**，只返回一句提示 —— 但那句提示里带着归属人；
- 查重逻辑通常被当作"辅助功能"，不在"读接口"的审计清单里；
- 同文件里的 `Get_List` 有正确的租户过滤，对比之下容易误以为整个类都做了。

## 5. 顺带发现的编码缺陷（中文名查重失效）

实测时发现：**中文客户名经过 `DBstr` 后落库成了 `%xx` 形态**，导致查重匹配不到原始中文名：

```
插入 "绝密并购项目" → 库中实际存储 '%BE%F8%C3ܲ%A2%B9%BA%CF%EEĿ'
随后用 "绝密" 模糊查重 → True（未命中，因为库里存的是 %xx 而非中文）
```

这带来两个后果：

1. **中文重名检查形同虚设** —— 用户可以用中文名无限创建重复客户；
2. 本漏洞的**模糊枚举能力对中文名受限**（对 ASCII 名完全有效，实测 `ProjectFalcon` 一次命中）。

这个编码问题本身也是一个独立的正确性缺陷（数据被不可逆地转成了 `%xx`），建议单独排期修复。

## 6. 修复

```csharp
// 查重必须限定在"当前用户可见范围"内
string me = await sc.Get_UserName();
string where = "[Del]=0 AND [ID] <> " + id;
if (me != "admin")
{
    where += " AND ([UserName]='" + DBstr(me) + "' COLLATE NOCASE OR [Share]=1)";
}
// 然后才拼字段匹配条件
```

要点：

1. **响应差异也是信息泄露** —— 即使只返回"有/没有"，只要攻击者能反复问，就能枚举；
2. 查重类接口应只回答"你可见范围内是否有重复"，绝不能跨租户；
3. 若业务确实需要全局查重（避免全公司重名），则响应必须**只说"有重复"、不说"是谁的"**（即把 `ClientRepeatMsg` 固定为 `5`），并加频率限制；
4. 中文名的 `%xx` 编码问题必须一起修，否则查重功能本身就是坏的。

## 7. 附：同类查重逻辑

`Repeat` 在 `Client`（`:934`）与 `Client_Contact`（`:965`）各有一份，后者查重 SQL 是：

```csharp
"SELECT [Name],[UserName],[Del],[Share] FROM [HR_Client] WHERE [Del]=0 AND [ClientID] IN (
    SELECT [ClientID] FROM [HR_Client_Contact] WHERE [Del]=0 AND [ID] <> " + ID + " AND (...)) limit 0,1"
```

同样**没有任何归属过滤** —— 普通员工可探测"某个联系人姓名是否存在于全公司任一客户的联系人里"，并得到该客户归属人。已在本漏洞范围内一并记录。
