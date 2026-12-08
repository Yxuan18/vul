# M-13 任意员工可读全公司审计日志

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`) |
| **漏洞类型** | CWE-862 缺失授权 / CWE-532 日志信息暴露 |
| **前置条件** | 任意已登录账号 |
| **影响** | 普通员工读到 admin 与全部同事的操作记录、来源 IP、时间线 |
| **位置** | `src_HRTL_System/HRTL_System/System_Log.cs:118-135`（`Get_List`）→ `Get_ListPage` 回退 `WHERE 1=1` |
| **PCAP** | `pcap/M13-audit-log-exposure.pcapng`（2.2 KB） |
| **执行日志** | `pcap/M13-audit-log-exposure.log` |
| **重放脚本** | `probe_M13.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Log.cs:118-135`：

```csharp
string text = "";
if (!string.IsNullOrWhiteSpace(input.Search.KeyWord))
{
    text = "[Content] LIKE '%" + sc.DBstr(input.Search.KeyWord) + "%'"
         + " OR [IP] LIKE '%"      + sc.DBstr(input.Search.KeyWord) + "%'"
         + " OR [UserName] LIKE '%" + sc.DBstr(input.Search.KeyWord) + "%'";
}
// text 为空时直接传给分页查询
return await Get_ListPage(text, ...);
```

`Get_ListPage` 内部对空条件字符串的处理是**回退为 `WHERE 1=1`**，也就是"没有过滤条件 = 返回全部"。

整个 `System_Log` 类**没有任何角色判断**（`grep '"admin"'` = 0），`Data.ashx` 的门禁只有"已登录"。

## 2. 利用与证据

```http
POST /AJAX/Data.ashx
Cookie: userToken=emptok        # 普通员工 emp01
FormName=System_Log&Command=Get_List
Data={"Search":{},"PageIndex":1,"PageSize":100}
```

执行日志：

```
-- 代码 (System_Log.cs:123): 无 KeyWord 时 text 为空, Get_ListPage 回退为 WHERE 1=1 --
-- 普通员工提交空查询 --
   读到日志数: 2
     admin | 重置系统配置 | 10.0.0.1
     boss | 删除客户【重要合同】 | 10.0.0.9
```

普通员工 `emp01` 不带任何关键字，就读到了 admin 与 boss 的两条操作记录，含**操作者、操作内容、来源 IP、时间**。

## 3. 危害

- **侦察**：攻击者据此掌握内网结构（`10.0.0.x`）、管理员活跃时段、谁在做什么敏感操作，为后续攻击选目标；
- **反取证**：攻击者能看到自己是否已被记录、管理员是否做过"检查登录日志"一类动作（见 H-11 的规避场景）；
- **信息泄露**：日志 `Content` 常含客户名、金额、账号名等业务数据（`Client_*` 模块的写入都会记日志）；
- 若日志中残留口令/令牌（需要确认写入侧是否过滤），会升级为凭据泄露。本次抽查的写入点均只记动作描述，未发现口令；
- 与 **H-11**（改 admin 口令）、**C-5**（堆叠注入）组合：先看日志确认管理员不在线，再动手。

## 4. 修复

```csharp
// 1) 列表只能 admin 看，且必须记"谁看了日志"
if (await sc.Get_UserName() != "admin") return "";

// 2) 条件是白名单拼装，空条件不得退化为 1=1
if (string.IsNullOrWhiteSpace(text)) return "";   // 或返回"请提供查询条件"

// 3) 分页查询内部也要防退化
if (string.IsNullOrWhiteSpace(where)) where = "1=0";   // 默认拒绝，而非默认放行
```

要点：

1. "**空条件 = 全量**"是分页框架的通用陷阱，`Get_ListPage` 应对空 `WHERE` 显式报错或返回空集，让所有调用方都被强制提供条件；
2. 审计日志的读取本身就是一条应当被审计的行为（`Who read the log`）；
3. 建议给日志加"只追加、不可改"保护（SQLite 触发器阻止 `UPDATE`/`DELETE` on `HR_System_Log`），防止攻击者清痕（当前 `System_Log` 类未见删除接口，但整库写入面很广）。
