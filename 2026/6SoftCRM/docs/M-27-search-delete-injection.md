# M-27 `System_Search/Delete` 的 `ID` 无数值校验 → 布尔注入清空全表

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`；因可堆叠注入清空审计日志，上调自 Medium) |
| **漏洞类型** | CWE-89 SQL 注入（数值上下文）/ CWE-862 缺失授权 |
| **前置条件** | 任意已登录账号 |
| **影响** | 一条请求清空**全公司搜索方案**；**并可通过堆叠注入清空审计日志**（已验证） |
| **位置** | `src_HRTL_System/HRTL_System/System_Search.cs:74-86`（`Set_Delete`），SQL 在 `:78` |
| **PCAP** | `pcap/M27-search-delete-injection.pcapng`（2.8 KB） |
| **执行日志** | `pcap/M27-search-delete-injection.log` |
| **重放脚本** | `probe_M27.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Search.cs:74`：

```csharp
private async Task Set_Delete(string ID)
{
    try
    {
        string sql = "DELETE FROM [HR_System_Search] WHERE [ID]=" + sc.DBstr(ID);   // ← 数值上下文 + 无校验
        d.Add_Del_Update(sql);
        await h_Log.Add("删除搜索方案，ID：" + sc.DBstr(ID));
    }
    ...
}
```

三个条件同时成立才构成可利用：

1. **`ID` 直接来自请求体**（`Command=Delete` 的整个 `Data` 就是 ID）；
2. **`[ID]=` 是数值位置，没有引号包裹**；
3. **`DBstr` 完全不处理空格与运算符** —— 它只做 `\`→`/`、`'`→`’`、`(`→`（`、`)`→`）`、`Trim()`。

所以在数值上下文里 `DBstr` **等于什么都没做**。这与 C-5（`System_Search` 的 `[ID]` 堆叠注入）是同一个字段、同一个函数，只是入口不同：

| 漏洞 | 入口 | 注入点 |
|---|---|---|
| C-5 | `System_Search` 的其他命令 | `[ID]` 数值上下文 |
| **M-27** | `System_Search/Delete` | **同一个 `[ID]`** |

## 2. 实测

```
setup：boss「老板的私密搜索方案」(ID=1)，emp01「小李的方案」(ID=2)

emp01 提交：FormName=System_Search&Command=Delete&Data=1 OR 1=1
→ 删除后剩余：（全表已清空，含 boss 的方案）

对照：正常删除 Data=3 → 只删 ID=3，其余保留
```

`1 OR 1=1` 让 `WHERE [ID]=1 OR 1=1` 恒真，`DELETE` 作用于全表。

## 3. 危害

- **破坏他人配置**：搜索方案是用户保存的常用查询条件（常含客户名、金额阈值等业务信息），被清空后用户需重建；
- **不可恢复**：`HR_System_Search` 没有软删除（没有 `Del` 列），`DELETE` 是物理删除；
- **可作为任意 `DELETE` 的跳板（已验证）**：`Microsoft.Data.Sqlite` 默认允许多语句，`C-5` 已证实。本轮实测：

  ```
  注入前 审计日志: 2 条（boss 删客户 / admin 重置配置）
  Data=1; DELETE FROM [HR_System_Log]
  注入后 搜索方案: （空）
  注入后 审计日志: 0
  ```

  **一条请求完成「删配置 + 清痕」** —— 攻击者可先做任意破坏操作，再用这条注入把 `HR_System_Log` 清空，管理员事后完全无法追溯。这是本漏洞最严重的用法，远超"删几条搜索方案"；
- **无归属校验**：即使把 `1 OR 1=1` 换成 `2`，也能删别人的（`WHERE [ID]=2` 不看 `UserName`）；
- 与 **M-13**（日志全员可读）、**H-12**（日志存明文口令）叠加：先读日志掌握情况，再清空日志，再改 admin 口令（H-11），管理员完全无从追溯。

## 4. 为什么容易漏

- `ID` 这个参数名极易被当成"框架保证是数字"，而 `Data` 字段在整个 `Data.ashx` 体系里是没有类型约束的字符串；
- `Set_Delete` 只有 8 行，看起来"就删一行"，不会想到能删全表；
- 同类 `Get_List` 有正确的 `UserName` 过滤，对照之下容易以为 `Delete` 也有；
- C-5 已经记录了这个类，容易认为"`System_Search` 已覆盖"——但 C-5 只测了 `Insert`/查询路径，**`Delete` 的独立入口没测**。

## 5. 修复

```csharp
private async Task Set_Delete(string ID)
{
    // 1) 强类型：必须能解析为 long
    if (!long.TryParse(ID, out long id)) { await h_Log.Add("非法删除参数"); return; }

    // 2) 归属校验：只能删自己的
    string me = await sc.Get_UserName();
    string sql = me == "admin"
        ? "DELETE FROM [HR_System_Search] WHERE [ID]=$id"
        : "DELETE FROM [HR_System_Search] WHERE [ID]=$id AND [UserName]=$me";

    // 3) 参数化
    using var cmd = d.CreateCommand(sql);
    cmd.Parameters.AddWithValue("$id", id);
    cmd.Parameters.AddWithValue("$me", me);
}
```

要点：

1. **数值字段必须在入口 `TryParse`** —— 这是最低成本、最有效的防线；
2. `DBstr` 在数值上下文零防护，任何 `[X]=` + 字符串拼接都必须改用参数；
3. **每个 `Command` 入口都要独立审**：C-5 覆盖了 `System_Search` 的某条路径，不代表 `Delete` 路径也安全；
4. 多语句默认开启（C-5）应关闭：`SqliteConnectionStringBuilder { }` 无法直接禁，但可在 `DB.Add_Del_Update` 里检查语句是否含 `;`（除结尾外）。

## 6. 同类可疑点（本轮未逐条验证）

`grep 'WHERE \[ID\]='` 全仓还有若干处在数值上下文直接拼接。建议统一排查：

```
System_Product / System_Sale / System_Cookie / Office_GPSSign / Office_Memorandum
```

它们的 `Delete` 若同样接受裸 `ID` 字符串，则存在与 M-27 完全一致的注入。**本条作为该类缺陷的代表立项，其余按同一根因修复。**
