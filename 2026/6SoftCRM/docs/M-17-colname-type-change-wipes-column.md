# M-17 切换字段类型触发整表 `UPDATE` → 任意列被批量清空

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.1 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H`) |
| **漏洞类型** | CWE-862 缺失授权 / CWE-89 数据清洗语句缺少行范围约束 |
| **前置条件** | 任意已登录账号（`System_Form` 零角色检查） |
| **影响** | **不需要任何注入载荷**，一次合法的配置调用即可把任意表的任意列批量置空 |
| **位置** | `src_HRTL_System/HRTL_System/System_Form.cs:652-676`（`ColName_Set_Update` 的 `Cate` 变更分支） |
| **PCAP** | `pcap/M17-colname-type-change-wipes-column.pcapng`（3.4 KB） |
| **执行日志** | `pcap/M17-colname-type-change-wipes-column.log` |
| **重放脚本** | `probe_M17.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`System_Form.cs:652` 起，用户在系统设置里把某个字段的**类型**（`Cate`）从 `String` 改成 `Date`，就会触发一段"数据清洗"：

```csharp
case "Date":
case "DateTime":
    d.Add_Del_Update("UPDATE [HR_" + item.FormName + "] SET [" + item.ColName + "]=''"
                   + " WHERE date([" + item.ColName + "]) IS NULL");
    d.Add_Del_Update("UPDATE [HR_" + item.FormName + "] SET [" + item.ColName + "]=REPLACE([" + item.ColName + "],'T',' ')"
                   + " WHERE date([" + item.ColName + "]) IS NOT NULL");
    break;
case "Numeric":
    d.Add_Del_Update("UPDATE [HR_" + item.FormName + "] SET [" + item.ColName + "]=''"
                   + " WHERE TYPEOF(CAST([" + item.ColName + "] AS REAL)) = 'real' OR [" + item.ColName + "]='-'");
    break;
```

**必须先纠正一个容易误读的点**：这些语句**并非字面上没有 `WHERE`**。它们有 `WHERE`，但那个 `WHERE` 是**数据清洗条件**（"日期解析不出来" / "是浮点数"），**不是任何行范围或归属约束**。

而这两条 `WHERE` 合起来覆盖了**整个表**：

- 第一条覆盖 `date(col) IS NULL`；
- 第二条覆盖 `date(col) IS NOT NULL`；
- **两者是补集，并集 = 全表**，且两条都是 `SET col=''`。

所以对任意字符串列，把类型改成 `Date` 的净效果是：**该列所有行的值全部变成空字符串**。

`Numeric` 分支同理：任何能 `CAST(... AS REAL)` 的数字会被清空，`'-'` 也被清空。

## 2. 实测

```
改前： ('K1','年框大客户','合同已签')  ('K2','回款客户','待回款')

POST FormName=System_Form&Command=ColName_Update
Data=[{"FormName":"Client","ColName":"Name","Cate":"Date"}]
→ True

改后： ('K1','','合同已签')  ('K2','','待回款')      ← 整表客户名被清空

再对 Notes 改成 Numeric：
改后： ('K1','','')  ('K2','','')                    ← 备注也被清空
```

**整个过程没有使用任何注入、越权或特殊载荷** —— `FormName=Client`、`ColName=Name`、`Cate=Date` 全是前端系统设置页面的正常参数。

## 3. 影响范围

这个接口可以指定**任意 `FormName` + 任意 `ColName`**（`System_Form` 类零角色检查，见 H-11 附录）：

| 攻击载荷 | 后果 |
|---|---|
| `{"FormName":"Client","ColName":"Name","Cate":"Date"}` | 全公司**客户名**清空 |
| `{"FormName":"Client","ColName":"Notes","Cate":"Numeric"}` | 全部**客户备注**清空 |
| `{"FormName":"Money","ColName":"Moneys","Cate":"File"}` | 全部**回款金额**清空（金额是数据表最重要字段） |
| `{"FormName":"Client_Contact","ColName":"Mobile","Cate":"Date"}` | 全部**联系电话**清空 |
| `{"FormName":"Staff","ColName":"…"}` | 员工表任意列 |

`File` / `Audio` / `Video` / `Img` 分支更直接：

```csharp
case "File": case "Audio": case "Video": case "Img":
    d.Add_Del_Update("UPDATE [HR_" + item.FormName + "] SET [" + item.ColName + "]='' WHERE [" + item.ColName + "]<>''");
```

**任何非空的值都会被清空**（`WHERE col<>''` 覆盖所有非空行）。

## 4. 危害

- **不可逆的数据毁损**：清空后无法从业务上恢复，只能回滚备份；
- **无痕**：`HR_Client` 等业务表没有"谁改的"审计字段；`System_Form` 类也不写 `System_Log`；
- **伪装成正常运维**：管理员事后只会看到"字段类型被改过一次"，而数据丢失看起来像是"用户没填"；
- 与 **H-11** 叠加：攻击者改完数据再改 admin 口令，管理员连进来排查的机会都没有；
- **这是比 M-7（列名注入）更干净的破坏路径** —— M-7 需要构造注入载荷、会留下可疑的 `ColName`；M-17 用的是完全合法的参数。

## 5. 为什么容易漏

- 代码本身"看起来没问题"：它有 `WHERE`，注释意图是"清洗脏数据"；
- 危险在于 **`WHERE` 是清洗条件而非范围条件**，审阅时容易把"有 WHERE"当成"安全"；
- 该逻辑只在**修改字段类型**时触发，正常测试（增删改查客户）永远走不到。

## 6. 修复

```csharp
// 1) 字段类型变更必须是 admin-only
if (await sc.Get_UserName() != "admin") return "无权修改字段类型";

// 2) 清洗语句必须限定范围，或改为「先备份后迁移」的两步流程
//    最小修复：加事务 + 行数上限 + 二次确认
long affected = CountRows(item.FormName, item.ColName);   // UPDATE ... WHERE 1=1
if (affected > 100) return $"该操作将影响 {affected} 行，请先导出备份并二次确认";

// 3) 更好的做法：类型变更走"新增列 + 迁移 + 切换"，保留原列
ALTER TABLE HR_Client ADD COLUMN Name_bak TEXT;
UPDATE HR_Client SET Name_bak = Name;
-- 校验后再切换读取来源，原数据永不就地覆盖

// 4) 变更前后写审计（操作者/表/列/影响行数/前后类型）
```

要点：

1. **"清洗脏数据"不能在原列上就地覆盖** —— 一旦判定规则有偏差（如把中文名判成非日期），数据就没了；
2. 所有 `UPDATE ... SET col=''` 都必须回答"影响多少行"，超过阈值就必须拦截；
3. `ColName_Update` / `ColName_Set_Update` 属于系统级配置，**必须加 admin 检查**（当前为零）；
4. 与 M-12（`UPDATE [HR_Client] SET [Share]=?` 无 `WHERE`）是同一类"批量写"缺陷的两个实例，应一起修。
