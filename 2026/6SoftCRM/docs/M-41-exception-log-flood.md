# M-41 `PageSize=0` → 未捕获的 `DivideByZeroException`，每次请求都写一条完整堆栈到磁盘日志

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`；另含信息泄露维度) |
| **漏洞类型** | CWE-369 除零错误 / CWE-209 错误信息泄露 / CWE-779 日志膨胀 |
| **前置条件** | 任意已登录账号 |
| **影响** | 每次请求写约 270 字节堆栈到 `log/yyyy_MM_dd.txt`；无频控可无限放大；异常被吞、前端无感知 |
| **位置** | `src_HRTL_Public/HRTL_Public/DB.cs:100`（`Get_ListPage`）、`:146`（`Get_ListPage_Join2`） |
| **PCAP** | `pcap/M41-uncaught-exception-log-flood.pcapng`（53 KB） |
| **执行日志** | `pcap/M41-uncaught-exception-log-flood.log` |
| **重放脚本** | `probe_M41.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`DB.Get_ListPage`（`:75`）——**全站所有分页列表的共用实现**：

```csharp
TotalPageCount = ((TotalCount % PageSize == 0L) ? (TotalCount / PageSize) : (TotalCount / PageSize + 1));
//                                                    ^^^^^^^^^^^^^^^^^^^  PageSize 由请求体控制，无零值检查
```

`TotalCount % PageSize` 在 `PageSize == 0` 时抛 `DivideByZeroException`，被外层 `catch` 吞掉：

```csharp
catch (Exception ex) { Log(ex.ToString()); return new List<Dictionary<string, object>>(); }
```

`Log`（`:167`）把 `ex.ToString()` —— **完整堆栈** —— 追加写入磁盘：

```csharp
string text = Path.Combine(AppContext.BaseDirectory, "log");
using StreamWriter streamWriter = new StreamWriter(Path.Combine(text, $"{DateTime.Now:yyyy_MM_dd}.txt"), append: true);
streamWriter.WriteLine($"【{DateTime.Now:yyyy-MM-dd HH:mm:ss}】---------");
streamWriter.WriteLine(Content);
```

`Get_ListPage_Join2`（`:146`）有一模一样的行。

## 2. 实测

```
对 10 个不同模块发 PageSize=0（全部返回 200，前端看到的是空列表）：

   Client       -> {"Data":[],...}
   Client_Contact -> ...
   ... （10 个模块全部触发）

磁盘日志变化：
   log/2026_12_08.txt  11,421 -> 14,086 字节（+2,665）
   DivideByZeroException 条数  2 -> 10

写出的内容：
   【2026-12-08 10:48:56】-------------------------------------------------
   System.DivideByZeroException: Attempted to divide by zero.
      at HRTL_Public.DB.Get_ListPage(String TableName, String FieldList, String Where, String Order,
         Int64 PageSize, Int64 PageIndex, Int64& TotalCount, Int64& TotalPageCount)
```

**10 个请求 → 8 条堆栈 → 约 2.7KB。** 单请求成本约 270 字节，但**没有任何频率限制**，可以无限放大。

## 3. 危害的三个层面

### 3.1 磁盘增长（可用性）

`log/` 目录**没有任何轮转、清理或大小上限**：

```csharp
Path.Combine(text, $"{DateTime.Now:yyyy_MM_dd}.txt")
```

按天分文件，但**从不删除旧文件**。结合 **M-39**（无长度限制）——攻击者可以先用 M-39 把日志 `Content` 字段撑到 200KB，业务操作自动写日志，再叠加本条的堆栈洪泛，`log/` 目录会持续增长且永不清理。

### 3.2 信息泄露（堆栈内容）

每条堆栈都暴露：
- **内部方法签名**与**参数类型**（`String TableName, String FieldList, String Where, String Order, Int64 PageSize...`）；
- **程序集名**（`HRTL_Public.DB`）；
- 出错的行号（`.NET` 的 PDB 若随发布，还会有源码路径）。

这为攻击者提供了精确的代码结构地图。`log/` 目录虽然在 `wwwroot` 之外（无法通过 `UseStaticFiles` 直接访问），但 **C-1 / C-8 的任意文件读取可以直接下载它**：

```http
GET /Down.aspx?Cate=Xls_In_csv&url=../../log/2026_12_08.txt
```

（这一点在 C-8 的验证中已间接确认——`../../Config/Systeming.config` 可读。）

### 3.3 "静默失败"掩盖真实问题

异常在 `DB` 层被吞，返回空列表，接口返回 200。**前端与运维都看不到错误**：

- 管理员以为"这个列表就是没数据"；
- 真实的数据库故障（磁盘满、锁冲突、SQL 语法错误）同样表现成"空列表"；
- 结合 **M-27/M-28**（可清审计日志），攻击者制造的破坏也会表现为"查询返回空"，不易被识别为攻击。

## 4. 同类未捕获异常入口（均已实测）

| 入口 | 载荷 | 异常 |
|---|---|---|
| 任意 `Get_List` | `PageSize=0` | `DivideByZeroException` |
| `Client/Get_SelectList` | `Data={}` | `NullReferenceException`（`hr.Search` 为 null 直接解引用） |
| `System_Form/ColName_Get_List` | `Data=Other` | `NullReferenceException` |
| `System_Log/Get_List` | `PageSize=0` | `DivideByZeroException` |

`System_Log/Get_List` 的 NRE 尤其值得注意——本轮开头我在排查一个"日志插入不生效"的现象时，正是因为 `Get_List` 抛了 NRE 导致返回空，从而误判为"插入失败"。

## 5. 为什么容易漏

- `PageSize=0` 是一个**不合法的输入**，直觉上认为"前端不会这么传"。但 `Data` 是攻击者完全控制的 JSON，前端行为不构成约束；
- `DB.Get_ListPage` 的 `try/catch` 让异常**不冒泡**，所以功能测试、接口测试都不会报错——**这是一条只能通过"看磁盘"发现的漏洞**；
- 已有的 M-16（`TextFieldParser` 句柄泄漏）关注的是"资源未释放"，本条是"资源被写入"，两者同属"日志/临时目录无治理"，但表现完全不同，容易只想到一个；
- `log/` 目录不在 `wwwroot` 内，直觉上认为"不可访问"，但忽略了 C-1/C-8 的任意文件读。

## 6. 修复

```csharp
// 1) PageSize 强校验（在 DB 层统一做，覆盖全部 20+ 个调用方）
if (PageSize <= 0 || PageSize > 2000) PageSize = 20;         // 或抛参数异常
if (PageIndex <= 0) PageIndex = 1;

// 2) 日志写入前做大小与轮转控制
private const long MaxLogBytes = 20L * 1024 * 1024;
// 3) 日志内容脱敏：只记 Message，不记完整堆栈（生产环境）
Log(ex.GetType().Name + ": " + ex.Message);                   // 堆栈进文件只在 Debug 构建

// 4) 不要把"内部异常"静默转成"空列表"
catch (Exception ex) { Log(ex); throw; }                      // 让上层返回 500，前端可见
```

要点：

1. **`PageSize` 的校验应在 `DB` 层统一做**——20 多个调用方各写一遍必然遗漏（这是 M-38 非对称教训的又一次应用）；
2. **完整堆栈不应写入生产日志**，尤其在与"任意文件读取"并存的环境里；
3. **静默吞异常是本项目最普遍的模式**（`catch { }` 出现数百次），它让所有故障都表现为"没数据"，同时掩盖攻击痕迹。这一条应单独立项治理，而非逐处修补；
4. `log/` 目录应加入清理机制，或改用系统的日志框架（Serilog/NLog）带轮转与保留策略。

## 7. 与 M-39 / M-16 的关系

| 条目 | 机制 | 资源 |
|---|---|---|
| **M-39** | 字段无长度上限，大量文本入库 | 数据库 + 内存 |
| **M-41**（本条） | 堆栈无上限写入 | 磁盘（`log/`） |
| M-16 | `TextFieldParser` 未 Dispose | 句柄 + 临时文件 |
| M-23 | 未授权无限制上传 | 磁盘（`wwwroot/`） |

四者叠加是"磁盘三个方向 + 内存一个方向"的完整资源耗尽组合，且每一条都单独成立、单独可利用。
