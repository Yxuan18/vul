# M-39 全站无输入长度上限 → 单字段 200KB 可入库并无限累积

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H`；可用性影响明确，但需多次请求) |
| **漏洞类型** | CWE-770 无资源限制 / CWE-1284 输入长度校验不当 |
| **前置条件** | 任意已登录账号（部分入口无需登录） |
| **影响** | 单个文本字段无长度上限；可无限累积导致数据库膨胀、内存占用上升、备份/查询变慢 |
| **位置** | 全站缺失（`grep StringLength\|MaxLength` = **0 处**）；`src/Program.cs:23` 仅限制 multipart 总量 |
| **PCAP** | `pcap/M39-no-length-limit.pcapng`（1.4 MB） |
| **执行日志** | `pcap/M39-no-length-limit.log` |
| **重放脚本** | `probe_M39.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 现状：全站零长度校验

```bash
$ grep -rn 'StringLength|MaxLength' src*/ --include=*.cs | wc -l
0
```

唯一的资源限制在 `Program.cs:23`：

```csharp
options.MultipartBodyLengthLimit = 1073741824L;      // 1GB（这是上限，不是防护）
```

这行设置的是"允许最大 1GB 请求体"，方向恰好反了——它放宽了限制，而不是收紧。对单个字段的长度没有任何约束。

`Obj_*` 数据类全部是裸 `public string Xxx { get; set; }`，没有 `[StringLength]`、没有 `[MaxLength]`，反序列化后直接拼接进 SQL。

## 2. 实测

```
[setup] 搜索方案表已清空
单字段载荷: 200,000 字符（约 200KB）

提交一次 →  落库: [(1, 200000, 1)]                    ← Name 字段 20 万字符
再提交 6 次 →  共 7 条，Name 合计 1,400,000 字符 ≈ 1.3 MB
              DB 文件从 ~940KB 增至 2,015,232 字节
```

**每个请求 200KB，永不触发任何拒绝**（远低于 1GB 的 multipart 上限），且无条数上限。

## 3. 可用性影响的三条路径

### 3.1 数据库文件膨胀

SQLite 单文件，所有表在同一个 `Data23.config` 里。持续写入大字段会：
- 撑大主库文件（备份时间线性增长）；
- 影响 VACUUM / 备份 / 复制的可行性；
- 与 **M-23**（未授权无限上传文件）叠加时，磁盘同时被"文件 + 数据库"两头挤压。

### 3.2 内存常驻

`HRTL_Cache.P_GetAllSearch()`（`HRTL_Cache.cs:38`）的结果是**整表**缓存：

```csharp
public List<Dictionary<string, object>> P_GetAllSearch()
{
    return GetOrAddCache("P_GetAllSearch", () =>
    {
        string sql = "SELECT [ID],[Name],[Content],[UserName],[FormName] FROM [HR_System_Search]";
        return _db.Select(sql);                      // ← 无 WHERE，无 LIMIT
    });
}
```

`P_GetAllStaff` / `P_GetAllForm` / `P_GetAllCookie` 同样是整表缓存。写入 21MB 文本后，**这 21MB 会随缓存整表常驻进程内存**，且缓存过期时间 1800 秒——每次失效重载都要重新读全表。

这解释了本轮实测中的一个现象：应用进程内存从 52MB 增长到 129MB+。

### 3.3 缓存失效风暴

`Set_Insert` 每次调用都执行 `h_Cache.CacheFile_Set("P_GetAllSearch")`——**主动让缓存失效**。攻击者连续写入时，每个请求都导致下一次读取重建整表缓存，形成"写 → 失效 → 全表重读 → 内存暴涨"的循环。

## 4. 无长度校验的字段清单（部分）

| 表 | 字段 | 备注 |
|---|---|---|
| `HR_System_Search` | `Name`, `Content` | **本条实测** |
| `HR_Client` | `Text1`..`Text20`, `Notes`, `Name` | 20 个自由文本列 |
| `HR_System_Log` | `Content` | 每次业务操作都写一条 |
| `HR_System_Message` | `Content` | 站内信 |
| 所有 `Client_*` | `Text1`..`Text20` | 9 个模块 × 20 列 |

`HR_Client` 有 20 个 `Text*` 列，**单条客户记录就可承载数 MB**。

## 5. 为什么容易漏

- 长度校验在大多数安全清单里排在很低的位置（通常归入"输入验证"，与 SQLi/XSS 混在一起），单独审视时优先级不高；
- 应用**确实**给图片做了压缩（`CompressImage`）、给上传做了扩展名白名单，这两处容易被当成"已经有资源管理了"；
- `MultipartBodyLengthLimit = 1GB` 这一行在代码里看起来像"有配置"，实际是放宽而非收紧；
- 单次请求只写 200KB，**单看一个请求完全无害**，必须考虑累积效应才能看出来。

## 6. 修复

```csharp
// 1) 数据类加长度约束（DataAnnotations 在 ASP.NET Core 里会被模型绑定自动校验）
public class Obj_System_Search
{
    [StringLength(100, MinimumLength = 1)]
    public string Name { get; set; }

    [StringLength(4096)]
    public string Content { get; set; }
}

// 2) 全局把 multipart 收紧到业务真实需要
options.MultipartBodyLengthLimit = 32L * 1024 * 1024;      // 32MB 足够

// 3) 反序列化后统一截断/拒绝（不依赖 DataAnnotations 是否生效）
private string Clip(string s, int max) =>
    s == null ? "" : (s.Length <= max ? s : s.Substring(0, max));

// 4) 整表缓存加条数上限
string sql = "SELECT ... FROM [HR_System_Search] ORDER BY [ID] DESC LIMIT 5000";
```

要点：

1. **长度校验应集中在反序列化之后、业务逻辑之前**，而不是每个方法各写一遍（否则必然遗漏，参照 M-38 的非对称教训）；
2. `Text1..Text20` 这类"自定义字段"应有统一的模板化长度限制（如 2000 字符），不要依赖产品配置；
3. `P_GetAll*` 系列**四个方法都读全表**，应加 `LIMIT` 或改为按需查询——这同时也是性能问题；
4. `MultipartBodyLengthLimit = 1GB` 应下调到业务实际需要的量级。

## 7. 与 M-23 的区分

| 条目 | 载体 | 限制情况 |
|---|---|---|
| M-23 | `Upload_File` 上传的**文件** | 无容量/数量限制，未授权 |
| **M-39** | JSON 请求体里的**文本字段** | 无长度限制，需登录（部分入口无需） |

两者的共同点是"没有资源上限"，区别是载体：M-23 写磁盘，M-39 写数据库 + 内存。**同时利用时，磁盘与内存被双向挤压**——M-23 撑大文件系统，M-39 撑大数据库文件并抬高进程内存。
