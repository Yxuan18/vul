# M-19 导入报告的 `ReportID` 未做前缀校验 → 任意路径追加写入（第三个穿越入口）

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N`) |
| **漏洞类型** | CWE-22 路径穿越（写入方向） |
| **前置条件** | 任意已登录账号 |
| **影响** | 以 `append` 模式向任意路径写 `.csv`；可落到静态根 `wwwroot` 并被直接 GET；可反复追加 |
| **位置** | 写入：`src_HRTL_System/HRTL_System/Data_IN_OUT.cs:756`（`Report_csv`）<br>读取：`src/www.Controllers/Url.cs:157`（`Xls_In_Report_csv`） |
| **PCAP** | `pcap/M19-reportid-path-traversal.pcapng`（4.2 KB） |
| **执行日志** | `pcap/M19-reportid-path-traversal.log` |
| **重放脚本** | `probe_M19.sh` |
| **状态** | 已在本地实例复现（写入 `wwwroot/RPT.csv` 并 `GET` 取回 200） |

---

## 1. 漏洞代码

`Data_IN_OUT.cs:752`：

```csharp
public void Report_csv(string ReportID, int row, string Name, string Content)
{
    string text = Path.Combine(AppContext.BaseDirectory, "wwwroot", "HRTL_Temp", ReportID + ".csv");
    FileInfo fileInfo = new FileInfo(text);
    if (!fileInfo.Directory.Exists) { fileInfo.Directory.Create(); }
    using StreamWriter streamWriter = new StreamWriter(text, append: true);   // ← append 模式
    ...
```

`ReportID` 来自请求体（`Input_XLS_In.ReportID`），**没有任何校验**。`Path.Combine` 遇到 `..` 会向上回溯。

对应读取入口（`Url.cs:157`）同样没有校验：

```csharp
case "Xls_In_Report_csv":
    string text4 = Request.Query["ReportID"].ToString() + ".csv";
    string path = Path.Combine(..., "HRTL_Temp", text4);
```

## 2. 实测

```http
POST /AJAX/Data.ashx
Cookie: userToken=nstok
FormName=Client&Command=XLS_In
Data={"Cate":"SetData","FileName":"rep.csv","Sheet":"csv","FirstNo":"1",
      "ReportID":"../RPT","ColSelect":[{"n":0,"ColName":"Name"}]}
```

- 写入前：`wwwroot/RPT.csv` 不存在
- 写入后：`C:\web\6SoftCRM\www\wwwroot\RPT.csv`，58 字节
- 静态中间件直接取回：**`GET /RPT.csv` → 200 (58 bytes)**
- 内容：`"客户基本信息 导入1条数据（成功：1条）"`

## 3. 与 M-15 / C-7 的关系

这是同一个"用户可控路径直接进 `Path.Combine`"缺陷的**第三个实例**，但方向是**写**，且带一个特殊性质：

| 入口 | 方向 | 特殊性质 |
|---|---|---|
| C-7 `Upload_File?GPSSign_Img` | 未授权写 | 扩展名被强制为 `.jpg`，落盘名服务器生成 |
| M-15 `XLS_In.FileName` | 读 | 只解析 `.csv/.xls/.xlsx` |
| **M-19 `Report_csv.ReportID`** | **写** | **`append: true`，可反复追加同一文件；扩展名固定 `.csv`；内容为服务端生成的导入报告** |

`append: true` 这一点值得注意：它意味着**可以持续往同一个文件累积内容**（例如把 `wwwroot/Index.html` 反复追加垃圾数据导致前端不可用）——但需要路径恰好以 `.csv` 结尾，所以能命中的目标有限。

## 4. 可达能力与限制（诚实标注）

| 目标 | 结果 |
|---|---|
| 任意目录下的 `<name>.csv` | ✅ 可创建/追加 |
| `wwwroot` 下（静态根） | ✅ 可写且可 GET，构成内容托管 |
| 非 `.csv` 结尾的文件 | ❌ 代码固定追加 `.csv` 后缀，无法覆盖 `Index.html` / `appsettings.json` |
| 已有文件 | ⚠️ 只能追加，不能覆盖原内容 |
| 读取侧（`Url.cs:157`） | ✅ 可读任意 `<name>.csv`，构成第二条读取路径 |

所以它的**直接危害弱于 C-7**（C-7 未授权且可写任意字节），价值在于：

- 是绕过 C-7 修复的**备用写入路径**（修 `Upload_File` 不会影响这里）；
- 写入静态根后可作为**钓鱼/投递页面**的载体（虽然扩展名是 csv，但可构造 `RPT.csv` 之类的文件名并配合 `Content-Type` 嗅探）；
- 与 M-15 配对：**M-19 写 + M-15 读**，构成一条不依赖 C-1 的完整文件通道。

## 5. 危害

- 任意目录创建 `.csv` 文件，可污染导出目录、填满磁盘（配合 H-4b 的资源耗尽）；
- 写入 `wwwroot` 后可被直接 HTTP 访问，形成同源内容托管；
- `append` 模式可让文件无限增长；
- 与 M-16（句柄泄漏）叠加：这两个缺陷都会在 `HRTL_Temp` 留下不可删除的残留文件，实测时已观察到 `rep.csv` 被锁住无法清理；
- 与 M-15 组成独立于 C-1 的读写通道。

## 6. 修复

```csharp
// 写入侧与读取侧都要改
private static string SafeReportPath(string reportId)
{
    // ReportID 必须是服务端生成的 Guid
    if (!Regex.IsMatch(reportId, @"^[0-9a-fA-F]{32}$"))
        throw new UnauthorizedAccessException("非法 ReportID");

    string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "wwwroot", "HRTL_Temp"));
    string full = Path.GetFullPath(Path.Combine(root, reportId + ".csv"));
    if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        throw new UnauthorizedAccessException("非法路径");
    return full;
}
```

要点：

1. **`ReportID` 应当由服务端在导入开始时生成并返回给客户端**，而不是接受客户端传入；
2. 若要允许客户端指定，必须做 Guid 白名单 + `GetFullPath` 前缀双重校验；
3. `wwwroot` 不应作为任何"运行时生成文件"的落点 —— 运行时数据必须放在 web 根之外；
4. 全仓应建立一条 CI 规则：任何 `Path.Combine` 的最后一个参数若来自 `Request`/`Form`/`JsonToObj`，必须经过 `SafePath()`。
