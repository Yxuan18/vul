# M-15 `XLS_In` 的 `FileName` 未做前缀校验 → 同类路径穿越的第二入口

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`) |
| **漏洞类型** | CWE-22 路径穿越 |
| **前置条件** | 任意已登录账号 |
| **影响** | 服务端打开任意路径的 `.csv/.xls/.xlsx` 文件并按表格解析；可探测任意路径存在性与可读性 |
| **位置** | `src_HRTL_System/HRTL_System/Data_IN_OUT.cs:313`（`XLS_In_GetData`）、`:100`（`SaveCSV`）、`:198`（另一重载）<br>等价位置：`XLS_In_GetSheet`（`:326`）、`XLS_In_SetData`（`:617`） |
| **PCAP** | `pcap/M15-xls-in-path-traversal.pcapng`（4.8 KB） |
| **执行日志** | `pcap/M15-xls-in-path-traversal.log` |
| **重放脚本** | `probe_M15.sh` |
| **状态** | 已复现：**服务端实际打开的绝对路径已从错误日志回读** |

---

## 1. 漏洞代码

`Data_IN_OUT.cs:313`：

```csharp
string path = Path.Combine(AppContext.BaseDirectory, "wwwroot", "HRTL_Temp", FileName);
```

`FileName` 是请求体字段（`Input_XLS_In.FileName`），**没有做 `Path.GetFullPath` 前缀校验，也没有过滤 `..`**。`Path.Combine` 在遇到 `..` 时会正常向上回溯。

同类写法在 4 个方法里重复出现（`SaveCSV` `:100`、`:198`、`XLS_In_GetSheet` `:326`、`XLS_In_GetData` `:313`、`XLS_In_SetData` `:617`）。

## 2. 实测证据

```http
POST /AJAX/Data.ashx
Cookie: userToken=nstok
FormName=Client&Command=XLS_In
Data={"Cate":"GetData","FileName":"../../DATA/Data23.config","Sheet":"x"}
```

服务端错误日志（`log/`，本身又可经 C-1 未授权读取 —— 见 H-12）里直接给出了**尝试打开的绝对路径**：

```
file 'C:\web\6SoftCRM\www\DATA\Data23.config'
file 'C:\web\6SoftCRM\www\wwwroot\appsettings.json'
path 'C:\web\6SoftCRM\Config\Systeming.config'
```

三条分别对应 `FileName` = `../../DATA/Data23.config`、`../appsettings.json`、`../../../Config/Systeming.config` —— **全部按预期穿越到了 `HRTL_Temp` 之外**，证明前缀约束完全失效。

`Data23.config` 那条报的是 `The process cannot access the file ... because it is being used by another process`，说明**文件确实被打开过**，只是被 SQLite 占用。

## 3. 可达能力与限制（诚实标注）

`XLS_In_GetData` 会先取扩展名，只有 `.csv` / `.xls` / `.xlsx` 进入解析分支，其它返回空列表：

```csharp
string text = Path.GetExtension(path).ToLower();
switch (text) { case ".xls": ... case ".xlsx": ... case ".csv": ... }
```

因此：

| 目标类型 | 结果 |
|---|---|
| 任意路径的 `.csv` | ✅ 可读，且按 CSV 解析后**内容回显到响应** |
| 任意路径的 `.xls/.xlsx` | ✅ 可读，表格内容回显 |
| `.config` / `.json` / `.txt` | ❌ 不进入解析分支，返回空（**但错误信息泄露路径与存在性**） |
| 路径存在性探测 | ✅ 通过 `DirectoryNotFoundException` vs `IOException(占用)` vs 空响应 可区分 |

所以本条的**直接数据外带能力弱于 C-1**（C-1 无限制、无前置）。它的价值在于：

- 是 C-1 之外**第二条独立路径**，若 C-1 被修（只挡了 `Down.aspx`），这里仍然通；
- 提供**任意路径的存在性/可读性 oracle**（错误文本差异），可用来侦察部署结构；
- 若运维把导出文件、日志、备份放在 `HRTL_Temp` 之外的**同名 `.csv` 路径**，可直接读取。

## 4. 为什么容易漏

- 修复 C-1 时只看了 `Down.aspx`，没做"全站 `Path.Combine(..., 用户输入)`"的横向排查；
- `FileFolder.cs` 里有正确的 `Path.GetFullPath` 前缀校验实现，但 `Data_IN_OUT` 这 5 处没走它；
- `FileName` 参数名看起来是"服务端生成的文件名"（`Xls_In` 上传接口确实返回 Guid 名），容易被当成不可控。

## 5. 危害

- 任意路径存在性探测（配合 C-1 可精确定位敏感文件）；
- 读取任意 `.csv/.xls/.xlsx`，包括导出目录、备份目录、其它用户上传的表格；
- 与 **C-4**（未授权上传）叠加：攻击者先上传一个 `.xlsx` 到 `HRTL_Temp`，再通过本接口指定**穿越路径**指向它，绕开"只能读自己在 HRTL_Temp 的文件"这一隐含假设；
- 与 **M-8/M-13** 等其它越权入口在同一 `Data.ashx` 分发下，只要一个 `Command` 就能切过去。

## 6. 修复

```csharp
private static string SafeTempPath(string fileName)
{
    string root = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "wwwroot", "HRTL_Temp"));
    string full = Path.GetFullPath(Path.Combine(root, fileName));

    // 必须严格落在 root 之内（注意末尾分隔符，避免 HRTL_Temp2 前缀绕过）
    if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        throw new UnauthorizedAccessException("非法文件路径");

    // 文件名必须是服务端生成的 Guid 形态
    if (!Regex.IsMatch(Path.GetFileName(full), @"^[0-9a-fA-F]{32}\.(csv|xls|xlsx)$"))
        throw new UnauthorizedAccessException("非法文件名");

    return full;
}
```

要点：

1. **5 个 `Path.Combine` 全部要改**，不要只改触发的那一处；
2. 校验必须用 `Path.GetFullPath` 后做**前缀 + 分隔符**比较，单纯 `Replace("../","")` 可被 `....//` 绕过；
3. 更好的做法是**不接收文件名**：上传时把 Guid 与用户名绑定存库，读取时按记录取，彻底消除拼接；
4. 错误信息不应回显路径（`DirectoryNotFoundException` 的原文直接暴露了部署结构）。
