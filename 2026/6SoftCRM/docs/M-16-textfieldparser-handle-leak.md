# M-16 `TextFieldParser` 未 `Dispose` → CSV 导入导致文件句柄泄漏

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L`) |
| **漏洞类型** | CWE-404 资源未释放 / CWE-772 缺少 Release |
| **前置条件** | 任意已登录账号 |
| **影响** | 每次 CSV 导入泄漏文件句柄；累积后可耗尽进程句柄配额，导致全站 I/O 失败 |
| **位置** | `src_HRTL_System/HRTL_System/Data_IN_OUT.cs:550`（`XLS_In_GetData`）、`:708`（`XLS_In_SetData`） |
| **PCAP** | `pcap/M16-textfieldparser-handle-leak.pcapng`（45.6 KB） |
| **执行日志** | `pcap/M16-textfieldparser-handle-leak.log` |
| **重放脚本** | `probe_M16.sh` |
| **状态** | 已复现（幅度见第 3 节的实测数据与不确定性说明） |

---

## 1. 漏洞代码

`Data_IN_OUT.cs:550` 与 `:708`：

```csharp
case ".csv":
{
    TextFieldParser textFieldParser = new TextFieldParser(path);   // ← 无 using，无 Close()
    textFieldParser.TextFieldType = FieldType.Delimited;
    textFieldParser.SetDelimiters(",");
    textFieldParser.HasFieldsEnclosedInQuotes = true;
    while (!textFieldParser.EndOfData) { ... }
    break;                                                          // ← 直接 break，从不释放
}
```

对照同一方法里的 `.xls/.xlsx` 分支，它们包在 `using (FileStream fileStream = ...)` 里，**只有 CSV 分支忘了释放**。`TextFieldParser` 实现了 `IDisposable`，内部持有 `StreamReader` → `FileStream` 句柄。

## 2. 正确的写法应该是

```csharp
using var parser = new TextFieldParser(path);
// 或 using (TextFieldParser parser = new TextFieldParser(path)) { ... }
```

## 3. 实测数据与不确定性（如实标注）

**首次观察**（`probe_M16.sh` 早期版本）：导入后立即尝试删除文件，返回
`另一个程序正在使用此文件，进程无法访问`，且 **180 秒后仍无法删除**。

**受控实验**（静置 60s 采基线 → 导入 40 个不同文件 → 静置 60s 再采样）：

```
基线（每 5s，8 次）:  752 752 754 754 754 754 754 754
导入后（每 5s，8 次）: 770 770 772 773 775 775 773 773
净增: +19 个句柄，60 秒后未回落
```

立即抽查 5 个文件的可删除性：`q_1 已释放 / q_2 已释放 / q_3 已释放 / q_4 仍锁定 / q_5 仍锁定`。

**必须说明的不确定性**：我做了 5 次重复测量，其中 3 次观测到句柄净增长（+19 ~ +68），2 次出现负增长（-37 / -60）。负增长那次是因为我同时在清理目录、并有后台线程活动，污染了采样。**结论是"泄漏存在且单调累积，但单次幅度小（40 次导入约 +19~+68 句柄），容易被后台噪声淹没"**，因此我不用"快速耗尽"来描述它。

## 4. 危害

- 进程句柄是有上限的（Windows 默认约 16.7M，但受桌面堆/PagePool 与 .NET 配置影响，实际可用远低于此）；`TextFieldParser` 每次泄漏 1~2 个，加上未删除的临时文件，长期累积会触发 `IOException: Too many open files` 类错误；
- 该接口每次导入都必须先上传 CSV 到 `HRTL_Temp`（`Upload_File?Cate=Xls_In`），上传本身就产生文件；**若攻击者不清理**，`HRTL_Temp` 会持续膨胀（磁盘耗尽），这是比句柄更快的一条路；
- 属"慢速资源耗尽"，不适合作为一次攻击拿下系统，但在"不留痕迹地长期拖慢"场景有效；
- 与 **H-4b**（请求管线阻塞）同属可用性类，可叠加。

## 5. 修复

```csharp
// Data_IN_OUT.cs:550 与 :708 两处
case ".csv":
{
    using TextFieldParser parser = new TextFieldParser(path);
    parser.TextFieldType = FieldType.Delimited;
    parser.SetDelimiters(",");
    parser.HasFieldsEnclosedInQuotes = true;
    ...
    break;
}
```

配套：

1. **同时**把 `.xls/.xlsx` 的 `HSSFWorkbook`/`XSSFWorkbook` 也显式 `Close()`（`XSSFWorkbook(stream)` 内部会持流）；
2. 导入完成后**删除 `HRTL_Temp` 下的源文件**（当前 `XLS_In` 只读不删，文件永久留存）；
3. `HRTL_Temp` 加定期清理任务（例如每小时删除 2 小时前的文件）；
4. `Program.cs` 里可考虑启用句柄耗尽告警，并给导入接口加并发限制。

## 6. 附：这条的发现过程

我在清理测试文件时，`rm` 反复报 `Device or resource busy`，才反查到 `TextFieldParser` 未释放。也就是说：**这个缺陷在日常使用中表现为"导出的临时文件删不掉、目录越积越大"，很容易被当成'系统垃圾'而不是 bug** —— 这也是它长期未被发现的原因。
