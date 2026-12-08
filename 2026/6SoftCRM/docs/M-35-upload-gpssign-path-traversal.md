# M-35 `Upload_File` 的 `GPSSign_Img` 分支：`UserName` 取自 query 且直接进 `Path.Combine` → 未授权任意目录写入

| 项 | 值 |
|---|---|
| **严重性** | High (CVSS 3.1 估算 7.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:H`；无需登录，可写任意目录并无限占用磁盘) |
| **漏洞类型** | CWE-22 路径穿越 / CWE-306 关键功能缺失认证 |
| **前置条件** | **无**（不需要任何凭据） |
| **影响** | 在应用进程可写的**任意目录**创建 `jpg` 与 `x_jpg` 两个文件；目录可任意嵌套，可用于磁盘耗尽、覆盖/污染目录结构 |
| **位置** | `src/www.Controllers/Upload_File.cs:184-232`（`case "GPSSign_Img"`），拼接在 `:198-200` |
| **PCAP** | `pcap/M35-upload-gpssign-path-traversal.pcapng`（5.4 KB） |
| **执行日志** | `pcap/M35-upload-gpssign-path-traversal.log` |
| **重放脚本** | `probe_M35.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Upload_File.Post()`（`:30`）**整体没有登录检查**（这一点 C-4 已记录）。但本条的独立价值在于 `GPSSign_Img` 分支独有的路径穿越：

```csharp
case "GPSSign_Img":
{
    // ① 身份来自 query，不是会话
    string text = HttpContext.Request.Query.TryGetValue("UserName", out var value3)
                  ? value3.ToString()                         // ← 攻击者完全可控
                  : (await sc.Get_UserName());
    string newName = text;

    string text2 = HttpContext.Request.Query.TryGetValue("Name", out var value4)
                   ? value4.ToString()                        // ← 水印文字，也可控
                   : (await sc.Get_Name());

    // ② 目录分量 = "GPS_Img"/年/月/日/UserName，全部交给 Path.Combine
    InlineArray5<string> buffer = default;
    buffer[0] = "GPS_Img";
    buffer[1] = DateTime.Now.ToString("yyyy");
    buffer[2] = DateTime.Now.ToString("MM");
    buffer[3] = DateTime.Now.ToString("dd");
    buffer[4] = newName;                                      // ← 含 ../ 时 Path.Combine 会"上跳"
    string filePath = Path.Combine(buffer);
    string text3 = Path.Combine(AppContext.BaseDirectory, "wwwroot", filePath);

    Directory.CreateDirectory(text3);                         // ← 目录不存在就创建
    ...
    System.IO.File.Create(tempPath)                           // ← 写入
```

`Path.Combine` 只做字符串拼接，**不做规范化**：遇到含 `../` 的片段不会拒绝，而 `Directory.CreateDirectory` / `File.Create` 在最终路径解析时会上跳。

对比同文件的 `Xls_In` / `File` / `Img` 三个分支：它们的文件名是 `Guid.NewGuid().ToString("N") + extension`，**攻击者无法控制路径分量**。`GPSSign_Img` 是唯一一个把用户输入放进路径的分支。

## 2. 实测

```
[无 Cookie / userToken / 任何凭据]

① 正常：POST /AJAX/Upload_File.ashx?Cate=GPSSign_Img&UserName=x1&Name=y
   → {"Cate":"OK","Content":"GPS_Img/2026/12/08/x1/103530312.jpg"}

② 穿越：POST /AJAX/Upload_File.ashx?Cate=GPSSign_Img&UserName=../../../../pwn&Name=x
   → {"Cate":"OK","Content":"GPS_Img/2026/12/08/../../../../pwn/103530430.jpg"}

落盘结果（find 确认）：
   /c/web/6SoftCRM/www/wwwroot/pwn/103530430.jpg
   /c/web/6SoftCRM/www/wwwroot/pwn/x_103530430.jpg
```

**`Content` 字段原样回显了含 `../../` 的相对路径**——这本身就是"未做规范化"的直接证据，不需要靠文件系统去反推。

同一次请求会写两个文件：原图与压缩小图（`x_` 前缀）。

## 3. 危害

### 3.1 未授权 + 任意目录

三个条件叠加：**不需要登录**（`Post()` 无鉴权）+ **目录可任意指定**（`UserName` 进 `Path.Combine`）+ **目录不存在会自动创建**（`Directory.CreateDirectory`）。

攻击者可以在 `AppContext.BaseDirectory` 能到达的任意位置建立深层目录树。实测可到达 `www/wwwroot/pwn`，把 `UserName` 加更多 `../` 可回升到 `www/`、`6SoftCRM/` 乃至盘符根。

### 3.2 磁盘耗尽（比 M-23 更省流量）

M-23 记录的是"未授权 + 无容量限制"，需要真实上传大文件。本条可以：
- 用**同一张 700 字节的图片**反复请求，每次生成 2 个文件（原图 + 小图）；
- 每次换一个 `UserName`，就在**新目录**里落两个文件；
- 目录本身也占空间（每级 4KB 簇）。

**样本小、请求快、可并发**，耗尽磁盘的速率远高于上传大文件，且不产生大的网络流量，更难被流量监控发现。

### 3.3 目录结构污染

可以在 `www/wwwroot/` 下建立任意名字的目录。虽然 Kestrel 只配了 `UseStaticFiles()`（无 `DirectoryBrowser`），无法直接列目录，但：
- 与 **C-7**（未授权任意文件写入）叠加，可以把已有目录内容替换；
- 若运维按目录名做过白名单/备份策略，可用来干扰备份或触发误判；
- `x_` 前缀的双文件写入让"每次请求 = 两个文件"成为固定的放大倍数。

### 3.4 水印文字也可控

`Name` 参数直接成为水印文字（`ImageWaterMarkText(img, largePath, fileName2, ...)`）。攻击者可写入任意文字（含伪造的时间戳、员工姓名），产出"看起来像系统生成的、带官方水印的考勤照片"——这是伪造考勤证据的原料。结合 **M-25**（批量篡改考勤标记），可以形成"标记 + 照片"的完整伪造链。

## 4. 为什么容易漏

- **`Upload_File` 已被 C-4 / M-23 覆盖**，容易认为"这个控制器审完了"。但 C-4 讲的是"上传后同源托管可当 HTML 执行"，M-23 讲的是"无容量限制"，**两者都没测路径**；
- 附录 G 的"分支穷举"记录了 `Upload_File.cs` 4/4 全走过——**但走的是"有没有鉴权"和"扩展名白名单"，没有检查每个分支的路径构造**；
- `Path.Combine(buffer)` 的用法看起来像"安全的多段拼接"（毕竟不是字符串拼接），实际上 `Path.Combine` 恰恰**不**做安全检查，这一点是常见的误解；
- `GPSSign_Img` 是唯一"不需要 `HttpContext.Request.Form.Files[0].FileName` 做路径分量"的分支（其他三个都用 Guid），差异不显眼。

## 5. 修复

```csharp
case "GPSSign_Img":
{
    // 1) 身份只能用会话
    string me = await sc.Get_UserName();
    if (me.Length == 0) { msg.Cate = "Err"; msg.Content = "未登录"; break; }

    // 2) 校验用户名只含白名单字符（员工账号本来就是字母数字下划线）
    if (!Regex.IsMatch(me, @"^[A-Za-z0-9_.-]{1,64}$")) { msg.Cate = "Err"; msg.Content = "非法账号"; break; }

    // 3) 拼完再做一次"结果仍在预期根目录内"的断言
    string root = Path.Combine(AppContext.BaseDirectory, "wwwroot", "GPS_Img");
    string dir  = Path.GetFullPath(Path.Combine(root,
                      DateTime.Now.ToString("yyyy"), DateTime.Now.ToString("MM"),
                      DateTime.Now.ToString("dd"), me));
    if (!dir.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
        { msg.Cate = "Err"; msg.Content = "非法路径"; break; }

    // 4) 文件名已经是公司生成的（时间戳），保持
    // 5) 水印文字从会话身份取，不接受 query
}
```

要点：

1. **`Path.Combine` 不是安全函数**——所有"用户输入参与路径"的地方都必须 `Path.GetFullPath` + 前缀断言，这是唯一可靠的写法；
2. **`UserName` / `Name` 这两个 query 参数应当整体删除**，身份与水印文字都从会话取；
3. 同文件的另外三个分支虽然文件名是 Guid，**但同样需要做前缀断言**——一旦将来有人"顺手"把文件名改成用户可控，这些位置就会重犯；
4. **上传接口应统一加登录门禁**（C-4 / M-23 已提出），本条的前置条件"无"正是该缺陷的直接体现。

## 6. 五处路径穿越的完整图谱

本报告中"用户输入进入文件路径"的位置现在共 5 处，覆盖读、写两个方向：

| 编号 | 位置 | 方向 | 过滤情况 |
|---|---|---|---|
| C-1 | `Down.aspx?Cate=Xls_In_csv&url=` | 读 | **无任何过滤** |
| C-7 | `Data_IN_OUT` 的 `Path.Combine(..., HRTL_Temp, FileName)` | 读写 | 无前缀校验 |
| C-8 | `Down.aspx?Cate=Xls_In_csv` 同一分支（复现确认） | 读 | 无 |
| M-15 | `XLS_In` 的 `FileName` | 读 | 无前缀校验 |
| M-19 | `Report_csv` 的 `ReportID` | 写（追加） | 无前缀校验 |
| **M-35** | **`Upload_File` 的 `GPSSign_Img.UserName`** | **写（覆盖+建目录）** | **无任何过滤，且无需登录** |
| 对照 | `Down.aspx?Cate=DownFile&url=` | 读 | 有 `text.Replace("../","")`（但可绕过，见附录 F） |

**只有一处做了过滤，而且是可绕过的字符串替换。** 这说明修复不能靠"逐个补 `Replace`"，必须建立统一的路径安全函数。
