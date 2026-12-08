# H-9 未授权原生 GDI+ 解析器入口

| 项 | 值 |
|---|---|
| **严重性** | High（作为 RCE 前置条件评估；单独看为 DoS/攻击面暴露） |
| **漏洞类型** | CWE-20 输入验证不当 / CWE-1104 使用未维护的第三方组件（原生解析面） |
| **前置条件** | **无**，完全未授权 |
| **影响** | 攻击者字节直接进入原生 GDI+ 解码器；当前可稳定造成可控 OOM，具备内存破坏前提 |
| **位置** | `src/www.Controllers/Upload_File.cs:211`、`:263`（`CompressImage`） |
| **组件** | `System.Drawing.Common 6.0.0` → `gdiplus.dll 10.0.19041.1348` |
| **PCAP** | `pcap/H9-unauth-gdiplus-parser.pcapng`（2.1 KB） |
| **执行日志** | `pcap/H9-unauth-gdiplus-parser.log` |
| **重放脚本** | `probe_H9.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Upload_File.cs:211`：

```csharp
using (Image img = Image.FromFile(tempPath))          // ← 原生 GDI+ 解码
{
    ImageWaterMarkText(img, largePath, fileName2, 1, 90, "微软雅黑", 24);
}
CompressImage(largePath, smallPath, 15);              // ← 又一次 GDI+ 解码
```

调用前只有一道**仅看扩展名**的检查（`Upload_File.cs:191`）：

```csharp
string extension = Path.GetExtension(formFile.FileName);
string text = extension.ToLower().Replace(".", "");
if (text == "jpg" || text == "jpeg")     // ← 只检查文件名后缀
{
    ...
    await formFile.CopyToAsync(stream);  // ← 原始字节落盘
    using (Image img = Image.FromFile(tempPath))   // ← 交给 GDI+
```

**扩展名 vs 内容完全解耦**：请求里声明 `filename=x.jpg` 即可，文件内容可以是任意格式（WMF/EMF/TIFF/JPEG…），GDI+ 会按**内容魔数**选择解码器。

`CompressImage`（`Upload_File.cs:263`）同样调用 `Image.FromFile(sFile)`，若第一次解析侥幸通过，还会被二次解析。

## 2. 利用与证据

**PCAP：单个 POST，无 Cookie：**

```http
POST /AJAX/Upload_File.ashx?Cate=GPSSign_Img&UserName=gdi9&Name=a HTTP/1.1
Host: 127.0.0.1:8088
Content-Type: multipart/form-data; boundary=...

------...
Content-Disposition: form-data; name="file"; filename="x.jpg"
Content-Type: image/jpeg

<WMF 二进制原文，60 字节>
------...--
→ http=200
```

**应用日志中的原生调用栈：**

```
System.OutOfMemoryException: Out of memory.
   at System.Drawing.SafeNativeMethods.Gdip.CheckStatus(Int32 status)
   at System.Drawing.Image.FromFile(String filename, Boolean useEmbeddedColorManagement)
   at System.Drawing.Image.FromFile(String filename)
   at www.Controllers.Upload_File.Post()
```

`Gdip.CheckStatus` 出现说明代码已进入 `gdiplus.dll` 的原生解码路径，异常由原生层返回的状态码触发。

**组件版本（已确认）：**

```
gdiplus.dll 10.0.19041.1348 (WinBuild.160101.0800)
```

## 3. 为什么单列一个 High

GDI+ 是 Windows 上历史最悠久的内存破坏漏洞来源之一（`CVE-2014-1776`、`CVE-2015-2546`、`CVE-2017-8620`、`CVE-2021-26885` 等均与 WMF/EMF 解析相关）。这个入口的价值不在于当前能打崩进程，而在于：

1. **前置条件为零** —— 未登录即可把任意字节喂进原生解析器；
2. **输入完全无约束** —— 只检查扩展名，内容任意；
3. **无沙箱** —— 与 Web 进程同进程同权限，本机以**管理员**运行；
4. **无 AV 兜底** —— 本机 Defender 实时防护为关闭状态。

**当前边界（诚实标注）：** 本次仅取得可控的 `OutOfMemoryException`，**未取得控制流劫持**。要写出可用 exploit 需要针对 `gdiplus 10.0.19041.1348` 这一精确 build 的偏移与堆布局，属于独立的漏洞研究，超出本次审计范围。因此这里按"高危攻击面 + RCE 前置条件"定级，而非直接定 Critical RCE。

## 4. 危害

- **当前**：未授权 DoS（可控 OOM，配合 C-7 可无限次触发，耗尽工作集）；
- **潜在**：任何针对该 GDI+ build 的可用内存破坏 exploit 都可直接升级为**未授权 RCE**，且以管理员权限执行；
- 与 **C-7**（未授权任意写）组合时，攻击者已具备"投放任意字节 + 诱导解析"的完整闭环。

## 5. 修复

1. **加鉴权** —— 上传与图片处理接口必须要求有效会话（同 C-4）；
2. **先校验后解析，且用托管实现**：
   ```csharp
   using var ms = new MemoryStream(bytes);
   // 用 SkiaSharp（项目已引用 4.152.1）替代 System.Drawing
   using var codec = SKCodec.Create(ms);   // 纯托管/自带原生库，攻击面可控且可及时升级
   if (codec == null) { /* 拒绝 */ }
   ```
   项目已依赖 `SkiaSharp 4.152.1`，无需新增包即可替换掉 `System.Drawing` 这一长期不受支持的组件；
3. **`System.Drawing.Common` 在 .NET 6+ 仅支持 Windows**，本身就是官方建议迁移的组件，应整体替换；
4. **进程最小权限** —— `www.exe` 不应以管理员运行（当前为 `DESKTOP-POS7OQE\Yxuan`，属本机管理员组），应改为专用低权限服务账户；
5. **恢复 Defender 实时防护**，并为图片处理路径增加资源上限（像素数、解码时长、内存配额）；
6. 临时文件不要落在应用目录（同 C-7），避免内存/磁盘双重放大。
