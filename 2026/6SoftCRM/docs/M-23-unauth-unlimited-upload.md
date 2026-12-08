# M-23 `Upload_File.ashx` 未授权 + 无容量/数量限制 → 磁盘耗尽

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 5.3 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`) |
| **漏洞类型** | CWE-306 缺少认证 / CWE-770 无限制资源分配 |
| **前置条件** | **无**（不需要任何凭据） |
| **影响** | 匿名用户可无限写入磁盘（单请求 1GB、无总量/无数量/无去重），直至磁盘耗尽导致全站不可用 |
| **位置** | `src/www.Controllers/Upload_File.cs:30`（`Post` 无鉴权）、`:47-66`（`Xls_In`）、`:74-130`（`File`）、`:139-180`（`Img`）<br>上限配置：`src/Program.cs:23`（`MultipartBodyLengthLimit = 1073741824`） |
| **PCAP** | `pcap/M23-unauth-unlimited-upload.pcapng`（1.3 MB） |
| **执行日志** | `pcap/M23-unauth-unlimited-upload.log` |
| **重放脚本** | `probe_M23.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 与 C-4 的关系

**C-4** 记录的是"未授权文件上传 + 同源托管"——重点在**上传后能当 HTML/JS 执行**（XSS/钓鱼载体）。
**M-23** 是同一个端点的**可用性维度**：上传本身没有容量、数量、频率、去重任何限制，且落在应用自己的磁盘上。

两者是同一条代码路径的两个危害面，因此分开立项、合并修复。

## 2. 三个叠加的缺陷

**① 完全未鉴权**（`Upload_File.cs:30`）：

```csharp
public async Task<string> Post()
{
    object obj = ...Request.Query["Cate"] / Form["Cate"]...;
    switch (((string)obj).Trim())
    {
    case "Xls_In":  ...  // 落 HRTL_Temp
    case "File":    ...  // 落 Customers_File
    case "Img":     ...  // 落 Customers_File
    case "GPSSign_Img": ... // 落 GPS_Img（C-7 的穿越点）
```

类上没有任何 `[Authorize]`，方法里也没有 `Get_UserName()` 检查。

**② 单请求上限 1GB**（`Program.cs:23`）：

```csharp
builder.Services.Configure<FormOptions>(o => o.MultipartBodyLengthLimit = 1073741824L);
```

**③ 无去重、无总量、无数量限制**（`Upload_File.cs:59`）：

```csharp
string text5 = Guid.NewGuid().ToString("N") + extension2;     // 每次都是新名
using (FileStream target = System.IO.File.Create(Path.Combine(text4, text5)))
```

`File.Create` + Guid 命名意味着**同一文件重复上传 1000 次 = 1000 个副本**，永不覆盖、永不清理（`HRTL_Temp` 没有任何过期删除机制，见 M-16）。

## 3. 实测

```
上传前: 3 个文件, 30.0 MB（上一轮测试残留）

无 Cookie / 无凭据，连续上传 3 次 10MB：
  第 1 次 -> {"Cate":"OK","Content":"381293da596e415da3907b857af4a35f.csv"}
  第 2 次 -> {"Cate":"OK","Content":"588882b46b4843d19d655abd5345340e.csv"}
  第 3 次 -> {"Cate":"OK","Content":"c9adbf2ffe504afe82daedbee2b33a9f.csv"}

上传后: 6 个文件, 60.0 MB  (增量 30.0 MB，全部未鉴权)
```

精简版（20 × 64KB，用于抓包）：

```
20 次上传后: 20 个文件, 1.25 MB
每个文件都是独立的 Guid 名 -> 无去重、无覆盖、无上限
```

## 4. 危害与量化

- **写入速率**：单请求 1GB，若带宽允许，10 个并发请求即可写入 10GB；
- **无上限**：`HRTL_Temp` 无过期清理，`Customers_File` 同样如此（见 M-16 第 6 条建议）；
- **触发极简**：一条 `curl -F "file=@big.csv" ".../Upload_File.ashx?Cate=Xls_In"`，无需登录；
- **后果**：磁盘满 → SQLite 写入失败（`database or disk is full`）→ 全站不可用，且**可能损坏数据库**（SQLite 在磁盘满时写事务会失败，恢复需要人工介入）；
- **与 M-16 叠加**：M-16 的 `TextFieldParser` 句柄泄漏会让这些上传文件**无法被清理**（即使运维想删也删不掉，需重启进程）；
- **与 H-4b 叠加**：先用 M-23 填满磁盘，再用 H-4b 占满线程，双重不可用。

## 5. 为什么容易漏

- C-4 已经记录了这个端点，容易认为"已经覆盖了"，不再看它的资源维度；
- `MultipartBodyLengthLimit = 1GB` 这个配置是开发者**主动调大的**（默认 128MB），说明确实有意支持大文件，但没配套限额；
- Guid 命名看起来是"安全实践"（防覆盖/防猜测），实际副作用是**阻止了任何去重**；
- 未鉴权的上传接口在很多系统里是"设计如此"（如公开的头像上传），容易被放过——但本应用的上传目录同时是同源静态根（H-8），性质不同。

## 6. 修复

```csharp
// 1) 必须登录
if (string.IsNullOrWhiteSpace(await sc.Get_UserName())) return "请先登录";

// 2) 收紧单请求上限（按业务实际需要，如 20MB）
o.MultipartBodyLengthLimit = 20 * 1024 * 1024;

// 3) 每个用户/每 IP 的配额 + 频率限制
以下三条同时做：
- 用户配额：DB 记录每人已用字节数，超限拒绝
- 频率限制：每 IP 每分钟 N 次（ASP.NET Core RateLimiter）
- 磁盘水位保护：写入前检查可用空间，低于阈值（如 2GB）直接拒绝

// 4) 内容哈希去重（可选但有效）
string hash = Convert.ToHexString(SHA256.HashData(stream));
// 同 hash 已存在则复用，不重复落盘

// 5) 定期清理 HRTL_Temp / Customers_File 中超过 N 天的文件
//    并在 Upload_File 的 Xls_In 分支里，导入完成后立即删除源文件（当前只读不删）
```

要点：

1. **未鉴权的写接口必须有配额** —— 认证是"谁"，配额是"多少"，缺一不可；
2. `HRTL_Temp` 是临时目录，导入完成后源文件应当**立即删除**（当前 M-16 已证明它永不被清理）；
3. 磁盘水位是最后一道防线，应作为独立的中间件对所有写操作生效；
4. **修复 C-4 时不要只加 `[Authorize]`** —— 认证后的用户同样可以上传 1GB × N 次，配额必须一起加。
