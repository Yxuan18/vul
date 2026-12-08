# M-50 考勤定位坐标/地址/IP 全部由客户端提供，服务端零校验：可在任意地点"打卡"

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`) |
| **漏洞类型** | CWE-602 客户端强制安全 / CWE-807 不可信输入用于安全决策 / CWE-345 数据真实性验证不足 |
| **前置条件** | 任意已登录账号（普通员工即可） |
| **影响** | 考勤记录可任意伪造：人在纽约可以打"北京办公室"的卡；考勤数据完全失去证明力 |
| **位置** | `src_HRTL_Office/HRTL_Office/Office_GPSSign.cs:193`（`Set_Insert` INSERT）、`:228`（UPDATE 分支） |
| **PCAP** | `pcap/M50-gps-coords-client-controlled.pcapng`（2.3 KB） |
| **执行日志** | `pcap/M50-gps-coords-client-controlled.log` |
| **重放脚本** | `probe_M50.sh` |
| **状态** | 已在本地实例复现 |

---

## 1. 漏洞代码

`Office_GPSSign.Set_Insert`（`Office_GPSSign.cs:190-200`）：

```csharp
string UserName = await sc.Get_UserName();          // ← 身份取自会话（这点是对的）
sql.Append("INSERT INTO [HR_Office_GPSSign] "
         + "([Start_Type],[Start_Latitude],[Start_Longitude],[Start_IP],"
         + " [Start_UpdateTime],[UserName],[Start_Address],[Start_Img]) VALUES('"
         + sc.DBstr(hr.Type)        + "','"     // ← 客户端提供
         + sc.DBstr(hr.Latitude)    + "','"     // ← 客户端提供
         + sc.DBstr(hr.Longitude)   + "','"     // ← 客户端提供
         + sc.DBstr(sc.GetIP())     + "',datetime('now', 'localtime'),'"
         + UserName                 + "','"
         + sc.DBstr(hr.Address)     + "','"     // ← 客户端提供
         + sc.DBstr(hr.Img)         + "')");    // ← 客户端提供
```

**五个位置相关字段（`Type`/`Latitude`/`Longitude`/`Address`/`Img`）全部直接来自请求体 JSON，一个字都不校验。**

关键在于对比：**`UserName` 是从会话取的（不可伪造）**，这一点做得对。但"是谁"正确、"在哪里"完全不可信——而 GPS 考勤的全部意义就在于证明"谁在哪里"。

签退的 UPDATE 分支（`:228`）同样如此：

```csharp
sql.Append("UPDATE [HR_Office_GPSSign] SET [End_Type]='" + sc.DBstr(hr.Type)
         + "',[End_Latitude]='" + sc.DBstr(hr.Latitude)
         + "',[End_Longitude]='" + sc.DBstr(hr.Longitude)
         + "',[End_Address]='" + sc.DBstr(hr.Address) + "'"
         + ",[End_IP]='" + sc.DBstr(sc.GetIP()) + "',[End_Img]='" + sc.DBstr(hr.Img) + "'"
         + ",[End_UpdateTime]=datetime('now','localtime') WHERE "
         + await Get_Where(input));
```

## 2. 全仓没有任何坐标校验逻辑

```
grep -c 'Distance|GeoCoordinate|Haversine|Radius|地点校验' Office_GPSSign.cs  →  0
```

实际缺少的三类校验：

1. **不校验坐标合法性**——`Latitude` 可以是 `999`，也可以是空字符串；
2. **不与"公司地点"比对**——库里没有这类配置表（28 张表中无 `HR_Office_Address` 之类）；
3. **不校验精度/来源**——不区分"GPS 定位"与"手输坐标"，`Img` 字段（现场照片）也是客户端传路径。

前端 Java/JS 里可能有 `navigator.geolocation` 调用，但**前端取值对攻击者毫无约束**——攻击者直接 POST，不过前端。

## 3. 实测

```
[setup] 考勤表已清空；emp01 未签到

-- 提交"在纽约打卡"（地址伪装成北京办公室，IP 任意填写）--
   请求体: {"Type":"1","Latitude":"40.7128","Longitude":"-74.0060",
            "Address":"北京市海淀区中关村大街1号 (公司办公室)","Img":""}
   额外头: X-Forwarded-For: 203.0.113.77

   HTTP 200  { 'Cate':'签到','msg':'签到成功，时间：2026-12-08 11:07:36' }

   DB: UserName=emp01  Lat=40.7128  Lon=-74.0060
       Address=北京市海淀区中关村大街1号 （公司办公室）
       IP=203.0.113.77  Time=2026-12-08 11:07:36
```

**坐标是纽约，地址写的是北京办公室，两者互相矛盾，系统照单全收。**

一次请求同时伪造了三样东西：

| 伪造项 | 来源 | 说明 |
|---|---|---|
| 经纬度 | `hr.Latitude` / `hr.Longitude` | 40.7128 / -74.0060 = 纽约 |
| 地址文本 | `hr.Address` | 随便写"公司办公室" |
| 来源 IP | `X-Forwarded-For` | 见 M-18，`GetIP()` 优先取该头 |

## 4. 危害

### 4.1 考勤数据的证明力归零

GPS 考勤存在的唯一理由是"证明员工当时在指定地点"。当前实现下：

- 员工在家、在异地、在国外，都可以打上"公司办公室"的卡；
- 数据库里的记录看起来完全正常（有坐标、有地址、有时间、有 IP）；
- **事后审计无法区分真实签到与伪造签到**——因为两者在库中的形态一模一样。

这不是"考勤可以绕过"，而是"考勤记录本身就是不可信数据"。对于一个用于工资核算、劳动仲裁、外勤管理的系统，这是数据完整性的根本丧失。

### 4.2 与 M-25 叠加：考勤模块完全失守

| 条目 | 能力 |
|---|---|
| **M-50**（本条） | 伪造自己的考勤位置 |
| **M-25** | `Set_Update` 用 `[UserName]=[UserName]` 空转，`WHERE` 由客户端 `Get_Where` 决定 → 可批量篡改**全员**考勤记录的任意字段 |

两条合起来：**任何人都可以给任何人写任何考勤记录**。M-25 负责"改别人的"，M-50 负责"内容随便填"。

### 4.3 `GetSign()` 状态机是唯一的结构性约束（且可绕过）

`Office_GPSSign.GetSign()` 根据"是否存在 `[End_UpdateTime] IS NULL` 的记录"返回"签到"或"签退"，决定了 `Set_Insert` 走 INSERT 还是 UPDATE。这看起来像防重复签到的保护，但：

- 它只防"同一天重复签到"，不防"签错位置"；
- 攻击者要伪造多条记录，直接发 `Set_Update`（M-25 路径）即可，不必走 `Set_Insert`；
- 本次测试中我第一次提交"纽约坐标"失败，正是因为上一条测试留下未签退记录导致走了 UPDATE 分支——**这个"失败"恰好证明了状态机的存在，但也证明了绕过它只需多一步**。

### 4.4 `Img` 字段：现场照片同样不可信

`hr.Img` 是客户端传的路径字符串，`Start_Img` 直接存这个字符串。而 `Upload_File.ashx?Cate=GPSSign_Img`（M-35）未授权可写任意图片到 `GPS_Img/<年>/<月>/<日>/<UserName>/`。

所以"拍照打卡"这条防线也是假的：攻击者可以上传任意图片（甚至是别人的照片、网络上找的图），再把路径填进 `Img`。

## 5. 正确的实现应该是什么样

GPS 考勤要成立，必须满足至少一条：

1. **服务端比对**：库里配置允许的签到地点与半径（如"公司 200 米内"），服务端计算距离并拒绝超出范围的签到；
2. **不可伪造的位置来源**：走运营商基站/WiFi 指纹/硬件考勤机，而不是浏览器 `navigator.geolocation`（后者在任何设备上都能被模拟）；
3. **多因子交叉验证**：IP 归属地 + 坐标 + 现场照片（带服务端水印时间戳，照片由服务端拍摄并签名）+ 网络环境，任一项不符则标记可疑；
4. **明确标注数据来源**："该记录坐标由客户端提供，未经服务端验证"——至少让审计者知道这条数据的可信度。

**当前实现一条都不满足。**

最小可行修复：

```csharp
// 1) 服务端持有允许地点（放 HR_System_Form 或独立配置表）
// 2) Set_Insert 里做校验
decimal lat, lon;
if (!decimal.TryParse(hr.Latitude, out lat) || !decimal.TryParse(hr.Longitude, out lon))
    return "{ 'Cate':'Err','msg':'坐标格式错误' }";
if (lat < -90 || lat > 90 || lon < -180 || lon > 180)
    return "{ 'Cate':'Err','msg':'坐标超出范围' }";
if (!IsWithinOffice(lat, lon))            // Haversine 距离 <= 配置半径
    return "{ 'Cate':'Err','msg':'不在允许的签到范围内' }";
// 3) 记录校验结果，供审计区分
sql.Append(",...,[Verified]=" + (IsWithinOffice(lat, lon) ? "1" : "0"));
```

## 6. 为什么容易漏

- 前端确实调用了 `navigator.geolocation`，**代码审阅时看到这行就以为"定位是浏览器给的、可信"**——但浏览器 API 只约束诚实客户端；
- `Set_Insert` 里 `UserName` 取自会话，这个正确做法会让人**顺带认为整个方法都是安全的**；
- 系统没有"允许签到地点"的配置项，所以"应该校验什么"这个问题在需求层面就没被提出过；
- 检查功能时，正常路径（在办公室签到）永远成功，看不出问题——**只有主动伪造坐标才能暴露**。

## 7. 诚实标注

- 本条**已实测**：伪造坐标/地址/IP 后被原样入库，PCAP 中可见完整请求与响应；
- **未证明**的部分：前端是否真的调用 `navigator.geolocation`（未逐行审阅 ~6MB 前端 bundle 的考勤模块）；但这不影响结论——服务端不校验是充分条件；
- 测试中曾出现一次"坐标未生效"，原因是前一条测试留下了未签退记录使 `GetSign()` 返回"签退"从而走了 UPDATE 分支；清表后重测成功。这一点已写入 §4.3，作为状态机行为的证据而非反面证据。

## 8. 与报告其他条目的关系

| 条目 | 关系 |
|---|---|
| M-18 | `GetIP()` 优先取 `X-Forwarded-For` → 本条中来源 IP 也可任意伪造 |
| M-25 | 可批量篡改全员考勤标记 → 与本条叠加 = 考勤完全可控 |
| M-35 | 未授权上传任意图片 → "拍照打卡"的照片也可伪造 |
| M-40 | 所有 `Set_Insert` 都不校验归属 → 本条同源问题（但本条的 `UserName` 是例外，取自会话） |
| **M-50**（本条） | 考勤的"位置"维度完全不可信 |
