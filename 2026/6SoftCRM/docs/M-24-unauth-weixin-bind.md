# M-24 `WeiXin_QR_Scan_Ask` 未授权改写任意员工的微信绑定

| 项 | 值 |
|---|---|
| **严重性** | Medium (CVSS 3.1 估算 6.5 — `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N`，**代码确认，未完整复现**） |
| **漏洞类型** | CWE-306 缺少认证 / CWE-639 越权写 |
| **前置条件** | 无（端点无鉴权）；**但需厂商接口返回有效 OpenID**，见第 4 节 |
| **影响** | 把任意员工的 `WeiXin` 改成攻击者的 OpenID，从而接收该员工的微信提醒与验证码 |
| **位置** | `src/www.Controllers/WeiXin.cs:157-181`（分支）<br>`src_HRTL_Staff/HRTL_Staff/Staff.cs:161`（`Set_Update(Obj_Staff)`，public 且无调用者校验）<br>`Staff.cs:210`（`WHERE [UserName]=请求体值`） |
| **PCAP** | `pcap/M24-unauth-weixin-bind.pcapng`（2.3 KB） |
| **执行日志** | `pcap/M24-unauth-weixin-bind.log` |
| **重放脚本** | `probe_M24.sh` |
| **状态** | **【代码确认】** —— 完整代码路径已追踪；本机无法访问 `ws.hrtl.com.cn`，未触发写分支（第 4 节说明） |

---

## 1. 漏洞代码

`WeiXin.cs:157`：

```csharp
case "WeiXin_QR_Scan_Ask":
{
    string scene_id = Form["scene_id"];
    string PassWord = Form["UserName"];              // ← 变量名是 PassWord，装的是「目标账号」
    string UserName = await sc.PostRequestData(      // ← 变量名是 UserName，装的是「厂商返回的 OpenID」
        "https://ws.hrtl.com.cn/WeiXin_Service.aspx?Cate=ClientGetOpenID",
        "scene_id=" + scene_id);

    if (UserName != "" && UserName != "No")
    {
        Obj_Staff staff = JsonToObj(await h_Staff.Get_Content(PassWord));   // 查目标账号档案
        string currentWx = staff.WeiXin ?? "";
        if (currentWx.Trim().Length != 0 && currentWx.Trim() != UserName.Trim())
        {
            str = "NO"; break;                        // 只在「已绑定且不一致」时拒绝
        }
        Obj_Staff upd = new Obj_Staff { UserName = PassWord, WeiXin = UserName };
        await h_Staff.Set_Update(upd);                 // ← 无授权，直接写
        h_Message.Send_Message("", PassWord, "微信公众号绑定成功");
        str = "OK";
    }
```

三个问题叠加：

1. **分支完全无鉴权** —— 方法里没有 `Get_UserName()`，类上没有 `[Authorize]`；
2. **目标账号来自请求体** —— `Form["UserName"]` 决定改谁，与调用者身份无关；
3. **`Set_Update` 本身也不校验调用者** —— `Staff.cs:161` 是 `public async Task Set_Update(Obj_Staff hr)`，`WHERE [UserName]=hr.UserName`（`:210`），任何人传谁就改谁。

唯一的限制是：**只在目标员工「已绑定且 OpenID 不一致」时拒绝**。也就是说 **`WeiXin` 字段为空的员工（从未绑过微信）可被任意人抢绑**。

## 2. 变量名与语义相反（易误读）

```csharp
string PassWord = Form["UserName"];   // 实际是：目标账号名
string UserName = ...OpenID...;        // 实际是：微信 OpenID
```

这两个变量名**与语义完全相反**。审阅时容易被误导成"这里在校验口令"，实际 `PassWord` 从头到尾没有参与任何口令校验 —— 它只是"要改哪个员工的账号名"。

`Set_Update(Obj_Staff)` 里确实有 `if (!string.IsNullOrEmpty(hr.PassWord))` 分支会调 `Md5Str`，但本路径构造的对象只设了 `UserName` 和 `WeiXin`，`PassWord` 为 null，**所以完全跳过了口令逻辑**。

## 3. 顺带发现：Code_Validation 的变量名也是反的，但结论相反

`WeiXin.cs:191-196`：

```csharp
string PassWord = Form["UserName"];    // 实际是账号
string UserName = Form["PassWord"];    // 实际是口令
...
str = h_Staff.Login(PassWord, UserName);   // = Login(账号, 口令) —— 顺序正确
```

这里同样是反的，但**调用时又反了回来**，实际行为正确。这是一个"看起来有洞实际没有"的案例 —— 我原本以为能绕过登录，实测后排除。**记录下来避免后续重复误判。**

## 4. 为什么没能完整复现（诚实说明）

进入写分支的条件是 `PostRequestData("https://ws.hrtl.com.cn/...")` 返回**非空且非 "No"** 的 OpenID。

- 该请求指向厂商域名，本机无法访问；
- 向该域名发起请求属于**对第三方服务的使用**，超出本次授权范围（我只在 `127.0.0.1:8088` 上测试）；
- 实测结果符合预期：无 Cookie 调用返回 200 但 `boss.WeiXin` 保持空 —— 因为 OpenID 为空，未进入写分支。

因此本条标为 **【代码确认】**：代码路径从入口到 `UPDATE` 完整可读，逻辑上没有其它拦截。在满足下列任一条件时即可触发：

- 部署环境能访问 `ws.hrtl.com.cn`（正常生产环境）；
- 攻击者能伪造/重放该厂商响应（中间人，配合 M-9 的全站 HTTP）；
- `scene_id` 能对应到一个攻击者控制的微信扫码会话。

## 5. 危害

- **劫持微信通知**：把某员工的 `WeiXin` 改成攻击者的 OpenID 后，该员工的**微信提醒**（含客户名、金额、合同到期等业务信息）会推给攻击者；
- **劫持验证码通道**：`WeiXin_Code_Validation` 走的是 `Send_Message_WeiXinCode`，若验证码也发往该 OpenID，则攻击者可完成对该员工的身份验证；
- **长期潜伏**：只在"已绑定且不一致"时拒绝，所以对**从未绑定微信的员工一击即中**，且系统只给对方发一条"绑定成功"消息，不告警；
- **批量**：脚本遍历所有 `UserName` 即可逐个尝试，无频率限制；
- 与 **M-6** 组合：M-6 已证明应用会把明文口令外发厂商，本条再证明厂商侧 OpenID 可被用来改写本地绑定 —— 整条微信链路缺少端到端校验。

## 6. 修复

```csharp
case "WeiXin_QR_Scan_Ask":
{
    // 1) 必须已登录
    string me = await sc.Get_UserName();
    if (string.IsNullOrWhiteSpace(me)) return "No";

    // 2) 目标账号必须等于自己（或本分支改为"仅绑定自己的微信"）
    string target = Form["UserName"];
    if (!string.Equals(target, me, StringComparison.OrdinalIgnoreCase)) return "No";

    string openId = await sc.PostRequestData(...);
    if (string.IsNullOrWhiteSpace(openId) || openId == "No") return "No";

    // 3) Set_Update 保持 public 但内部加断言（纵深防御）
    //    if (hr.UserName != await sc.Get_UserName()) return;
}
```

要点：

1. **`Set_Update(Obj_Staff)` 作为 public 方法被任意分支复用，是这类越权的根源** —— 它应改为 `internal`，或强制 `hr.UserName == Get_UserName()`，除非调用者是 admin；
2. `scene_id` 应与发起绑定请求的会话绑定（当前是独立随机值），防止他人抢用；
3. 绑定成功应同时校验 `WeiXin_Validation` 流程，不能仅凭"OpenID 非空"就直接落库；
4. 变量名必须改（`targetUserName` / `openId`），否则后续维护者会持续误判这段逻辑。

## 7. 相关：`WeiXin_Code_Send` 与 `WeiXin_Code_Validation`

- 验证码用 `new Random().Next(100000, 999999)`（**非 CSPRNG**，且 6 位仅 90 万空间）；
- 存在 `HR_A_Cache` 的 `WinXinCode` 键下，按 `(Cookie, UA)` 隔离，**但无尝试次数限制**（实测连续 5 次错误仍可继续）；
- 未登录即可调用 `WeiXin_Code_Send`（已由 H-7 记录）。

本条不重复立项，已并入 H-7 的修复建议。
