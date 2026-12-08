# 六台阶 CRM — 漏洞文档索引

- **目标**：`C:\web\6SoftCRM\www`（ASP.NET Core / .NET 10，`http://127.0.0.1:8088`）
- **版本**：v2.6.23.272
- **审计目录**：`C:\web\6SoftCRM\audit\`
  - `src*/` — ILSpy 反编译源码（6 个程序集，~18k 行）
  - `docs/` — 每个漏洞一份独立文档（本目录）
  - `pcap/` — 每个漏洞一份 PCAP 抓包 + 对应执行日志
  - `capture.sh` / `probe_*.sh` — 可复现的抓包与验证脚本
- **总体报告**：`../SECURITY-AUDIT.md`

## PCAP 抓包说明

所有抓包在 `\Device\NPF_Loopback` 上进行，过滤器 `tcp port 8088`，Wireshark 4.6.8 / Npcap。
每个漏洞对应三件套：

| 文件 | 内容 |
|---|---|
| `pcap/<ID>.pcapng` | 完整 TCP 流，含请求行、请求头、请求体、响应体 |
| `pcap/<ID>.log` | 同一时刻的 curl 执行输出（服务端返回原文） |
| `probe_<ID>.sh` | 可重放脚本 |

查看方式：

```bash
/c/SEC/Wireshark/tshark -r pcap/<ID>.pcapng -Y "http.request" \
  -T fields -e http.request.method -e http.request.uri
```

> **局限**：抓包只覆盖回环口。应用对外发往 `ms.hrtl.com.cn` / `ws.hrtl.com.cn` 的流量不在 PCAP 内（M-6 因此以代码证据 + 请求体证据呈现）。

## 文档清单

### Critical

| ID | 漏洞 | 前置条件 | PCAP |
|---|---|---|---|
| [C-1](C-1-arbitrary-file-read.md) | 未授权任意文件读取（含整库下载） | 无 | 627 KB |
| [C-2](C-2-loginto-privilege-escalation.md) | `LoginTo` 无鉴权强制登录提权 → admin | 任意账号 | 17.6 KB |
| [C-3](C-3-qr-login-bypass.md) | 扫码登录绕过 → 任意账号会话 | 无 | 13.7 KB |
| [C-4](C-4-unauthenticated-file-upload.md) | 未授权文件上传 + 同源托管 | 无 | 13.6 KB |
| [C-5](C-5-stacked-sql-injection.md) | 堆叠 SQL 注入 | 任意账号 | 1.7 KB |
| [C-7](C-7-arbitrary-file-write.md) | 未授权任意文件写入（路径穿越） | 无 | 5.1 KB |
| [C-8](C-8-unauth-arbitrary-file-read.md) | `Down.aspx?Cate=Xls_In_csv` 未授权任意文件读取（**无任何过滤**） | 无 | 8.6 KB |

### High

| ID | 漏洞 | 前置条件 | PCAP |
|---|---|---|---|
| [H-2](H-2-cross-tenant-data-access.md) | `Search.Share` 注入 → 跨租户读取全部客户 | 任意账号 | 15.1 KB |
| [H-9](H-9-unauthenticated-gdiplus-parser.md) | 未授权原生 GDI+ 解析器入口 | 无 | 2.1 KB |
| [H-10](H-10-qr-login-unauth-admin.md) | 扫码登录以客户端可写字段作校验凭证 | 无 | 13.6 KB |
| [H-11](H-11-staff-admin-password-reset.md) | `Staff` 零角色检查 → 普通员工重置 admin 口令，**持久化账号接管** | 任意账号 | 3.0 KB |
| [H-12](H-12-plaintext-password-audit-log.md) | 审计日志落请求体原文 → 明文口令永久留存，配合 M-13 全员可读 | 任意账号 | 3.3 KB |
| [H-4b](H-4b-unauth-egress-request-pipeline-stall.md) | 未授权同步外呼占满请求管线（**H-4 的实测修正与升级**） | 无 | 16.8 KB |
| [H-13](H-13-transfer-mass-takeover.md) | `Client/Transfer` 的 `Search.Share` 注入 → 普通员工批量接管全公司客户 | 任意账号 | 17.7 KB |
| [M-17](M-17-colname-type-change-wipes-column.md) | 切换字段类型触发整表 `UPDATE` → 任意列被批量清空（无需注入） | 任意账号 | 3.4 KB |
| [M-9](M-9-product-delete-no-role.md) | `System_Product`/`System_Sale` 零角色检查 → 普通员工清空产品目录 | 任意账号 | 1.9 KB |
| [M-12](M-12-mass-share-privilege.md) | `ColName_Update` 无 `WHERE` 批量更新 → 全员客户一键公开 | 任意账号 | 9.1 KB |

> H-11 / M-9 / M-12 按 CVSS 均落在 High 及以上区间，编号沿用发现顺序。

### Medium

| ID | 漏洞 | 前置条件 | PCAP |
|---|---|---|---|
| [M-1](M-1-memorandum-idor.md) | `Office_Memorandum` 越权读/删他人私人备忘录 | 任意账号 | 4.9 KB |
| [M-2](M-2-gpssign-idor.md) | `Office_GPSSign` 的 `ToMe` 可绕 → 越权读/删全员考勤 | 任意账号 | 16.1 KB |
| [M-3](M-3-client-file-content-idor.md) | `Client_File.Get_Content` 无归属校验 | 任意账号 + FileID | 11.1 KB（共用） |
| [M-4](M-4-client-file-insert-idor.md) | 从表 `Set_Insert` 不校验 `ClientID` 归属（**4 个模块**，可伪造回款） | 任意账号 + ClientID | 11.1 KB + 2.0 KB |
| [M-5](M-5-session-fixation.md) | 会话固定（登录不轮换 `userToken`） | 能预置 Cookie | 9.5 KB |
| [M-6](M-6-plaintext-password-egress.md) | 移动端登录把明文口令外发厂商服务器 | 无（正常登录即触发） | 1.6 KB |
| [M-7](M-7-colname-identifier-injection.md) | `System_Form` 列名存储型标识符注入 | 任意账号 | 3.2 KB |
| [M-8](M-8-message-idor.md) | `System_Message` 的 `IDList` 无归属校验 → 读/删他人站内信 | 任意账号 | 3.0 KB |
| [M-10](M-10-csv-formula-injection.md) | 导出 CSV 未过滤 `= + - @` → 公式注入 | 任意账号 + 受害者打开 Excel | 1.8 KB |
| [M-11](M-11-cookie-preference-idor.md) | `System_Cookie.Get_Content` 可指定他人 `UserName` 读偏好 | 任意账号 | 3.4 KB |
| [M-13](M-13-audit-log-exposure.md) | `System_Log` 空条件回退 `WHERE 1=1` → 全员可读审计日志 | 任意账号 | 2.2 KB |
| [M-14](M-14-statistics-expression-injection.md) | `Get_Statistics` 的 `ColName1/2/Cate` 直接拼入 SELECT 表达式 | 任意账号 | 7.9 KB |
| [M-15](M-15-xls-in-path-traversal.md) | `XLS_In` 的 `FileName` 无前缀校验 → 路径穿越（C-1 之外第二入口） | 任意账号 | 4.8 KB |
| [M-16](M-16-textfieldparser-handle-leak.md) | `TextFieldParser` 未 `Dispose` → CSV 导入泄漏句柄与临时文件 | 任意账号 | 45.6 KB |
| [M-18](M-18-xff-audit-log-forgery.md) | 审计日志来源 IP 取自可伪造的 `X-Forwarded-For` → 可栽赃 | 任意账号 | 4.5 KB |
| [M-19](M-19-reportid-path-traversal.md) | 导入报告 `ReportID` 无前缀校验 → 任意路径追加写入（第三穿越入口） | 任意账号 | 4.2 KB |
| [M-20](M-20-repeat-cross-tenant-oracle.md) | `Client/Repeat` 查重无租户过滤 → 跨租户客户存在性 oracle | 任意账号 | 10.4 KB |
| [M-21](M-21-ordersort-persistent-injection.md) | `ListSort` 持久化 → `ORDER BY` 拼接注入（**修正首轮 M-6 判断**） | 任意账号 | 20.4 KB |
| [M-22](M-22-unauth-remind-push.md) | `API/Service/Service.aspx` 未授权触发提醒推送（状态篡改） | 无 | 3.5 KB |
| [M-23](M-23-unauth-unlimited-upload.md) | `Upload_File.ashx` 未授权 + 无容量/数量限制 → 磁盘耗尽 | 无 | 1.3 MB |
| [M-24](M-24-unauth-weixin-bind.md) | `WeiXin_QR_Scan_Ask` 未授权改写任意员工微信绑定【代码确认】 | 无（需厂商 OpenID） | 2.3 KB |
| [M-26](M-26-feedback-insert-forgery.md) | `Client_Discuss/Feedback_Insert` 不校验归属 → 伪造客户沟通反馈 | 任意账号 + DiscussID | 2.4 KB |

### 第八轮新增（High / Critical，编号沿用发现顺序）

| ID | 漏洞 | 前置条件 | PCAP |
|---|---|---|---|
| [M-25](M-25-gpssign-mass-update.md) | `Office_GPSSign/Update` 无 `ToMe` → WHERE 退化为 `[ID]>0`，篡改全员考勤 | 任意账号 | 3.4 KB |
| [M-27](M-27-search-delete-injection.md) | `System_Search/Delete` 数值上下文注入 → 布尔注入清空全表 + 堆叠清审计日志 | 任意账号 | 2.8 KB |
| [M-28](M-28-numeric-delete-stacked.md) | 售后/发货 `Set_Delete` 的 4 处同类注入 → 一条请求「业务破坏 + 清空审计日志」 | 任意账号 | 1.7 KB |
| [M-29](M-29-message-idlist-subquery.md) | `System_Message/Set_Del` 的 `IDList` 可写子查询 → 清空全公司站内信 | 任意账号 | 3.1 KB |
| [M-30](M-30-form-numeric-filter-injection.md) | `System_Form.Get_Where` 的 `Numeric` 分支无限定拼接 → 8 模块 16 个注入点，读→写全通 | 任意账号 | 18.5 KB |
| [M-31](M-31-client-share-set-injection.md) | `Client/Update` 的 `Data.Share` 位于 `SET` 数值位 → 一键全公司客户转公开 | 任意账号 | 10.9 KB |
| [M-32](M-32-staff-stop-mass-takeover.md) | **`Staff/Stop` 作用域由请求体决定 → 一条请求停用全员 + 全公司客户易主** | 任意账号 | 1.8 KB |
| [M-33](M-33-memorandum-write-idor.md) | `Office_Memorandum/Update` 的 `UserName` 来自请求体 → 任意改写/物理删除他人备忘 | 任意账号 | 3.2 KB |
| [M-34](M-34-subtable-getcontent-idor.md) | 9 个业务子表 `Get_Content` 只按业务 ID 取 → 知道 ID 即越权读全文（含 PII） | 任意账号 + 业务 ID | 6.9 KB |


### 第九轮新增（20 条，编号沿用发现顺序）

| ID | 漏洞 | 定级 | 前置条件 | PCAP |
|---|---|---|---|---|
| [M-35](M-35-upload-gpssign-path-traversal.md) | `Upload_File?Cate=GPSSign_Img` 未授权 + `UserName` 取自 query → 目录穿越写入 | Medium | 无 | 5.3 KB |
| [M-36](M-36-audit-log-forgery.md) | `System_Log/Insert` 的 `userName` 算了不用，实际写请求体的 `UserName` → 审计日志可伪造 | Medium | 任意账号 | 1.9 KB |
| [M-37](M-37-formlist-unchecked-numeric-columns.md) | `Check_Edit` 跳过未注册列 → 无引号分支可注入（补全 M-30 的成因） | Medium | 任意账号 | 3.4 KB |
| [M-38](M-38-asymmetric-authorization.md) | 同一模块 `Get_*` 调了 `Get_Where`、`Set_*` 没调 → 读写授权不对称 | Medium | 任意账号 | 2.9 KB |
| [M-39](M-39-no-length-limit.md) | `MultipartBodyLengthLimit=1GB`，异常日志无上限 → 磁盘可耗尽 | Medium | 任意账号 | 1.4 MB |
| [M-40](M-40-insert-no-ownership-check.md) | 11 个 `Set_Insert` 无一校验记录归属 → 可代他人创建业务数据 | Medium | 任意账号 | 9.3 KB |
| [M-41](M-41-exception-log-flood.md) | `DB.Log` 追加 `ex.ToString()`，从不轮转 → 日志无限膨胀 | Medium | 任意账号 | 52.1 KB |
| [M-42](M-42-no-role-model.md) | 28 张表无角色/权限表，唯一判定是 `=="admin"` → 无授权模型 | Medium | 任意账号 | 3.1 KB |
| [M-43](M-43-feedback-idor.md) | `Feedback_Set_Insert` 可向任意 `DiscussID` 写入反馈 | Medium | 任意账号 + DiscussID | 2.0 KB |
| [M-44](M-44-stacked-injection-boundary.md) | 栈式注入的**真实能力边界**（修正一处过度声明）：可达破坏，不可达带括号的窃取 | Medium | 任意账号 | 3.2 KB |
| [M-45](M-45-insecure-cookie.md) | 会话 Cookie 无 `HttpOnly`/`Secure`/`SameSite`，全站仅明文 HTTP | Medium | 需 C-4/C-7 | 4.1 KB |
| [M-46](M-46-missing-security-headers.md) | 七类安全响应头全缺（CSP/XFO/nosniff/HSTS/…）→ 点击劫持可独立成立 | Medium | 无 | 5.8 KB |
| [M-47](M-47-no-csrf-protection.md) | **全站无 CSRF 防护：无 token、无 Origin/Referer 校验、Cookie 无 `SameSite`** | **High** | 受害者已登录 | 3.0 KB |
| [M-48](M-48-no-login-ratelimit.md) | 登录无锁定/无验证码/无延迟，口令哈希为截断 MD5 无盐 | Medium | 无 | 31.1 KB |
| [M-49](M-49-unbounded-session-renewal.md) | 会话滑动续期无止境 + 无法批量失效 → 一次窃取长期有效 | Medium | 已持有 token | 9.2 KB |
| [M-50](M-50-gps-coords-client-controlled.md) | 考勤坐标/地址/IP 全部由客户端提供，服务端零校验 → 可随处"打卡" | Medium | 任意账号 | 2.3 KB |
| [M-51](M-51-deactivation-no-session-revoke.md) | 停用/删除账号不撤销会话 → 权限收回完全失效 | Medium | 已有 token | 8.3 KB |
| [M-52](M-52-weixin-2fa-not-bound.md) | **微信 2FA 验证码未与身份绑定：为 A 申请的码可解锁 B 的登录** | **High** | 自有账号 + 目标口令 | 5.2 KB |
| [M-53](M-53-identifier-position-sqli.md) | **`System_Form/ColName_Update` 标识符位置注入：绕开 `DBstr`，无 admin 门禁** | **Critical** | 任意账号 | 5.0 KB |
| [M-54](M-54-lowpriv-full-config-and-roster.md) | 低权限员工可读全公司名册与全部系统配置（`HR_System_Form` 全表） | Medium | 任意账号 | 16.0 KB |


### 第十轮新增（3 条，编号沿用发现顺序）

| ID | 漏洞 | 定级 | 前置条件 | PCAP |
|---|---|---|---|---|
| [M-55](M-55-subtable-clientid-unchecked.md) | 从表 `ClientID` 可任意指定 → 跨用户污染他人客户 + 制造不可清理的孤儿记录 | Medium | 任意账号 + 目标 ClientID | 25.5 KB |
| [M-56](M-56-config-mass-update.md) | 价格配置表省略 `Search` 使 `WHERE` 退化为 `[Del]=0` → 任意员工改全部产品/服务价格 | **High** | 任意账号 | 8.0 KB |
| [M-57](M-57-private-client-invisible.md) | 默认 `Share` 值写回请求对象 → 私有客户在列表中永久不可见 | Medium | 任意账号 | 19.7 KB |

> 第十轮的完整结论与排除项见 `../SECURITY-AUDIT.md` **附录 J**。
> 核心发现：
> 1. **schema 层零约束**——28 张表 0 外键、0 `UNIQUE`，所有业务 ID 的唯一性只靠应用层保证。这是前九轮从未检查的维度，也是"所有攻击面的最终放大器"；
> 2. **价格配置表的全表改写（M-56）**——`System_Product`/`System_Sale` 的 `Set_Update` 在省略 `Search` 时改全表，两条 40 字节请求即可把全部产品改成"售价 1.00 / 进价 99999.00"；日志又不记录影响行数，事后无法区分"改一条"与"改全表"；
> 3. **`Share` 字段的三处独立缺陷**——写侧注入（M-31）、读侧布尔注入（H-2）、读侧默认值覆盖（M-57），且 `Other/ClientShare` 一个配置项同时驱动两个不同语义。

> 第九轮的完整结论、四条主线、修复优先级与排除项见 `../SECURITY-AUDIT.md` **附录 I**。
> 核心发现有两个：
> 1. **`DBstr` 的防护边界只在"值位置"成立**——`System_Form` 把 `FormName`/`ColName` 拼进标识符位置时压根不调用 `DBstr`，于是 M-44 记录的"括号/引号被废掉"这一约束在此完全失效（M-53）；
> 2. **微信 2FA 是本系统唯一的多因素机制，而它绑错了对象**——验证码存进"调用者会话"而非"目标账号"，导致 2FA 只证明"能收到自己的微信"（M-52）。

> 第八轮的完整结论、根因归纳与修复优先级见 `../SECURITY-AUDIT.md` **附录 H**。
> 核心发现：**`Get_Where` 系列函数返回"WHERE 片段字符串"并被 `SELECT`/`UPDATE`/`DELETE` 共用**，导致读注入必然带来写注入，
> 且注入点数量 = 字段数 × 边界数（不是分支数）。修复应落在共用构造函数，而非逐个调用点。

### 已排除（确认不存在，避免误报）

| 类别 | 结论 |
|---|---|
| RCE（代码执行 sink） | 无 `Process.Start` / `Assembly.Load` / 反序列化 / XSLT / zip 解压 / 动态插件 |
| XXE | 所有 `XmlDocument.Load` 只加载本地文件或硬编码 HTTPS；.NET Core 默认禁 DTD；NPOI 亦显式禁 DTD |
| SSRF | 所有 `PostRequestData` 目标为硬编码厂商域名，无用户可控 URL |
| SQLite 代码执行 | `load_extension` 被禁（`not authorized`）；无 `ATTACH`/`VACUUM INTO` 拼接点 |
| CSRF | 无任何防护（`ValidateAntiForgeryToken` / `SameSite`），但因所有敏感操作均可用 `GET`/简单 `POST` 触发且无 `Origin` 校验，**应视为存在**（见总体报告 M 级） |
| 硬编码凭据 | OSS/COS 密钥从配置文件读取且当前为空，无硬编码 |
| 登录爆破 | 无锁定、无验证码、`new Random()` 生成验证码（非 CSPRNG）——已并入总体报告 |

## 未达成 RCE 的边界

见 `../SECURITY-AUDIT.md` 附录 A。结论：应用代码内不存在任何代码执行 sink；C-7 已提供"未授权写任意内容到任意路径"，H-9 已提供"未授权原生解析器入口"，但缺少"删除/替换既有文件以触发重载"的缺口，且无针对 `gdiplus 10.0.19041.1348` 的可用内存破坏 exploit。进程以本机管理员运行、Defender 实时防护关闭，一旦该缺口出现即可升级为 RCE。

## 文档可信度约定

- 标 **已验证** 的条目均在本地实例上实际复现，证据为 PCAP + 执行日志；
- 标 **代码确认** 的条目经源码端到端追踪确认，但未发起破坏性验证；
- 涉及前置条件的（如 M-5 会话固定需要预置 Cookie、M-3 需要已知 `FileID`）均在文档内显式标注，不夸大可达性；
- 我修正过的判断错误（M-7 的 `ShowColArr` 过滤、M-4 从表范围）在文档内保留了修正说明。
- 第八轮的 M-34 实测 4 个模块（`Client_Sale`/`Money`/`Client_Intention`/`Client_Contact`），其余 5 个代码同构但未逐一实测，已在文档内标注；
- M-26 已验证「可向任意 `DiscussID` 插入、`ToUserName` 任意」，但未验证前端是否渲染伪造内容。
- 第九轮中 **M-52 的微信推送环节未验证**（本地实例调用 `https://ws.hrtl.com.cn/WeiXin_Service.aspx`，按约定未对该厂商域发起攻击）；但验证码绑定关系错误发生在本地 `Set_A_Cache`/`Get_A_Cache`，与推送是否成功无关；
- **M-53 的注入未扩展到 `INSERT`/`DELETE`/`DROP`**：已确认可执行自构造的 `UPDATE`（多语句开启、`--` 注释尾部后语句完整），但未实际尝试更危险的语句，故不宣称已取得该能力；
- **M-50 / M-54 的前端行为未逐行审阅**（~6MB bundle）：M-50 未验证是否调用 `navigator.geolocation`，M-54 未验证 `UserList` 是否在界面上展示——两者均不影响结论（服务端不校验 / 服务端已下发）；
- 第十轮中 **M-55 的其余 8 个从表模块未逐一实测**（代码同构，受各自字段校验影响）；**M-56 的"卖一件亏一件"是基于字段语义的推断**（未审阅取价/成本逻辑，未验证单据是否有价格快照）；**M-57 的前端是否有共享筛选切换入口未验证**（若没有，则私有客户完全无法访问，比文档描述更严重）；
- 第十轮明确排除的 10 个候选（`Staff.Set_Insert` 竞态未复现、`PhysicalFileProvider` 句柄泄漏未增长、`Data` 双重解码被 `DBstr` 拦下、`Content-Disposition` 转义正确、`scene_id` 穿越利用价值过低等）见 `../SECURITY-AUDIT.md` **附录 J-4**；
- 第九轮明确排除的 12 个候选（`ListSort` 的 `ORDER BY` 注入、影子 admin、`FileID` 可控、`ShowCol` 任意列读、XXE、Host 头注入、`Xls_In_Report_csv` 穿越、GPS 伪造他人签到等）见 `../SECURITY-AUDIT.md` **附录 I-5**，均为负结论，不再重复排查。
