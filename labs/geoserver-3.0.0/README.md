# GeoServer 3.0.0 五 CVE 预认证 RCE —— pcap 按 TCP stream / 按 CVE 拆包索引

GeoServer 3.0.0，五个预认证漏洞串成一条链，2026-11-23 由 GeoServer 一次性公告。**不是这里
发现的**：公告、PoC 与写作出处是 cryptocat 的
[GeoServer pre-auth RCE 分析](https://cryptocat.me/blog/research/analysis/geoserver_preauth_rce/)，
本目录是复现与证据整理。修复版本 3.0.2 / 2.28.6 / 2.27.7。

**本条目没有 `report/`。** `labs/` 的其余八个条目每个 CVE 都有一份带 `file:line` 的分析报告，
这里只有拆包索引、PoC 和抓包。缺口是记录在案的，不是疏漏：五个 CVE 的根因分析尚未逐条写出。

| | |
|---|---|
| 受影响 | GeoServer 3.0.0（Linux，Java 17/21，默认配置） |
| 修复 | 3.0.2 / 2.28.6 / 2.27.7 |
| CVE | 129244、129243、120705、129245、129242 |
| PoC | `poc/geoserver_preauth_rce.py`（`-u` 目标，`-c` 命令，默认 `id`） |
| 载荷 | `poc/payload.properties`、`poc/payload.script`——抓包里 PUT 上去的那两个文件 |
| 抓包 | `captures/`，12 个 pcap，`captures.sha256` |

```bash
python3 -m venv .venv && .venv/bin/pip install requests    # 唯一的第三方依赖
.venv/bin/python poc/geoserver_preauth_rce.py -u http://127.0.0.1:<port> -c id
```

`poc/` 保持平铺：PoC 用 `Path(__file__).parent` 找那两个载荷文件，移到别处会
`RuntimeError`。

**只在你自己拥有或获书面授权的目标上运行。** PoC 默认执行 `id`，但链的末端确实是命令执行。

源抓包 `captures/poc-all.pcap`（209 帧 / 22.1 秒，未改动）。下表所有 pcap 由它切出：

```bash
tshark -r captures/poc-all.pcap -Y "<显示过滤器>" -w captures/<输出>.pcap
cd captures && shasum -a 256 -c captures.sha256          # 12 个文件的完整性
```

**帧号有两种。** 「帧号区间」一列指的是 `poc-all.pcap` 里的帧号；每个切出来的文件
从第 1 帧重新编号，两者不能直接对照。要在切出文件里定位某一帧，用显示过滤器按内容找，
不要按编号找。

```bash
tshark -r captures/poc-all.pcap -Y 'http.request' \
       -T fields -e frame.number -e http.request.uri
```

## 原始流量构成

| tcp.stream | 五元组 | 帧号 | 内容 |
|---|---|---|---|
| 0–4 | 192.168.100.1:3473 → .52:32768 | 1–10 | 只有 SYN/ACK，无载荷（端口探测） |
| 5 | .1:57846 → .52:22 | 11–12 | SSH banner 探测 |
| 6 | .1:3516 → .52:32769 | 15–25 | **CVE-2026-129244** GET 超长 storedQuery_id |
| 7 | .1:3517 → .52:32769 | 26–39 | **CVE-2026-129244** POST XML 超长 id |
| 8 | .1:3518 → .52:32769 | 40–130 | 主链：129243 → 120705 → 129245 → 129242（keep-alive 复用） |
| 9 | .1:3521 → .52:32769 | 131–198 | 回显读取 + 清理 + 登出 |
| 10–11 | .52 ↔ 198.18.0.17:443 | 199–209 | 无关 TLS 外联 |

**关键结论**：整条攻击链发生在 **stream 8 + stream 9** 两条连接里。stream 8 有 91 帧承载了从创建 stored query 到触发反序列化的全部动作，因此"按 stream 拆"粒度太粗，必须再按帧号切段。

## 文件清单

### 按 CVE（5 个主文件）

| 文件 | 帧数 | 源帧号区间 | 判据 |
|---|---|---|---|
| `01_CVE-2026-129244_超长ID泄露数据目录.pcap` | 25 | stream 6,7 | 响应体含 `java.nio.file.FileSystemException: /opt/geoserver_data/wfs/query/AAAA...xml: File name too long` |
| `02_CVE-2026-129243_service=xWFS权限绕过.pcap` | 12 | 40–47, 54–57 | `service=x%2FWFS` 的 CreateStoredQuery 返回 **200**（正常应为 401/403）；随后 DropStoredQuery 也 200 |
| `03_CVE-2026-120705_XInclude读本地文件.pcap` | 14 | 40–53 | DescribeStoredQueries 响应里出现 `<wfs:userRegistry xml:base="file:///opt/geoserver_data/security/usergroup/default/users.xml">` 与 `<wfs:key>geoserver</wfs:key>` |
| `04_CVE-2026-129245_伪造remember-me提权.pcap` | 13 | 58–70 | 请求头带 `Cookie: remember-me=YWRtaW4lNDBkZWZhdWx0...`，响应 `302 → StatusPage?0`，随后 `200` 拿到 JSESSIONID |
| `05_CVE-2026-129242_JDBC反序列化RCE.pcap` | 128 | 71–130 + stream 9 | POST `usergroupservices` 注册 HSQLDB 服务返回 200，`user/PWN/groups` 返回 **500 + `object serialization failure`**，result.txt 回读 `uid=0(root) gid=0(root) groups=0(root)` |

### 129242 分步（便于逐帧对照 PoC）

| 文件 | 帧数 | 动作 |
|---|---|---|
| `05a_前置探测.pcap` | 15 | GET usergroupservices（列已注册服务）、HEAD 两个 rest resource（探占用）；**末帧是 `payload.properties` 的 PUT 请求行，响应在 `05b`** |
| `05b_上传HSQLDB.pcap` | 34 | `payload.properties` 的响应（201）+ 请求体已计入 `05a` 末帧；PUT `payload.script`（31KB HSQLDB 脚本）/ `request.txt` |
| `05c_注册服务并触发.pcap` | 11 | POST 注册 `jdbc_geoserver_poc`（`connectURL=jdbc:hsqldb:file:/opt/geoserver_data/gs-rce-<token>/payload;shutdown=true`）→ GET `user/PWN/groups` 触发 |
| `05d_读回显与清理.pcap` | 68 | GET result.txt 取回显；四次轮询 cleanup.txt；DELETE 服务与目录；`j_spring_security_logout` 收尾 |

**`05a`/`05b` 的切分点落在一个请求中间。** `payload.properties` 的 PUT 请求行是 `05a`
第 15 帧（源第 16 帧），响应是 `05b` 第 1 帧。要逐字节核对这个载荷，读
`05_CVE-2026-129242_JDBC反序列化RCE.pcap` 第 16 帧，不要读切出文件：

```bash
tshark -r captures/05_CVE-2026-129242_JDBC反序列化RCE.pcap -Y 'frame.number==16' \
       -T fields -e http.file_data | xxd -r -p | diff - poc/payload.properties  # 无输出即一致
```

`payload.script` 在 `05b` 内完整（第 29 帧请求，第 32 帧响应 201），与 `poc/payload.script`
逐字节相同。两条都已在本机按上述命令跑过。

### 无关流量

- `00a_TCP握手与SSH探测.pcap` —— stream 0–5，SYN/ACK 与 SSH banner
- `00b_TLS外联198.18.0.17.pcap` —— stream 10–11，**与漏洞无关**（198.18.0.0/15 是基准测试保留段，通常是代理/VPN 出口），不要误判为 C2

### 全部 12 个文件

上表的 pcap 都在 `captures/` 下，与 `captures.sha256` 同级。`poc-all.pcap` 是未切分的
源抓包（209 帧），其余 11 个由它切出；两个 `00` 文件与漏洞无关，保留是为了让读者能自己
复核「哪些帧没进任何 CVE 文件」。

## 注意

- `02` 与 `03` 有 8 帧重叠（40–47），因为 CVE-2026-129243 的绕过**是** CVE-2026-120705 得以成功的前提，两个 CVE 共用同一条 CreateStoredQuery 请求。要严格不重叠就把 `03` 截到 48–53。
- 用 Wireshark 打开时若看不到 body，是响应走了 gzip（`Content-Encoding: gzip`），需在 `Preferences → Protocols → HTTP → Uncompress entity bodies` 打开，或直接用 `tshark -T fields -e http.file_data`。
- stream 8 里 `payload.script`（31KB）被 TCP 分成多段，拆包后仍完整保留在同一条 stream 内。
