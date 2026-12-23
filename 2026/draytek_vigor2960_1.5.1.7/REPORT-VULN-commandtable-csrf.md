# VULN-commandtable-csrf —— DrayTek Vigor2960 1.5.1.7 `action=commandTable` 跨站请求伪造（Referer 只判存在、会话 Cookie 无 SameSite、GET 可触发）（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229，`/etc/version` = `Vigor2960 / 1.5.1.7_Beta / 1.0 / 2026-09-01 20:42:20`，来自 `V2960_1517.all`）；本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的 `action=commandTable` 处理（handler vaddr 0x2dda0），按数字参数 `command` 在 106 条预置诊断命令模板里选一条执行（`system` 在 0x2e2dc）
- 触发机理：
  - 反 CSRF 保护只做 **`HTTP_REFERER` 是否存在的判断**（0x2dda4 `getenv("HTTP_REFERER")`，不存在则 `{"status": -17}`），**从不校验其值**，所以任意跨站 `Referer: http://evil.example/poc.html` 与同源 Referer 同样通过
  - 会话 Cookie 以 `Set-Cookie: SESSION_ID_VIGOR=<level>:<token>;path=/`（格式串 0x342b0）下发，**无 SameSite / HttpOnly / Secure**（本次实测 `Set-Cookie` 属性部分只有 `;path=/`），浏览器按 SameSite=Lax 处理 → 顶层跨站 GET 导航会带上它
  - action 与参数也接受 query string（`cgiGetValue` 读查询串），跨站顶层 GET 导航同时会带 `Referer`（攻击者源），满足存在性检查
- 可观察现象（对照 → 触发）：
  - 对照：带会话 + 同源 Referer，POST `action=commandTable&command=15&parameter=w2ct.txt` → HTTP 200，正文 = 容器内 `/tmp/w2ct.txt` 的内容（本次运行 nonce）
  - 触发（POST）：同请求换 `Referer: http://evil.example/poc.html` → 同一正文
  - 触发（GET）：`GET /cgi-bin/mainfunction.cgi?action=commandTable&command=15&parameter=w2ct.txt`，`Referer: http://evil.example/poc.html` + 会话 → 同一正文
  - 对照（无 Referer）：同 POST 不带 Referer → HTTP 200 `{"response": {"status": -17, …}}`，无文件内容
  - 上下文（无会话）：同 POST 带跨站 Referer 但无 Cookie → HTTP 200 `{"response": {"status": -10, …}}`
  - 上下文（参数白名单）：`parameter=w2ct.txt&id` → `status -17`，参数不可注入
- 证据（本目录）：
  - `evidence/VULN-commandtable-csrf.pcap` —— 99 帧真实 dumpcap 抓包（sha256 `6021684fcfbca0a421b3d8030a7e03ef4caae5480747722ae37471a9dfdf3bc6`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-commandtable-csrf.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`

## 2. 前置条件与边界

- 需要**管理员会话 Cookie**（`action=login`，权限门 0x1e0d4 要求 level > 0；固件出厂默认口令 `admin/admin`，仅本地仿真环境使用）；无会话返回 `status -10`
- CSRF 的威胁模型：受害者（已登录管理员）的浏览器被诱导访问攻击者页面 → 浏览器**自动携带**会话 Cookie 与 `Referer`；本 PoC 在没有真实浏览器的环境里复现的是**服务端等价物**（带会话 Cookie + 跨站 Referer 的 POST，以及带 query string 的跨站 GET）
- **Cookie 的 SameSite=Lax 默认行为依据浏览器标准**，本次没有在真实浏览器里验证「顶层 GET 导航携带无 SameSite Cookie」这一客户端行为；服务端一侧（GET + query string + Cookie + 跨站 Referer 通过）已实测
- 判据落到 `command=15`（`cat /tmp/<parameter>`）的**文件内容**上：PoC 通过 `docker exec` 在容器内创建 `/fw/tmp/w2ct.txt`，内容为本次运行 nonce，读回 == nonce 才算通过（`docker exec` 不可用时判 UNVERIFIED）
- 参数 `parameter` 有白名单（`&` → `-17`），本次未发现通过 `parameter` 的命令注入；`command` 只接受 0..105 的数字
- 只执行了只读的 `command=15`；未执行任何会改状态/影响服务/破坏数据的 command id（如 `killall`、`/sbin/cfg_local delete`、`/etc/init.d/* restart`、`iptables -Z` 等，静态列表见 hunt 报告）
- 明确规定不覆盖：真机；真实浏览器；106 条 command id 的逐条执行；`Referer` 之外的其他反 CSRF 头（如 `Origin`/自定义头，handler 不检查）

## 3. 复现环境

- 固件：`Vigor2960_v1.5.1.7.zip`（sha256 `996316fa351d41c31ab68de364e5bf88c3f332e5873adf5bf9d5a8fa44cad185`）内 `V2960_1517.all`（sha256 `3367ec205f75bc0e02182f45d87484f0192f8951cb52866861820208d203584c`）；UBIFS rootfs 解包到镜像 `/fw`
- 架构：ARM 32-bit EABI4 LSB（glibc 2.7），容器内 `qemu-arm-static` + `chroot /fw` 跑 vendor lighttpd（mod_cgi 调 `mainfunction.cgi`）
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 <镜像 1.5.1.7>`；本次验证实例容器名 `vigor2960-rv2`、宿主端口 18122，验证完 `docker rm -f`
- 容器内 marker 文件 `/fw/tmp/w2ct.txt`（chroot 内 `/tmp/w2ct.txt`）由 PoC 自己 `docker exec` 创建（内容 = 本次 nonce）
- 与真实设备的差异：qemu-user 仿真；无真实浏览器

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done
bash "$KIT/scripts/repro-verify.sh" "$PROJ/poc/vuln-commandtable-csrf.py" \
     --target http://127.0.0.1:18096 --cve VULN-commandtable-csrf \
     --project "$PROJ" --capture-port 18096 --update-manifest
docker rm -f vigor2960-1517
```

本次实际用的是 `VIGOR_CONTAINER=vigor2960-rv2`、`--target http://127.0.0.1:18122`、`--capture-port 18122`（抓包 filter `tcp port 18122`，见 `evidence/MAP.tsv`）；换端口时把 `--target`、`--capture-port` 与 `VIGOR_CONTAINER` 同步改掉即可。

PoC 用法：`REPRO_NONCE=RV-xxx VIGOR_CONTAINER=vigor2960-1517 python3 poc/vuln-commandtable-csrf.py --target http://127.0.0.1:18096`（`REPRO_NONCE` 由 `repro-verify.sh` 注入，PoC 把它放进每个请求的 `X-Repro-Nonce` 头，也写进容器内 marker 文件的内容）。

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-commandtable-csrf.pcap`，99 帧，14936 字节，sha256 `6021684fcfbca0a421b3d8030a7e03ef4caae5480747722ae37471a9dfdf3bc6`
- 本次运行 nonce：`RV-2d45167334dac4ef04b56fde`（见 `MANIFEST.json`；`grep -ac` 该串在 PCAP 原始字节中出现 10 次 = 7 个请求的 `X-Repro-Nonce` 头 + 3 个 marker 响应正文，证明抓包来自本次 PoC 运行）
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18122`，started_at=`2026-12-22T04:02:26Z`，stopped_at=`2026-12-22T04:02:29Z`，tag=`rv-VULN-commandtable-csrf-1797912146-2445749`；MAP.tsv 该行 nonce 列已按 MANIFEST.json 对齐为本次运行 nonce `RV-2d45167334dac4ef04b56fde`
- `MANIFEST.json` verified_at：`2026-12-22T04:02:30Z`
- 复核：`capinfos evidence/VULN-commandtable-csrf.pcap`；`grep -a 'RV-2d45167334dac4ef04b56fde' evidence/VULN-commandtable-csrf.pcap`
- 逐流摘要（`tshark -r ... -Y 'http.request' -T fields -e frame.number -e http.request.method -e http.request.uri -e http.referer`，7 个请求，6 个响应落在抓包窗口内）：

| 请求帧 | 请求 | Referer | 响应帧 | 响应 |
|---|---|---|---|---|
| 6 | `POST /cgi-bin/mainfunction.cgi`（`action=get_validation_code&rtick=…`） | — | 12 | 200，text/plain |
| 22 | `POST /cgi-bin/mainfunction.cgi`（`action=login`，`admin/admin` 的 base64） | — | 26 | 200，`admin` + `Set-Cookie: SESSION_ID_VIGOR=…;path=/` |
| 36 | `POST` `action=commandTable&command=15&parameter=w2ct.txt&rtick=…`（带会话，**对照**） | `http://127.0.0.1:18122/mobile/main.html` | 42 | 200，正文 = nonce（marker 内容） |
| 52 | `POST` 同 body（带会话，**触发 POST**） | `http://evil.example/poc.html` | 58 | 200，正文 = nonce |
| 66 | `GET /cgi-bin/mainfunction.cgi?action=commandTable&command=15&parameter=w2ct.txt&rtick=…`（带会话，**触发 GET**） | `http://evil.example/poc.html` | 72 | 200，正文 = nonce |
| 82 | `POST` 同 body（带会话，**无 Referer 对照**） | （无） | 88 | 200，`{"response": {"status": -17, …}}` |
| 98 | `POST` 同 body（**无会话**，带跨站 Referer，**上下文**） | `http://evil.example/poc.html` | 未落在抓包窗口内 | PoC 侧实测 200，`{"response": {"status": -10, …}}` |

（PoC 还发了一条 `parameter=w2ct.txt&id` 的白名单对照请求，PoC 侧实测 `status -17`；该请求未落在本次抓包帧里。）

### 5.2 关键响应 / 日志

- 对照组（同源 Referer，带会话）：HTTP 200，正文 `RV-2d45167334dac4ef04b56fde`（= 容器内 `/fw/tmp/w2ct.txt` 的内容，由 `command=15` 的 `cat /tmp/<parameter>` 读出）——这是「命令真的执行了」的可复核证据，不是 HTTP 200 本身
- 触发 POST（`Referer: http://evil.example/poc.html`，带会话）：HTTP 200，正文 `RV-2d45167334dac4ef04b56fde` —— **与同源对照字节一致**，说明 Referer 只判存在
- 触发 GET（query string，`Referer: http://evil.example/poc.html`，带会话）：HTTP 200，正文 `RV-2d45167334dac4ef04b56fde` —— 顶层跨站 GET 导航同样能执行命令
- 无 Referer 对照：HTTP 200，正文 `{"response": {"status": -17,"startRows": 0,"endRow": 0,"totalRows": 0,"data": []}}` —— 无文件内容；Referer 存在性检查是唯一差别
- 无会话上下文（带跨站 Referer）：HTTP 200，正文 `{"response": {"status": -10,"startRows": 0,"endRow": 0,"totalRows": 0,"data": []}}` —— 认证门生效
- `Set-Cookie` 实测属性：`;path=/` —— 无 `SameSite`、无 `HttpOnly`、无 `Secure`
- 参数白名单对照：`parameter=w2ct.txt&id` → `status -17`（`parameter` 不能注入命令）

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 认证 | `action=login`（admin/admin） | 返回 `admin` + `Set-Cookie: SESSION_ID_VIGOR` | 200，body `admin`，带 cookie |
| Cookie 属性 | 登录响应的 `Set-Cookie` | 无 SameSite / HttpOnly / Secure | 属性部分只有 `;path=/` |
| 对照 | POST `command=15`，同源 Referer + 会话 | 200，正文 = marker 内容 | 200，正文 = nonce |
| 触发 POST | 同请求，`Referer: http://evil.example/poc.html` | 200，同样正文 | 200，正文 = nonce（与对照一致） |
| 触发 GET | `GET …?action=commandTable&command=15&parameter=w2ct.txt`，跨站 Referer + 会话 | 200，同样正文 | 200，正文 = nonce |
| 对照 | 同 POST 不带 Referer | `status -17`，无文件内容 | 200，`status -17` |
| 上下文 | 同 POST 带跨站 Referer 但无会话 | `status -10` | 200，`status -10` |
| 上下文 | `parameter=w2ct.txt&id` | 参数白名单拒绝 | 200，`status -17` |

## 7. 没测 / 未成功的部分（如实边界）

- **没有在真实浏览器里验证**：Cookie 无 SameSite 时的默认 Lax 行为、顶层跨站 GET 导航是否携带 Cookie 与 Referer，都是浏览器标准层面的推断；本 PoC 复现的是服务端等价物（带 Cookie + 跨站 Referer 的 POST，以及带 query string 的跨站 GET）
- 只动态验证了 `command=15`（`cat /tmp/<parameter>`，只读）；106 条 command id 中其余会改状态/影响服务的条目未执行（列表来自 hunt 阶段的静态模板表）
- `parameter` 有白名单（`&` → `-17`），未发现通过 `parameter` 的命令注入；`command` 只接受 0..105 的数字
- 未验证 `Origin` 头、自定义头等其他反 CSRF 机制（handler 只看 `HTTP_REFERER` 是否存在）
- 「GET 接受 query string」这一点已实测（`cgiGetValue` 读查询串）；但未测其他 action 是否同样如此
- 只在 Docker + qemu-user 固件仿真（`chroot /fw`，仅 vendor lighttpd + mainfunction.cgi）验证，未上真机
- `evidence/VULN-commandtable-csrf.pcap` 里可见对照请求的默认口令 `admin/admin` 的 base64 与会话 Cookie 值（出厂默认、仅本地仿真，非真实设备凭据；Cookie 值不在本报告中出现）
- hunt 阶段证据（sealed JSON、无 PCAP）在 `../draytek_vigor2960_1.5.1.7_hunt3/hunt/findings/VULN-commandtable-csrf.md`，与本复现交付互相独立

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` handler `commandTable` vaddr 0x2dda0；`getenv("HTTP_REFERER")` 0x2dda4（字符串 0x3a7d8，全固件唯一引用）；Set-Cookie 头格式 `%s=%d:%s;path=/` 0x342b0；校验函数 0xbd78 / 0xbb94；106 条模板表 0x46ad4；`system` 0x2e2dc
- CWE-352: Cross-Site Request Forgery (CSRF)
- 同一固件的会话令牌可预测性（降低该 CSRF 的利用门槛，另见 `REPORT-VULN-session-token-predictable.md`）
