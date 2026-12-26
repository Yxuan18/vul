# VULN-mw5360-17-unauth-boa-upload-overflow-dos —— Netis MW5360 V1.0.1.7563 未授权上传越界写共享内存，boa 崩溃导致 HTTP 管理面不可用（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：Netis Systems MW5360 4G LTE Router，固件 V1.0.1.7563
  （镜像 digest `sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`）
- 漏洞：vendor `/bin/boa`（MIPS32-LE，未改动）在 multipart 上传时把上传体逐块
  `memcpy` 进 System V 共享内存，目标地址是 `shm_base + 已累计字节数`，**没有按段大小做上限检查**。
  它只先按 URL 放行到某个限额（`0x4083e4`–`0x40841c`）：
  - `/cgi-bin/upload_fw.cgi` 的 multipart 体上限是 `0x800001`（见 §5.3 的 0x408410–0x40841c）；
  - 而 boa 为上传分配的共享内存段只有 `0x7bac00`（页对齐映射到 `0x7bb000`，见 0x408188–0x408194）。
  两者不匹配 → 向 `/cgi-bin/upload_fw.cgi` 发一个 multipart 体 **0x7bb004 字节**
  （文件内容 0x7baf6a 字节）的 POST，拷贝就越过映射边界，boa 进程 SIGSEGV 退出，
  80/tcp 的 HTTP 管理界面完全不可用（连接被 RST，不再有响应）。
  **CWE-787**（Out-of-bounds Write）→ **CWE-400**（Uncontrolled Resource Consumption / DoS）。
- 入口：`POST /cgi-bin/upload_fw.cgi`，`multipart/form-data`，**不带 Cookie**。
  `skk_get.cgi` 的 `routerState` 返回 `"login_flag":"0"`。
  静态：`IGD_CGI_FUN_MAP`（0x43a8c0）第 4 项 `{"upload_fw.cgi", 0x41a940, flags=3}`；
  `IGD_GetCgiHandler`（0x407900）的 `(flags & 2)` 分支在登录判断之前就返回 handler；
  而且 multipart 的解析与拷贝发生在 boa 里，CGI 还没被调用，认证与否都不影响触发。
- 证据：
  - `evidence/VULN-mw5360-17-unauth-boa-upload-overflow-dos.pcap` —— 1543 帧，
    sha256 `37b1c156d4318ea20214786286582758e38048dcc0ce9fa7bd754366c1b9e3a1`，
    本次运行 nonce `RV-88b5c010c9883f0da2f68f3b`（PCAP 原始字节里出现 8 次，
    每个 HTTP 请求的 `X-Repro-Nonce` 头一次）；
  - `poc/vuln-mw5360-17-unauth-boa-upload-overflow-dos.py` —— 独立可跑，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
- 实测证据摘要（容器 `mw5360_file10`，宿主端口 56283）：
  - 基线：`GET /login.html` → 200；`routerState` 返回 `login_flag":"0"`（无 Cookie）。
  - 对照（同 URL，只差 1 个字节低于边界）：multipart 体 0x7baf9a 字节（内容 0x7baf00）
    → `HTTP 200`，body `["131"]["131"]`，随后 `/login.html` 仍 200（服务正常）。
  - 触发：multipart 体 **0x7bb004** 字节（内容 0x7baf6a）→ 连接被关闭、**0 字节响应**；
    随后 3 次 `GET /login.html` 全部失败（连接被 RST），
    `docker exec ... ps` 里不再有 `/qemu-mipsel-static /bin/boa`（只剩 `[qemu-mipsel-sta]` 僵尸行）。
- CVSS 3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5 (High)**
  （网络可达、无需认证、无需交互；HTTP 管理服务整体不可用 = 可用性全失）。
- 边界探针（scratch 容器，非本次 pcap，用于确定阈值，见 §5.2）：
  - 总量 ≤ 0x7bb000-1 → 正常 `["131"]["131"]`、服务在；
  - 总量 = 0x7bb000 → 只回 HTTP 响应头（100 字节，无 body），服务仍在；
  - 总量 ≥ 0x7bb001 → 无响应、boa 死。

## 2. 前置条件与边界

- **无需认证**：PoC 从始至终不带 Cookie；`skk_get.cgi?...app=routerState` 返回
  `"login_flag":"0"`。`upload_fw.cgi` 在 `IGD_CGI_FUN_MAP` 里 flags=3，`IGD_GetCgiHandler`
  的 `(flags & 2)` 分支在登录判断前放行；而且这条漏洞发生在 boa 的 multipart 解析层
  （`0x4083a4`–`0x4083b0` 的 memcpy），CGI 是否被调用都在其次。
- **无需非默认配置**：容器出厂状态即可触发。共享内存段由 boa 自己创建
  （`ftok("/tmp/upfile", 0xe04)` → `shmget(..., 0x7bac00, 0666|IPC_CREAT|IPC_EXCL)`）。
- **前提**：boa 的 multipart 上传路径可用（同一厂商补丁的 `shmid=%d&size=%lu`
  机制，已在上一条 VULN-mw5360-16 的报告里给出地址）。
- **边界**：lab 镜像里 boa 是 vendor MIPS 二进制，跑在 qemu-mipsel-static 下；
  崩溃是真实 SIGSEGV（qemu 的 `uncaught target signal 11` 在 docker logs 里能观察到）。
  容器 PID1 是 `tail -f /dev/null`（无 supervisor），boa 死了之后**不会自己重启**，
  需要重启容器才能恢复；真机是否有看门狗重启 boa 未验证（见 §7）。
- **阈值**：能触发的最小 multipart 体是 0x7bb001 字节（页对齐的共享内存映射大小
  0x7bb000 + 1），由 §5.2 的边界探针逐个字节确定。

## 3. 复现环境

- 镜像 digest：`sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`
  （`docker images` 自发现，tag `:1.0.1.7563`；命名空间前缀按脱敏规则不写出）
- 固件：`MW5360_V1.0.1.7563`，sha256 `2dd2ebf0a577d1d196d2768bbb4f9a2ba6a52bacb23cef6e5729421996c2025f`
  （解包出的厂商 rootfs；`/bin/boa` 为未改动的 vendor MIPS 二进制，qemu-mipsel-static 执行）
- 容器启动：`docker run -itdP --name mw5360_file10 <镜像>`；
  `docker port mw5360_file10 80/tcp` → 宿主端口 56283
- 容器内观测（lab 特有）：本镜像只 `EXPOSE 80/tcp`，因此 PoC 用
  `docker exec <容器> /hostbin/busybox sh -c "ps"` 看 boa 进程是否还在。
  该步骤只用于 lab 观测，真实设备上等价于「网页打不开」。

## 4. 可重跑步骤

```bash
KIT=/Users/xuan/SEC/yixuan_skills/vul/kit
export PATH=/Users/xuan/SEC/chat/netis_mw5360_1.0.1.7563_build/work/bin:$PATH

# 1) 全新容器
docker run -itdP --name mw5360_file10 <镜像名>
PORT=$(docker port mw5360_file10 80/tcp | sed 's/.*://')
# 等 http://127.0.0.1:$PORT/login.html 返回 200

# 2) 抓包 + 严格验证（一体化；PoC 运行约 7 秒）
bash $KIT/scripts/repro-verify.sh poc/vuln-mw5360-17-unauth-boa-upload-overflow-dos.py \
    --target http://127.0.0.1:$PORT \
    --cve VULN-mw5360-17-unauth-boa-upload-overflow-dos \
    --iface lo0 --capture-port $PORT --max-secs 30 --json
# 末行应见 "verdict": "PASS"，并生成 evidence/VULN-mw5360-17-unauth-boa-upload-overflow-dos.pcap

# 3) 用同一 nonce 换新容器复跑并落账
docker run -itdP --name mw5360_file11 <镜像名>
PORT2=$(docker port mw5360_file11 80/tcp | sed 's/.*://')
bash $KIT/scripts/repro-verify.sh poc/vuln-mw5360-17-unauth-boa-upload-overflow-dos.py \
    --target http://127.0.0.1:$PORT2 \
    --cve VULN-mw5360-17-unauth-boa-upload-overflow-dos \
    --nonce RV-88b5c010c9883f0da2f68f3b --update-manifest
```

PoC 内部步骤（也可脱离 kit 单跑，需 `docker` 权限以便 exec 进容器观测）：

1. `GET /cgi-bin/skk_get.cgi?...app=routerState` → `login_flag":"0"`；
2. `GET /login.html` → 200（基线活着）；
3. 对照：原生 socket `POST /cgi-bin/upload_fw.cgi`，`multipart/form-data`，
   文件内容 0x7baf00 字节（整个 body 0x7baf9a）→ 期望 `HTTP 200` +
   body 里含 `["131"]["131"]`，再 `GET /login.html` 仍 200；
4. 触发：同 URL，文件内容 0x7baf6a 字节（整个 body **0x7bb004**）→ 期望 0 字节响应；
5. 之后 `GET /login.html` ×3 全部连接失败（HTTP 0）；
   `docker exec` 的 `ps` 输出里不再有 `/bin/boa`；
6. 断言五条全过才 PASS。

## 5. 判定依据

### 5.1 抓包与 nonce

- PCAP：`evidence/VULN-mw5360-17-unauth-boa-upload-overflow-dos.pcap`，**1543 帧**，
  sha256 `37b1c156d4318ea20214786286582758e38048dcc0ce9fa7bd754366c1b9e3a1`
  （15.6 MB —— 触发本身是 8 MiB 的上传体，最小的触发量就是这么大）。
- nonce：`RV-88b5c010c9883f0da2f68f3b`，在 PCAP 原始字节里出现 **8 次**
  （每个 HTTP 请求一个 `X-Repro-Nonce` 头：8 个请求全部带）。
- tshark 摘要（HTTP 会话）：

  | 帧 | 方法 | URI | 内容/响应 |
  |---|---|---|---|
  | 5 | GET | /cgi-bin/skk_get.cgi?...app=routerState | 帧 23 → 200，json 开头 `{"login_flag":"0",...}` |
  | 31 | GET | /login.html | 帧 33 → 200（5107 字节） |
  | 720 | POST | /cgi-bin/upload_fw.cgi | Content-Length 8105882 (=0x7baf9a)，帧 728 → 200，body `["131"]["131"]` |
  | 736 | GET | /login.html | 帧 738 → 200（5107 字节） |
  | 1512 | POST | /cgi-bin/upload_fw.cgi | Content-Length 8105988 (=0x7bb004)，**无响应** |
  | 1527 | GET | /login.html | 无 HTTP 响应（帧 1529 → RST） |
  | 1534 | GET | /login.html | 无 HTTP 响应（帧 1536 → RST） |
  | 1541 | GET | /login.html | 无 HTTP 响应（帧 1543 → RST） |

### 5.2 关键响应/容器字节

- 对照响应体（帧 728 的 `http.file_data` 十六进制）：
  `5b22313331225d5b22313331225d` → `["131"]["131"]`。
  （非魔数内容走 upload_fw 的失败分支，打印 `["131"]`。）
- 触发后：`curl` 类请求得到连接被 RST（PoC 里 `server_alive` 3 次都是 HTTP 0），
  `docker exec mw5360_file10 /hostbin/busybox sh -c ps` 的输出只剩
  `[qemu-mipsel-sta]` 僵尸行，没有 `/qemu-mipsel-static /bin/boa`。
- 边界探针（scratch 容器 `mw5360_file5/7/8`，独立于本次 pcap，用于确定阈值）：
  - 总量 0x7ba000（内容 0x7b9f69）→ 200 `["131"]["131"]`，服务在；
  - 内容 0x7baf00（总量 0x7baf97）→ 200 `["131"]["131"]`，服务在；
  - 内容 0x7baf69（总量恰好 0x7bb000）→ 只回 HTTP 响应头（100 字节，无 body），服务仍在；
  - 内容 0x7baf6a（总量 0x7bb001）→ 无响应，`/login.html` 连接失败，boa 死；
  - 总量 0x800000（upload_fw 最大可接受体）→ 同样无响应，boa 死。

### 5.3 静态依据（vendor `/bin/boa`，base 0x400000，MIPS32-LE）

- 共享内存段创建（`0x408178`–`0x40819c`）：
  - `0x408178` a0 = 0x410e08（`/tmp/upfile` 路径串，0x410e0d 处是 `upfile`），
    `0x408180` a1 = 0xe04 → `jal 0x412e00`（ftok）
  - `0x408188` `lui $s2, 0x7b`；`0x408190` `ori $a1, $s2, 0xac00` → **size = 0x7bac00**
  - `0x408194` `addiu $a2, $zero, 0x7b6` → 0666|IPC_CREAT|IPC_EXCL
  - `0x40819c` `jal 0x412e10`（shmget）
  - `0x408228` `shmat` 返回值存全局 `0x6980`（shm 基址）
- 越界拷贝（`0x408398`–`0x4083b0`）：
  - `0x4083a0` `lw $t8, 0xb8($s0)` —— 已累计字节数（offset）
  - `0x4083a4` `lw $a1, 0x50($s0)` —— 数据源；`0x4083a8` `move $a2, $s1` —— 本块长度
  - `0x4083ac` `jal 0x412cc0`（memcpy）；延迟槽 `0x4083b0` `addu $a0, $a0, $t8`
    → dst = shm_base + offset，**没有对 shm 大小（0x7bac00）的检查**
- 仅有的尺寸闸门在拷贝之后（`0x4083e4`–`0x40841c`）：
  - `0x4083e4` `slti $t8, $s4, 0x6001`：总量 < 0x6001 直接放行（任何 URL）；
  - `0x408404` `strstr(uri, "upload_config")`（串 0x410e54）命中 → 返回 -2 中止；
  - `0x408410`–`0x408414` `lui $t8,0x80; addiu $t8,$t8,1` → **0x800001**；
    `0x408418` `slt $s4, $s4, $t8` → 小于则放行；
  - `0x408428` `strstr(uri, "upload_fw")`（串 0x410e64）命中 → 返回 -2 中止。
  → `/cgi-bin/upload_fw.cgi` 的 multipart 体上限 0x800000，大于 0x7bac00（映射 0x7bb000）。
- 无认证依据：`IGD_CGI_FUN_MAP`（0x43a8c0）第 4 项
  `{"upload_fw.cgi" @0x42558c, handler 0x41a940, flags 3}`（0x43a8f0 起）；
  `IGD_GetCgiHandler`（0x407900）在 `flags & 2` 时先于登录判定返回 handler。
- 为什么总量 0x7bb000 只崩 CGI 而服务还在（观察 + 静态）：
  upload_fw 的失败分支把上传缓冲当 `%s` 打印（格式串 0x4287ec
  `... config: ptr %s, %s %s`，指针在 0x41ad64 从 0x3c($fp) 入栈），
  内容为连续 `A` 无 NUL 时读取会越出共享内存映射 →
  netis.cgi 这一 CGI 子进程 SIGSEGV（所以响应只有 HTTP 头，boa 主进程仍在）。
  总量超过 0x7bb000 时，越界发生在 boa 自己的 memcpy 里 → boa 主进程死。

## 6. 对照表

| 步骤 | 请求 | 响应 | 服务状态（/login.html） | 判定 |
|---|---|---|---|---|
| 未登录 | GET routerState（无 Cookie） | 200，`login_flag":"0"` | 200 | 未登录 |
| 基线 | GET /login.html | 200 | 200 | 正常 |
| 对照 | POST upload_fw.cgi，body 0x7baf9a | 200 `["131"]["131"]` | 200 | 没越界 → 正常处理 |
| 触发 | POST upload_fw.cgi，body 0x7bb004 | 0 字节（连接被关） | 3 次全失败（RST），boa 不在 ps | 崩溃 |
| 边界探针 | body 0x7bb000 | 仅 100 字节响应头 | 仍 200 | 贴边，只崩 CGI |
| 边界探针 | body 0x7bb001 | 无响应 | 失败，boa 死 | 越界 1 字节即崩 |

## 7. 没测的部分 / 边界

- **真机是否有看门狗重启 boa**：lab 容器的 PID1 是 `tail -f /dev/null`，没有 supervisor，
  boa 死掉后服务不会自己回来（要重启容器）。真机是否有进程守护 / 重启机制未验证，
  所以「可用性全失」的时长只在 lab 成立；如果真机会自动拉起，CVSS 的 A 等级要打折。
- **越界写能不能进一步利用**：本 PoC 只证明 SIGSEGV 崩溃；越界数据是连续的 `A`，
  没有尝试把溢出字节摆成可利用结构（没做，也不声称）。
- `upload_config.cgi` 上限 0x6001（远小于 0x7bac00），理论上不触发这条越界，未单独验证。
- 0x7bac00 与页对齐 0x7bb000 之间的 1 KB 为什么可写（Linux 共享内存按页映射的
  舍入）没有做内核级核对，只有经验阈值（0x7bb000 活 / 0x7bb001 死）。
- 其它上传/更新入口（update.cgi 等）未测。
- 其它已存在但未在本条报告的路径：upload_fw 的 `shmid` 参数指向任意共享内存段
  （无效 shmid 会让处理函数 shmat 返回 -1 后解引用 → SIGSEGV），未单独定级。

## 8. 参考

- 固件：Netis MW5360 V1.0.1.7563（镜像 tag `:1.0.1.7563`，digest 见 §3）
- 反汇编：`/bin/boa`（vendor，未改动，MIPS32-LE）、`/bin/netis.cgi.mips`（vendor，未改动）
- kit：`/Users/xuan/SEC/yixuan_skills/vul/kit/scripts/repro-verify.sh`
- 相关：`REPORT-VULN-mw5360-16-unauth-fw-flash-write.md`（同一 boa multipart 机制的
  `shmid/size` 处理，地址见其 §5.3）
