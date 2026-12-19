# VULN-mw5360-16-unauth-fw-flash-write —— Netis MW5360 V1.0.1.7563 未授权上传固件刷写 flash 分区（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：Netis Systems MW5360 4G LTE Router，固件 V1.0.1.7563
  （镜像 digest `sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`）
- 漏洞：`/cgi-bin/upload_fw.cgi` 的处理函数 `upload_fw`（0x41a940）只在请求首部做 4~6 字节
  ASCII 魔数比较（`"boot"` / `"cr6c"` / `"COMPCS"` / `"COMPDS"`，见 §5 静态依据），没有签名、
  没有 CRC、**没有 session 检查**（分发表里该 CGI 的 flags=3，`IGD_GetCgiHandler` 在
  `flags & 2` 时先于登录判定直接返回 handler）。上传数据以 `"boot"` 开头时，处理函数进入
  `write_flash`（0x41a240），把上传内容跳过 16 字节头后写进 `/dev/mtdblock0`（flash 分区）
  的偏移 0。**CWE-306**（关键功能缺少认证）+ **CWE-494**（下载/写入无完整性校验）。
- 入口：`POST /cgi-bin/upload_fw.cgi`，`multipart/form-data` 上传一个首 4 字节为 `boot` 的文件。
  全程不带 Cookie，`skk_get.cgi` 的 `routerState` 返回 `"login_flag":"0"`。
- 证据：
  - `evidence/VULN-mw5360-16-unauth-fw-flash-write.pcap` —— 60 帧真实抓包，
    sha256 `522d0ed4451384b2bcad56a029642163a94eb559a6b230526f72186adeb375e3`，
    本次运行 nonce `RV-c19054ad2aec1accdfdfea69`（PCAP 原始字节里出现 3 次：
    `X-Repro-Nonce` 请求头 ×3）
  - `poc/vuln-mw5360-16-unauth-fw-flash-write.py` —— 独立可跑，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
- 实测证据摘要（容器 `mw5360_file3`，宿主端口 56235）：
  - 基线：`/dev/mtdblock0` md5 `65be395c3af73adda612dc920b8c6ac8`，分区头 256 字节全 0；
  - 对照：同一 URL 上传**不以 `boot` 开头**的文件 → 响应 `["131"]["131"]`（无 SUCCESS），
    md5 仍为 `65be395c3af73adda612dc920b8c6ac8`（不变）；
  - 触发：上传 `boot` + 12 字节 + `FLASHWRITE_RV_c19054ad2aec1accdfdfea69_0123456789` →
    响应 `["SUCCESS"]["SUCCESS"]`，md5 变为 `6f7477b2802fb23a89bef69e0a7ce00d`，
    分区头 48 字节 = `FLASHWRITE_RV_c19054ad2aec1accdfdfea69_0123456789`（16 字节头被剥离）；
  - 全过程无 Cookie，`login_flag":"0"`。
- CVSS 3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **9.1 (Critical)**
  （网络可达、无需认证、无需交互；未授权改写 flash 分区内容 = 完整性全失；
  写后处理函数还会 `system("sleep 3 && reboot &")` 触发重启 = 可用性受影响）。
  若进一步证明写进去的内容会被 bootloader 执行（本 lab 无法证明，见 §7），
  应为 `C:H/I:H/A:H` = 9.8。

## 2. 前置条件与边界

- **无需认证**：PoC 从始至终不带 Cookie；`skk_get.cgi?...app=routerState` 返回
  `"login_flag":"0"`。
  静态：`IGD_CGI_FUN_MAP`（0x43a8c0，12 字节/项）第 4 项是
  `{"upload_fw.cgi", 0x41a940, 3}`（0x43a8f0 起）。`IGD_GetCgiHandler`（0x407900）：
  已登录放行 → `(flags & 2)` 放行 → `pMib+0xbe != 1` 放行 → `pMib+0xe1 == 0` 放行 → 否则拒绝。
  `flags == 3` 命中 `(flags & 2)`，因此**任何情况下都不用登录**。
  （同一 handler 也挂在 `upload_config.cgi`，flags=1；本报告不依赖它。）
- **无需非默认配置**：容器出厂状态即可触发。
- **前提**：boa 的 multipart 上传路径可用（厂商把分片上传写进了 boa：把上传体放进 System V
  共享内存，写 `/tmp/realsize`，再以 `QUERY_STRING=shmid=%d&size=%lu` 执行
  `/bin/netis.cgi`；字符串 0x40fd68 / 0x40fd7c 对应）。
- **边界**：lab 镜像里 `/dev/mtdblock0` 是一个 4 MiB 的普通文件（模拟 flash 分区），
  `/dev/mtdblock2` 同理；真实设备是 MTD 分区。PoC 的判据是容器内该文件的内容变化，
  不依赖 HTTP 状态码（HTTP 200 在失败路径同样出现）。

## 3. 复现环境

- 镜像 digest：`sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`
  （镜像名按 `docker images` 自发现，tag `:1.0.1.7563`；命名空间前缀按脱敏规则不写出）
- 固件：`MW5360_V1.0.1.7563`，sha256 `2dd2ebf0a577d1d196d2768bbb4f9a2ba6a52bacb23cef6e5729421996c2025f`
  （解包出的厂商 rootfs；`/bin/netis.cgi` 为保留 argv[0] 的 host wrapper，实际执行未改动的
  vendor `/bin/netis.cgi.mips`，MIPS32-LE / uClibc，qemu-mipsel-static）
- 容器启动：`docker run -itdP --name mw5360_file3 <镜像>`；
  `docker port mw5360_file3 80/tcp` → 宿主端口 56235
- 容器内观测（lab 特有）：本镜像只 `EXPOSE 80/tcp`，因此 PoC 用
  `docker exec <容器> /hostbin/busybox sh -c "md5sum /dev/mtdblock0"` 和
  `head -c 256 /dev/mtdblock0 | busybox base64` 读取分区内容；该步骤只用于 lab 观测，
  真实设备上会被「刷写后重启、新固件生效」替代。

## 4. 可重跑步骤

```bash
KIT=/Users/xuan/SEC/yixuan_skills/vul/kit
export PATH=/Users/xuan/SEC/chat/netis_mw5360_1.0.1.7563_build/work/bin:$PATH

# 1) 全新容器
docker run -itdP --name mw5360_file3 <镜像名>
PORT=$(docker port mw5360_file3 80/tcp | sed 's/.*://')
# 等 http://127.0.0.1:$PORT/login.html 返回 200

# 2) 抓包 + 严格验证（一体化）
bash $KIT/scripts/repro-verify.sh poc/vuln-mw5360-16-unauth-fw-flash-write.py \
    --target http://127.0.0.1:$PORT \
    --cve VULN-mw5360-16-unauth-fw-flash-write \
    --iface lo0 --capture-port $PORT --max-secs 30 --json
# 末行应见 "verdict": "PASS"，并生成 evidence/VULN-mw5360-16-unauth-fw-flash-write.pcap

# 3) 用同一 nonce 换新容器复跑并落账
docker run -itdP --name mw5360_file4 <镜像名>
PORT2=$(docker port mw5360_file4 80/tcp | sed 's/.*://')
bash $KIT/scripts/repro-verify.sh poc/vuln-mw5360-16-unauth-fw-flash-write.py \
    --target http://127.0.0.1:$PORT2 \
    --cve VULN-mw5360-16-unauth-fw-flash-write \
    --nonce RV-c19054ad2aec1accdfdfea69 --update-manifest
```

PoC 内部步骤（也可脱离 kit 单跑，需 `docker` 权限以便 exec 进容器观测）：

1. `GET /cgi-bin/skk_get.cgi?mode_name=skk_get&wl_link=0&app=routerState` → `login_flag=0`；
2. `docker exec` 读 `/dev/mtdblock0` 的 md5 与头 256 字节（基线，marker 必须不在）；
3. 对照：`multipart/form-data` POST `/cgi-bin/upload_fw.cgi`，文件正文 = `JUNK-NOT-BOOT-<nonce>-0123456789`
   → 响应无 `SUCCESS`，md5 不变；
4. 触发：同样 POST，文件正文 = `boot` + 12×`X` + `FLASHWRITE_<nonce>_0123456789`
   → 响应 `["SUCCESS"]["SUCCESS"]`，md5 变化，分区头 48 字节 = marker；
5. 断言四条全过才 PASS。

## 5. 判定依据

### 5.1 抓包与 nonce

- PCAP：`evidence/VULN-mw5360-16-unauth-fw-flash-write.pcap`，**60 帧**，
  sha256 `522d0ed4451384b2bcad56a029642163a94eb559a6b230526f72186adeb375e3`
- nonce：`RV-c19054ad2aec1accdfdfea69`，在 PCAP 原始字节里出现 **3 次**
  （PoC 发出的 3 个 HTTP 请求各带一个 `X-Repro-Nonce` 头）
- tshark 摘要（HTTP 会话）：

  | 帧 | 方法 | URI | 响应 |
  |---|---|---|---|
  | 5 | GET | /cgi-bin/skk_get.cgi?...app=routerState | 帧 25 → 200（login_flag=0） |
  | 34 | POST | /cgi-bin/upload_fw.cgi | 帧 41 → 200（对照组，无 SUCCESS） |
  | 51 | POST | /cgi-bin/upload_fw.cgi | 帧 57 → 200（触发组，`["SUCCESS"]["SUCCESS"]`） |

### 5.2 关键响应/容器字节

- 对照组响应体：`["131"]["131"]`；`/dev/mtdblock0` md5 `65be395c3af73adda612dc920b8c6ac8`（未变）
- 触发组响应体：`["SUCCESS"]["SUCCESS"]`；`/dev/mtdblock0` md5 变为
  `6f7477b2802fb23a89bef69e0a7ce00d`；分区头 48 字节 =
  `FLASHWRITE_RV_c19054ad2aec1accdfdfea69_0123456789`（后接 0x00 直到 4 MiB）
- 对照/触发前基线 md5 `65be395c3af73adda612dc920b8c6ac8`，头 256 字节全 0。

### 5.3 静态依据（vendor `/bin/netis.cgi.mips`，base 0x400000）

- `IGD_CGI_FUN_MAP`（0x43a8c0）第 4 项 = `{"upload_fw.cgi" @0x42558c, handler 0x41a940, flags 3}`；
  第 3 项 = `{"upload_config.cgi" @0x425578, handler 0x41a940, flags 1}`（同一 handler）
- `IGD_GetCgiHandler` @0x407900：先 `flags & 2` 放行，再判 MIB → flags=3 的 upload_fw.cgi 恒放行
- `upload_fw` @0x41a940：
  - `get_form_value(params,"shmid")` @0x41a994，`get_form_value(params,"size")` @0x41a9fc
  - `shmat(shmid)` @0x41ac30 / 0x41ab0c；`ReadDataFromFile("/tmp/realsize",…)` @0x41ac68
    后 `ptr += realsize[0]`、`size = realsize[1]`（0x41ac70–0x41ac84）
  - 魔数判定：memcmp `"cr6c"` @0x41aca8、`"COMPCS"` @0x41acc0、`"COMPDS"` @0x41acf8、
    `"boot"` @0x41ad1c；无签名/CRC 校验
  - `"boot"` 分支置 0x34 标志 @0x41b06c；成功路径 `write_flash(ptr,size)` @0x41b284 → 0x41a240
  - `write_flash` @0x41a240：`open("/dev/mtdblock0", O_RDWR)` @0x41a264（字符串 0x4285b0）、
    `buf += 16; len -= 16` @0x41a2a0、`write(fd, buf, len)` @0x41a2bc、`sync()` @0x41a310
  - 结尾 `fork()` 后 `system("sleep 3 && reboot &")` @0x41b354（字符串 0x4288d8）；
    `printf("[\"SUCCESS\"]")` @0x41b364
- `boa` 的 multipart 上传（vendor `/bin/boa`，MIPS）：
  - 字符串 `shmid=%d&size=%lu` @0x40fd68、`/tmp/realsize` @0x40fd7c、
    `upload_config` @0x410e54、`upload_fw` @0x410e64
  - 上传体写入 System V 共享内存（shmget/shmat），`sprintf(buf,"shmid=%d&size=%lu",shmid,size)`
    @0x4043e4，并写 `/tmp/realsize` @0x4043fc，之后以该 QUERY_STRING 执行 `/bin/netis.cgi`
  - 大小上限：`slti 0x6001`（upload_config 244→24KiB 档）/ `0x800001`（upload_fw）@0x4083e4–0x40841c

## 6. 对照表

| 步骤 | 请求 | 响应 | `/dev/mtdblock0` md5 | 判定 |
|---|---|---|---|---|
| 基线 | — | — | `65be395c…c6ac8`（头 256B 全 0） | 无副作用 |
| 对照 1 | GET routerState（无 Cookie） | 200，`login_flag":"0"` | — | 未登录 |
| 对照 2 | POST upload_fw.cgi，正文 `JUNK-NOT-BOOT-…` | `["131"]["131"]` | `65be395c…c6ac8`（不变） | 魔数不匹配 → 不写 |
| 触发 | POST upload_fw.cgi，正文 `boot`+12×`X`+marker | `["SUCCESS"]["SUCCESS"]` | `6f7477b2…0d`（变） | 写入成功 |
| 触发后读回 | 容器内 `head -c 256 /dev/mtdblock0` | — | — | 头部 = marker（16B 头被剥离） |

## 7. 没测的部分 / 边界

- **flash 分区被写后是否会被 bootloader 执行**：lab 里 `/dev/mtdblock0` 是普通文件，
  无法验证真机重启后的行为；因此 CVSS 取 `C:N/I:H/A:H`=9.1，不写成 RCE/9.8。
  写之后代码确实会 `system("sleep 3 && reboot &")`，但容器内 reboot 不生效
  （日志里见 `Reboot ...`，容器仍 Up），无法用「重启后现象」做二次佐证。
- **/dev/mtdblock2 的写入路径**：`cr6c` 配置上传（`upload_config.cgi`，同一 handler）在 lab
  返回 `["SUCCESS"]`，之后走 `RunSystemCmd("fwd %d %d")`；lab 里 `/bin/fwd` 是 MIPS 二进制、
  没有 binfmt 注册，shell 直接 exec 失败（`/bin/fwd: line 1: syntax error`），所以配置恢复的
  下游落盘/生效无法在 lab 验证，本报告不把它算作独立结论。
- **是否有更深的链（写 flash → 定制固件 → RCE）** 未验证。
- **真机与 lab 的差异**：真机 flash 是 MTD 分区，大小与布局不同；本报告只声称
  「未授权可改写 `/dev/mtdblock0` 的内容」，不声称具体布局。
- 其他已存在但未在本条报告的路径：`cr6c`/`COMPCS` 的版本后缀比较（末 13 字节须为
  `MW5360/RUSSIA`）、`shmid` 参数可指向任意共享内存段等，均未单独定级。

## 8. 参考

- 固件：Netis MW5360 V1.0.1.7563（镜像 `netis-mw5360:1.0.1.7563`，digest 见 §3）
- 反汇编：`/bin/netis.cgi.mips`（vendor，未改动）、`/bin/boa`（vendor，未改动）
- kit：`/Users/xuan/SEC/yixuan_skills/vul/kit/scripts/repro-verify.sh`
