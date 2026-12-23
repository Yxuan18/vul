# VULN-errorcodemsg-nullderef —— DrayTek Vigor2960 1.5.1.7 `error_code_get_message` 在 `/tmp/cgi_error_msg` 缺失时 `fclose(NULL)` 触发 SIGSEGV（level-1 会话可打，复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229，`/etc/version` = `Vigor2960 / 1.5.1.7_Beta / 1.0`），本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的 `action=error_code_get_message`（handler vaddr 0x29410）。读完 `config` / `section_name` 后走会话门 0x29484（`bl 0x1e0d4`；`subs r3, r0, #0; bgt`，即 **level > 0**），然后对固定路径 `/tmp/cgi_error_msg` 调 `fopen`（0x294a4/0x294a8），未判空就在 0x294f4 调 `fclose`（0xa428）
- 触发机理：文件不存在时 `fopen` 返回 NULL，glibc 在 `fclose` 里解引用空指针 → CGI 子进程 SIGSEGV（lighttpd 继续服务）。文件存在时 handler 返回 label 的 JSON 并 `remove` 掉文件（0x29510），所以紧接着的第二次相同请求就会走 NULL 路径
- 可观察现象（对照 → 触发）：
  - 对照（文件存在）：HTTP 200，106 字节 JSON `{"response": {"data": [{"label": "w5-err-msg\n"}], ...}}`，文件被删，SIGSEGV 计数 4 → 4 不变
  - 触发（文件已缺失）：HTTP 200 **空正文**，lighttpd 日志 `uncaught target signal 11` 计数 4 → 5
  - 触发重复：再次 +1（5 → 6），每次请求都崩一次 CGI 子进程
  - 上下文（无 Cookie 同请求）：HTTP 200 `status: -10`，计数不变（门在 fopen 之前拒绝）
- 证据（本目录）：
  - `evidence/VULN-errorcodemsg-nullderef.pcap` —— 106 帧真实 dumpcap 抓包（sha256 `70927baa11bb905f50a280a8e4e4cbdc9245fc54c96cebaac04163a1492e91b5`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-errorcodemsg-nullderef.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`（耗时 5s，nonce `RV-5e2bff28b063efcccaf30905`）

## 2. 前置条件与边界

- 需要**已认证的 level-1（`user` 组）会话**：handler 的门是 level > 0，level-1 即可
- 出厂快照没有低权限账号，实验由 PoC 通过 `docker exec` 幂等追加测试账号 `w5user`（uid 705，主组 `user`(502)，口令哈希固化在 PoC 内）到 `/fw/etc/persistence/data/passwd`；并把每 IP 登录失败计数 `/fw/tmp/login_ip` 重置为 `{}`（`fail_times` 出厂 2，超限后登录要 captcha）
- 瞬时 DoS 仅影响 CGI 子进程（每次请求重起一个），lighttpd 与容器存活；不导致设备重启
- 崩溃判据来自容器内 lighttpd 日志 `/fw/tmp/log/lighttpd/lighttpd.out` 的 `uncaught target signal 11` 行数增量（**用 before/after 增量**，本次起点为 4，非 0）
- 只在 Docker + qemu-user 固件仿真验证，未上真机；未验证 WAN 侧暴露

## 3. 复现环境

- 固件：`Vigor2960_v1.5.1.7.zip` 内 `V2960_1517.all`；UBIFS rootfs 解包到镜像 `/fw`
- 架构：ARM 32-bit EABI4 LSB（glibc 2.7）；容器内 `qemu-arm-static` + `chroot /fw` 跑原厂 lighttpd（mod_cgi 调 `mainfunction.cgi`）
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 draytek-vigor2960:1.5.1.7`；本次验证实例是容器 `vigor2960-rv5`（宿主 18125→容器 80）
- 容器状态：lighttpd 常驻（pid 稳定），测试账号与测试文件只写在容器内 `/fw` 持久化区与 `/tmp`

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done
bash "$KIT/scripts/preflight.sh" --profile repro
VIGOR_CONTAINER=vigor2960-1517 bash "$KIT/scripts/repro-verify.sh" \
     "$PROJ/poc/vuln-errorcodemsg-nullderef.py" --target http://127.0.0.1:18096 \
     --cve VULN-errorcodemsg-nullderef --project "$PROJ" \
     --capture-port 18096 --update-manifest --timeout 180
docker rm -f vigor2960-1517
```

本次生成上述 PCAP 时实际用的容器是 `vigor2960-rv5`、宿主端口 18125（抓包 filter `tcp port 18125`，见 `evidence/MAP.tsv`）；换端口时把 `--target` 与 `--capture-port` 同步改掉即可。

PoC 用法：`REPRO_NONCE=RV-xxx python3 poc/vuln-errorcodemsg-nullderef.py --target http://127.0.0.1:18096`
（`REPRO_NONCE` 由 `repro-verify.sh` 注入，PoC 把它放进每个请求的 `X-Repro-Nonce` 头；容器名用 `--container` 或环境变量 `VIGOR_CONTAINER` 指定，用于 `docker exec` 读日志与准备账号）

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-errorcodemsg-nullderef.pcap`，106 帧，15812 字节，sha256 `70927baa11bb905f50a280a8e4e4cbdc9245fc54c96cebaac04163a1492e91b5`
- 本次运行 nonce：`RV-5e2bff28b063efcccaf30905`（见 `MANIFEST.json`；PCAP 原始字节里可检索到 7 次，证明抓包来自本次 PoC 运行）
- 登记时间（`MANIFEST.json` 的 `verified_at`，finalize 回填）：`2026-12-22T04:13:34Z`
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18125`，started_at=`2026-12-22T04:01:26Z`，stopped_at=`2026-12-22T04:01:33Z`，tag=`rv-VULN-errorcodemsg-nullderef-1797912086-2442501`；MAP.tsv 该行 nonce 列已按 MANIFEST.json 对齐为本次运行 nonce `RV-5e2bff28b063efcccaf30905`
- 逐流摘要（`tshark -r ... -Y 'http.request'`，共 7 个 POST / 7 个 200 响应）：

| 帧 | 请求（POST `/cgi-bin/mainfunction.cgi`） | 响应帧 | 响应 |
|---|---|---|---|
| 6 | `action=get_validation_code` | 12 | 200 |
| 22 | `action=login`（`w5user`/测试口令 base64） | 26 | 200，`user` + `Set-Cookie: SESSION_ID_VIGOR` |
| 36 | `action=check_skip_login`（level-1 会话） | 42 | 200，`1\nw5user` |
| 52 | `action=error_code_get_message&config=x&section_name=y`（文件存在，对照） | 58 | 200，JSON label `w5-err-msg\n` |
| 68 | 同请求（文件已缺，触发） | 72 | 200，**0 字节** |
| 82 | 同请求（触发重复） | 86 | 200，**0 字节** |
| 96 | 同请求，**无** Cookie（上下文） | 102 | 200，`status: -10` |

### 5.2 关键响应 / 日志

- 对照（`/tmp/cgi_error_msg` = `w5-err-msg\n`）：HTTP 200 106 字节 `{"response": {"data": [{"label": "w5-err-msg\n"}],"status": 0,"startRows": 0,"endRow": 1,...}}`；请求后文件已被删除；SIGSEGV 计数 4 → 4
- 触发（文件缺失）：HTTP 200 空正文；容器 lighttpd 日志新增 `qemu: uncaught target signal 11 (Segmentation fault) - core dumped` + `cgi died, pid: ...` / `process died with signal 11`，计数 4 → 5
- 触发重复：计数 5 → 6（每次请求一次 SIGSEGV）
- 上下文（无 Cookie）：HTTP 200 `{"response": {"status": -10,"startRows": 0,"endRow": 0,"totalRows": 0,"data": []}}`，计数 6 → 6（门在 fopen 之前拒绝）
- PoC 每次请求都带 `X-Repro-Nonce: RV-5e2bff28b063efcccaf30905`，该值可在 PCAP 原始字节中检索到

## 6. 对照与判定标准

| 步骤 | 输入（`action=error_code_get_message&config=x&section_name=y`） | 预期 | 实测 |
|---|---|---|---|
| 认证 | `action=login`（w5user） | 返回 `user` + `SESSION_ID_VIGOR` | HTTP 200 `user`，带 Cookie |
| 上下文 | level-1 会话 `check_skip_login` | `1\nw5user` | 200 `1\nw5user` |
| 对照 | 文件存在 + level-1 Cookie | 返回 label，删文件，不崩 | 200 106 B JSON，文件删，SIG 4→4 |
| 触发 | 文件缺失 + level-1 Cookie | 200 空正文 + SIGSEGV 增量 | 200 0 B，SIG 4→5 |
| 触发重复 | 同上 | 再崩一次 | 200 0 B，SIG 5→6 |
| 上下文 | 文件缺失，无 Cookie | 门拒绝，不崩 | 200 `status -10`，SIG 6→6 |

## 7. 没测 / 未成功的部分（如实边界）

- 只在 Docker + qemu-user 固件仿真（`chroot /fw`）验证，未上真机
- 仅验证 `error_code_get_message` 这一个 handler；`/tmp/cgi_error_msg` 的真实生产路径（谁写这个文件）未追
- 只观察到 CGI 子进程被 SIGSEGV 杀掉、lighttpd 存活；未测更大规模请求下的设备影响
- 低权限账号为实验预置（出厂快照无 user 组账号），非默认可达
- 本报告引用的 hunt 阶段证据（无 PCAP）在 `../draytek_vigor2960_1.5.1.7_hunt11/hunt/findings/VULN-errorcodemsg-nullderef.md`，与本复现交付互相独立

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` `error_code_get_message` 0x29410（门 0x29484、字面量 `/tmp/cgi_error_msg` 0x294a4、`fopen` 0x294a8、`mov r0, r6` 0x294f0、`fclose` 0x294f4/0xa428、`remove` 0x29510）；会话门 0x1e0d4
- CWE-476: NULL Pointer Dereference
