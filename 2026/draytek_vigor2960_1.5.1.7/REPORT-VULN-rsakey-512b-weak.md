# VULN-rsakey-512b-weak —— DrayTek Vigor2960 1.5.1.7 未认证 `get_RSA_Key` 生成 512-bit RSA 密钥对、私钥留在 `/tmp/rsa` 且全局可读（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：DrayTek Vigor2960，固件 1.5.1.7（revision 8229，`/etc/version` = `Vigor2960 / 1.5.1.7_Beta / 1.0 / 2026-09-01 20:42:20`，来自 `V2960_1517.all`）；本地仿真镜像 `draytek-vigor2960:1.5.1.7`，镜像 digest `sha256:51d67688c797f6f52c7ec9f2330d9426c5dc80d5236f91e5e725e1699b0925c9`
- 漏洞组件：`/www/cgi-bin/mainfunction.cgi` 的 `action=get_RSA_Key`（handler vaddr 0x189dc）→ 密钥生成器 0x16f00：`system("mkdir -p /tmp/rsa")`、`system("openssl genrsa -out %s %d", tmpname, 0x200)`（**512-bit**）、`popen("openssl rsa -in %s -noout -modulus")`、把私钥重命名成 `/tmp/rsa/private_key_<模数前 30 个 hex>`，handler 再 `sed -n '10p'` 把 `Modulus=<128 hex>` 作为 HTTP 响应返回
- 可观察现象（**无需认证**）：
  - 触发：不带任何 Cookie，POST `action=get_RSA_Key` → HTTP 200，136 字节 `Modulus=<128 hex>`（128 个 hex = **512-bit 模数**）
  - 触发 2：再发一次 → **模数不同**（每次调用生成新密钥对）
  - 上下文：`action=check_skip_login` 不带会话 → HTTP 200 `-10`（说明其他 action 要登录，而 `get_RSA_Key` 确实无需认证）
  - 容器侧：`/tmp/rsa/private_key_<模数前 30 hex>` 存在、**权限 644**（全局可读）；host `openssl rsa -noout -text` 显示 `Private-Key: (512 bit, 2 primes)`，`-modulus` 行与 HTTP 响应的模数一致
- 证据（本目录）：
  - `evidence/VULN-rsakey-512b-weak.pcap` —— 48 帧真实 dumpcap 抓包（sha256 `e11fb497ec3574f8a4f52f8de9ce84cdaab29390ea1de4089c96b9af931c839c`，见 `evidence/SHA256SUMS`）
  - `poc/vuln-rsakey-512b-weak.py` —— 独立可跑 PoC，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
  - `repro-verify.sh` 结论：`REPRO_VERIFY: PASS`

## 2. 前置条件与边界

- **无需认证**：触发请求与 `check_skip_login` 对照都不带 Cookie。它保护的是「登录凭据的传输」——Web 登录页（`www/mobile/login.html`、`www/sslvpn/index.htm`）拿这个模数当 RSA 公钥加密 base64 的用户名/口令，所以 512-bit 模数就是口令传输保护的全部强度（CWE-326 / CWE-522）
- 判据分两层：
  - HTTP 层（PoC 自己即可判定）：`Modulus=<128 hex>`、第二次调用模数不同、`check_skip_login` 返回 `-10`
  - 容器层（需要 `docker exec` + 宿主 `openssl`）：私钥文件存在、权限 644、`Private-Key: (512 bit, 2 primes)`、私钥模数 == HTTP 响应
  - 容器层两个检查在拿不到 `docker exec` 时会被跳过（PoC 打印 `[INFO]`），此时只剩 HTTP 层判据
- 本次**没有**分解 512-bit 模数（这是公开事实：RSA-512 自 1999 年起可分解），也**没有**走完整的登录流程去做密文解密（hunt 阶段同样未做，以避免错误口令触发验证码状态变化）
- 没有重跑 hunt 阶段那条「用 doCfgExport 路径穿越把私钥读出来」的组合链（属另一个 ID 的证据链，本次只验证私钥在容器里确实 644 可读）
- 每次 `get_RSA_Key` 都会在容器 `/tmp/rsa` 留下一个新私钥文件（handler 自身行为，本次未清理）
- 明确规定不覆盖：真机；HTTPS/证书分支；`keyPath` 登录解密路径（0x2ba84）的端到端；ROM 里是否还有别的密钥生成入口

## 3. 复现环境

- 固件：`Vigor2960_v1.5.1.7.zip`（sha256 `996316fa351d41c31ab68de364e5bf88c3f332e5873adf5bf9d5a8fa44cad185`）内 `V2960_1517.all`（sha256 `3367ec205f75bc0e02182f45d87484f0192f8951cb52866861820208d203584c`）；UBIFS rootfs 解包到镜像 `/fw`
- 架构：ARM 32-bit EABI4 LSB（glibc 2.7），容器内 `qemu-arm-static` + `chroot /fw` 跑 vendor lighttpd（mod_cgi 调 `mainfunction.cgi`）
- 启动：`docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 <镜像 1.5.1.7>`；本次验证实例容器名 `vigor2960-rv2`、宿主端口 18122，验证完 `docker rm -f`
- 容器内 `openssl` 为 3.5.10（`openssl genrsa 512` 仍可用）；宿主 `openssl` 为 3.6.4，用于对落盘私钥做 `-text` / `-modulus` 校验
- 与真实设备的差异：qemu-user 仿真（`openssl genrsa` 在仿真里耗时略长，但同一请求内完成）

## 4. 复现步骤（可重跑）

```bash
KIT=/home/kali/ai/vul/kit
PROJ=/home/kali/ai/draytek_vigor2960_1.5.1.7
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.5.1.7$' | head -1)
docker rm -f vigor2960-1517 2>/dev/null
docker run -d --name vigor2960-1517 -p 127.0.0.1:18096:80 "$IMG"
until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      http://127.0.0.1:18096/mobile/index.html | grep -q 200; do sleep 1; done
bash "$KIT/scripts/repro-verify.sh" "$PROJ/poc/vuln-rsakey-512b-weak.py" \
     --target http://127.0.0.1:18096 --cve VULN-rsakey-512b-weak \
     --project "$PROJ" --capture-port 18096 --update-manifest
docker rm -f vigor2960-1517
```

本次实际用的是 `VIGOR_CONTAINER=vigor2960-rv2`、`--target http://127.0.0.1:18122`、`--capture-port 18122`（抓包 filter `tcp port 18122`，见 `evidence/MAP.tsv`）；换端口时把 `--target`、`--capture-port` 与 `VIGOR_CONTAINER` 同步改掉即可。

PoC 用法：`REPRO_NONCE=RV-xxx VIGOR_CONTAINER=vigor2960-1517 python3 poc/vuln-rsakey-512b-weak.py --target http://127.0.0.1:18096`（`REPRO_NONCE` 由 `repro-verify.sh` 注入，PoC 把它放进每个请求的 `X-Repro-Nonce` 头）。

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-rsakey-512b-weak.pcap`，48 帧，7176 字节，sha256 `e11fb497ec3574f8a4f52f8de9ce84cdaab29390ea1de4089c96b9af931c839c`
- 本次运行 nonce：`RV-f39a113910f9e7286d93f4a5`（见 `MANIFEST.json`；`grep -ac` 该串在 PCAP 原始字节中出现 3 次，与 3 个请求的 `X-Repro-Nonce` 头一一对应，证明抓包来自本次 PoC 运行）
- 抓包溯源（`evidence/MAP.tsv`）：iface=`any`，filter=`tcp port 18122`，started_at=`2026-12-22T04:08:10Z`，stopped_at=`2026-12-22T04:08:15Z`，tag=`rv-VULN-rsakey-512b-weak-1797912490-2498972`；MAP.tsv 该行 nonce 列已按 MANIFEST.json 对齐为本次运行 nonce `RV-f39a113910f9e7286d93f4a5`
- `MANIFEST.json` verified_at：`2026-12-22T04:08:16Z`
- 复核：`capinfos evidence/VULN-rsakey-512b-weak.pcap`；`grep -a 'RV-f39a113910f9e7286d93f4a5' evidence/VULN-rsakey-512b-weak.pcap`
- 逐流摘要（`tshark -r ... -Y 'http'`，3 个 POST，3 个响应全为 200，**三个请求都不带 Cookie**）：

| 请求帧（流） | 请求（`POST /cgi-bin/mainfunction.cgi`，无 Cookie） | 响应帧 | 响应 |
|---|---|---|---|
| 6 (0) | `action=get_RSA_Key&rtick=…`（38 B，**触发 1**） | 12 | 200，136 B：`Modulus=D8B944BE0144B07CEC75C0B795DE5DBA786A3C0845096FBE278F5ACD2E2DAE1BAEE0F143…`（128 hex） |
| 22 (1) | `action=get_RSA_Key&rtick=…`（38 B，**触发 2**） | 28 | 200，136 B：`Modulus=D6D7A7AFF800D570140B0B3869C10403D023EF7B7D93D300271E5F…`（与触发 1 **不同**） |
| 38 (2) | `action=check_skip_login&rtick=…`（43 B，**上下文**） | 44 | 200，`-10` |

### 5.2 关键响应 / 容器侧校验

- 触发 1（无 Cookie）：HTTP 200，136 字节 `Modulus=<128 hex>` —— 128 hex = 512 bit；handler 自身不会做位数限制之外的事
- 触发 2（无 Cookie）：HTTP 200，136 字节，模数与触发 1 **不同**（`M1 != M2`）→ 每次调用生成新的 512-bit 密钥对
- 上下文（无 Cookie，`action=check_skip_login`）：HTTP 200，正文 `-10` → 说明其他 action 需要会话；`get_RSA_Key` 是**未认证可达**的
- 容器侧（`docker exec vigor2960-rv2`）：
  - `stat -c '%a' /fw/tmp/rsa/private_key_D8B944BE0144B07CEC75C0B795DE5D` → `644`（**全局可读**）
  - `cat /fw/tmp/rsa/private_key_D8B944BE0144B07CEC75C0B795DE5D` → 645 字节，首行 `-----BEGIN RSA PRIVATE KEY-----`
  - 宿主 `openssl rsa -noout -text` → `Private-Key: (512 bit, 2 primes)`
  - 宿主 `openssl rsa -noout -modulus` → `Modulus=D8B944BE0144B07CEC75C0B795DE5DBA786A3C0845096FBE278F5ACD2E2DAE1B…`，与**未认证** HTTP 响应里的模数相同
- 文件名 `private_key_` + 模数前 30 个 hex：`/fw/tmp/rsa/private_key_D8B944BE0144B07CEC75C0B795DE5D` —— 名字本身由未认证响应披露
- 每次 `get_RSA_Key` 都会新增一个私钥文件（本次验证结束时 `/fw/tmp/rsa` 下有前几轮验证留下的同类文件），未清理

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 触发 1 | 无 Cookie，`action=get_RSA_Key` | 200，`Modulus=<128 hex>`（512 bit） | 200，136 B，128 hex |
| 触发 2 | 无 Cookie，再发一次 | 模数与触发 1 不同 | 200，模数不同 |
| 上下文 | 无 Cookie，`action=check_skip_login` | `-10`（其他 action 需要会话） | 200，`-10` |
| 容器侧 | `stat` / `cat` 落盘私钥 | 644 权限、PEM 私钥 | `644`，645 B PEM |
| 容器侧 | 宿主 `openssl rsa -text` / `-modulus` | 512 bit，模数 == 响应 | `Private-Key: (512 bit, 2 primes)`，模数一致 |

## 7. 没测 / 未成功的部分（如实边界）

- **没有分解 512-bit 模数**（公开事实：RSA-512 自 1999 年起可分解），也**没有**走 `keyPath` 登录解密（0x2ba84）的端到端流程；`openssl rsautl -decrypt` 那一端未动态验证
- 没有重跑「用 doCfgExport 路径穿越读走私钥」的组合链（属另一个 ID 的证据链）；本次只证明私钥在容器内 644 可读、且文件名由未认证响应给出
- 没有验证 `www/mobile/login.html` 的前端 JS 是否真的用这个模数加密口令（hunt 阶段静态看过；本次未在浏览器里跑）
- 没有评估该 action 的资源消耗面（每次调用都会 `openssl genrsa` 并留文件），未做 DoS 测试
- 容器层两个检查依赖 `docker exec` 与宿主 `openssl`；拿不到容器时它们会被跳过（PoC 打印 `[INFO]`），只留 HTTP 层判据
- 只在 Docker + qemu-user 固件仿真（`chroot /fw`，仅 vendor lighttpd + mainfunction.cgi）验证，未上真机
- `evidence/VULN-rsakey-512b-weak.pcap` 里包含本次生成的两个 512-bit 模数（公钥数据）与请求（无 Cookie，无凭据）
- hunt 阶段证据（sealed JSON、无 PCAP）在 `../draytek_vigor2960_1.5.1.7_hunt3/hunt/findings/VULN-rsakey-512b-weak.md`，与本复现交付互相独立

## 8. 参考

- 本固件静态分析：`mainfunction.cgi` handler `get_RSA_Key` vaddr 0x189dc；生成器 0x16f00；`openssl genrsa -out %s 512`（大小字面量 0x200 在 0x17074 / 0x17094，格式 0x17084）；`/tmp/rsa/private_key` 字符串 0x3b3e4；登录 handler 0x2ba84；`openssl rsautl -inkey '%s' -decrypt -in %s` 格式 0x39ae4；`www/mobile/login.html`、`www/sslvpn/index.htm`
- CWE-326: Inadequate Encryption Strength；CWE-522: Insufficiently Protected Credentials
