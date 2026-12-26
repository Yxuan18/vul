# D-Link DIR-1260 4.5.2 —— 完整固件拟真镜像 + CVE-2026-159295 / 159294 / 156215 复现交付

本目录是交付根目录。包含一个原厂 rootfs 的固件拟真镜像（`role=firmware`，rootfs-userspace /
qemu-user）和 3 条漏洞的复现三件套（PoC / PCAP / 报告）。

- 交付契约：`MANIFEST.json`（镜像 digest、固件溯源、emulation、checks/verification、
  tar_sha256/tar_bytes、slimming 瘦身审计、CVE 条目）
- 固件镜像说明：`FIRMWARE.md`（来源、rootfs 改动集、仿真方式与已知偏差、验证方式）
- 种子漏洞报告：`REPORT-CVE-2026-159295.md`（anweb `/cpe` 鉴权绕过，PASS）
- 扩展候选 1：`REPORT-CVE-2026-159294.md`（SafeDNS `/blocked.cgi` 反射型 XSS，PASS）
- 扩展候选 2：`REPORT-CVE-2026-156215.md`（anweb `/websocket` sysutils 命令注入，UNVERIFIED）
- PoC：`poc/cve-2026-159295.py`、`poc/cve-2026-159294.py`、`poc/cve-2026-156215.py`
- 证据：`evidence/CVE-2026-159295.pcap`、`evidence/CVE-2026-159294.pcap`、
  `evidence/CVE-2026-156215.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-159295-nvd-candidates.md`（NVD/CVE.org 扩展检索候选与复现结果）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159295 | PASS | 144 | evidence/CVE-2026-159295.pcap | poc/cve-2026-159295.py | REPORT-CVE-2026-159295.md | D-Link DIR-1260 /cpe auth bypass: wrong-password Login rejected 10001 and unauth SetParameterValues rejected 10003 (controls); passwordless Login(root) issued root AccessToken, token SetParameterValues(Device.DeviceInfo.DeviceName=poc_cve_2026_159295_RV-e45ea5f9599195a0c94fe6af) readback matched, and unauthenticated GetConfig returned protected configuration (2420B, ModelName DIR-1260); nonce=RV-e45ea5f9599195a0c94fe6af |
| CVE-2026-159294 | PASS | 30 | evidence/CVE-2026-159294.pcap | poc/cve-2026-159294.py | REPORT-CVE-2026-159294.md | vendor /srv/anweb/blocked.cgi reflects redirecturl unescaped into a JS string: response line "var loc = getLocation('http://attacker.test/');XSSMARK_RV_46de06549d60b6b37ffd2f8e(location.href);//')" (marker XSSMARK_RV_46de06549d60b6b37ffd2f8e executed as JS statement after getLocation('...')); benign control value stays inside the string; nonce=RV-46de06549d60b6b37ffd2f8e |
| CVE-2026-156215 | UNVERIFIED | 45 | evidence/CVE-2026-156215.pcap | poc/cve-2026-156215.py | REPORT-CVE-2026-156215.md | validation gap confirmed on vendor anweb: sysutils ping -c ';echo PWN_RV_97308cba808d14591' -> incorrect_params (control), traceroute -s / ping -I accepted by the handler (replies sysutils:{"method":"traceroute","result":{"end":true}} / sysutils:{"method":"ping","result":{"end":true}}) but the injected command produced no output: popen('/bin/sh -c ...') cannot exec the MIPS32 /bin/sh under qemu-user (nested execve ENOEXEC), so command execution could not be observed; nonce=RV-97308cba808d14591c3661b9 |

总计 3 条：PASS=2 FAIL=0 UNVERIFIED=1
<!-- STATUS:END -->

## 镜像瘦身审计（slimming）

- profile：`firmware-lossless`，`rootfs_unchanged: true`（原厂 rootfs 一字节未改，只瘦承载层）
- before_bytes：69,924,925 → after_bytes：54,866,447
- methods：`scratch-carrier`（`FROM scratch`，只带原厂 rootfs + `/emu/*` + entrypoint）、
  `drop-build-leftovers`（去掉构建期固件 `.bin` 与解包脚本）

## 导入镜像

镜像 tar **不在交付目录内**；它在外部 tar 目录 `/home/wsl/chat/docker_tar/`
（校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，用 sha256 自发现）：

```bash
cd /home/wsl/chat/dlink_dir-1260_4.5.2
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['images'][0];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"
# 在外部 tar 目录按 sha256 找到 tar 并校验
sha256sum /home/wsl/chat/docker_tar/*.tar | grep "<tar_sha256>"

docker load -i /home/wsl/chat/docker_tar/<按 sha256 找到的 tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'dir1260_full:4.5.2$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 digest（sha256:71c67ef8...）
```

## 启动与访问

```bash
# 80/tcp = 原厂 anweb（wizard/管理页、/cpe JSON-RPC）
# 8080/tcp = harness（把原厂 /srv/anweb/blocked.cgi 的 SafeDNS 拦截页暴露出来）
docker run -d --name dir1260 -p 127.0.0.1:18260:80 -p 127.0.0.1:18264:8080 "$IMG"
sleep 6
docker port dir1260         # ← 若用 -P：每次端口随机重新分配，必须现查
```

- 一键验证（应看到）：
  ```bash
  curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18260/wizard/index-wizard.html   # 200
  curl --noproxy '*' -s -X POST -H 'Content-Type: application/json' \
       --data-binary '{"jsonrpc":"2.0","id":1,"method":"GetConfig","params":{"ParameterNames":["Device.DeviceInfo."],"IgnoreAccessError":true}}' \
       http://127.0.0.1:18260/cpe | head -20                        # 返回含 "ModelName": "DIR-1260" 的配置 JSON
  curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' \
       "http://127.0.0.1:18264/cgi-bin/blocked.cgi?redirecturl=/portal/index.html"   # 403（SafeDNS 拦截页）
  ```
- 漏洞复现：
  ```bash
  REPRO_NONCE=manual1 python3 poc/cve-2026-159295.py --target 127.0.0.1 --port 18260   # PASS
  REPRO_NONCE=manual1 python3 poc/cve-2026-159294.py --target 127.0.0.1 --port 18264   # PASS
  REPRO_NONCE=manual1 python3 poc/cve-2026-156215.py --target 127.0.0.1 --port 18260   # UNVERIFIED（见报告）
  ```
- 结构化验证（抓包 + nonce 绑定 + 回写；`$KIT` = 插件 kit 目录）：
  ```bash
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159295.py --target http://127.0.0.1:18260 \
       --cve CVE-2026-159295 --capture-port 18260 --iface lo --update-manifest --force --project .
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159294.py --target http://127.0.0.1:18264 \
       --cve CVE-2026-159294 --capture-port 18264 --iface lo --update-manifest --force --project .
  ```
  宿主是 WSL，`dumpcap -i any` 抓不到 loopback 流量，所以用 `--iface lo`。PoC 末尾有 2 秒等待，
  让 dumpcap 在停止抓包前收齐回环包（否则偶尔 0 帧）。

## 默认凭据

- 原厂 `/etc/shadow` 里所有账户都是 `*`（无口令哈希）；出厂 datamodel 没有设置 Web 管理口令，
  原厂 Web UI 的 `POST /login?` 正常登录流程本镜像**未验证**。
- 本镜像的 80/tcp 是原厂 anweb；`/cpe` 的 `Login` 分支接受 `{"Login":"root"}`（Password 字段缺省）
  并签发 root 级 `AccessToken` —— 这正是 CVE-2026-159295，**不是**本镜像预置的凭据。
- harness（8080/tcp）无认证。
- 没有任何可用环境变量覆盖凭据/配置（镜像不读 env 配置）。

## 已知现象（不是坏了）

- **qemu-user 不是整机仿真**：无内核/无 MTD/无无线；原厂 `/sbin/init`、`d_init` 不执行，
  只启动 `/usr/sbin/deuteron`（DMSD）和 `/usr/sbin/anweb` 两个原厂服务；其余服务
  （tr069/dnsmasq/dropbear/防火墙/wifi 等）都没跑。容器约 3–6 秒后服务才就绪。
- **`GET /blocked.cgi` 在 anweb 80 端口返回 500**（`CGI program "/srv/anweb/blocked.cgi" failed`）：
  qemu-user 不能嵌套 execve MIPS32 CGI。所以 SafeDNS 拦截页改由 harness 8080 端口暴露
  （`/emu/harness/cgi-bin/blocked.cgi` 调原厂 `/srv/anweb/blocked.cgi`，页面字节来自原厂二进制），
  并合成一份最小 `/tmp/safedns_config`（SafeDNS 启用前置文件）。
- **anweb `/websocket` 的 sysutils ping/traceroute 没有命令输出**：`popen("/bin/sh -c ...")`
  在 qemu-user 下同样无法 exec MIPS `/bin/sh`（ENOEXEC）；参数校验缺口可以观察到
  （`-c` 被拒 `incorrect_params`，`-s`/`-I` 被接受），但命令执行无法确认 → 该 CVE 判 UNVERIFIED。
- 容器内 `/tmp` 走 overlay（真机是 ramfs），entrypoint 每次启动会 `rm -rf /tmp/var` 重建，
  避免残留 pid/flock 导致 deuteron 报 "Another process is already running" 退出。
- 故意不创建 `/tmp/localtime`（0 字节 TZif 会让 deuteron 子进程 GLib 断言崩溃），时区显示与真机不同。
- `/etc/deuteron/dm.bin` 是原厂出厂配置（`CountryCode: RU`、`Language: rus`、`DeviceName: ""`），
  写入的设备参数只在本次容器层内（重建容器即回出厂状态）。
- 只有 JVM 无关的纯静态站点：`/`（303 重定向到 `/wizard/index-wizard.html`）、`/cpe` 正常工作；
  管理后台的其他页面依赖未启动的服务时可能报错。

## 边界（这个环境不展示什么）

- **未在真实设备上测试**；只在原厂固件 4.5.2 的 qemu-user rootfs-userspace 仿真里复现。
- 版本范围：4.5.2 是 CVE 描述 “up to 4.5.2” 的上限；4.0.1 只解包确认存在同文件/端点，未跑 PoC；
  其它中间版本未测。
- 原厂 Web UI 的登录/后台会话流程、TLS 443 上的同等请求、intercept（81/4445）、SafeDNS
  intercept（5353/5454）端口、tr069/WAN 侧行为都**没有**验证。
- `/blocked.cgi` XSS 的 HTTP 路径来自 harness（见上），不是 anweb 自带 CGI 处理；XSS 只验证到
  「响应把 `redirecturl` 未转义地拼进 `getLocation('...')`」，没有在真实浏览器 DOM 里执行 JS，
  也没有验证 `device-session-id` Cookie 的 HttpOnly 属性。
- `/websocket` sysutils 命令注入只确认了参数校验集缺口，**未**确认命令执行（仿真限制）。
- 三条 CVE 的结论都不应外推到其它固件版本或真实设备；详见各自报告的「没测 / 未成功的部分」。

## 安全声明

- **默认部署的 Web 管理接口（80）与 harness（8080）都无认证/无口令保护**，且 `/cpe` 本身就存在
  鉴权绕过（CVE-2026-159295）。**严禁把本镜像/容器暴露到公网或任何不可信网络**。
- `docker run -P` 会把 EXPOSE 的端口（80/443/81/8080）发布到宿主**所有接口**（0.0.0.0）；
  本地验证请显式 `-p 127.0.0.1:<port>:<port>`，或者仅在隔离实验网络中使用。
- 容器内进程以 root 运行；运行的是原厂不可信二进制（qemu 用户态）。不要给它挂宿主目录/凭据、
  不要加 `--privileged`/`--cap-add`/`--device`/`--network host`。
- 实验结束后 `docker rm -f <容器名>` 清理。

## 归档与复核

交付前已运行 `clean-delivery.sh`：构建材料（`docker/`、`work/`、`tools/`、`fw/`、`venv` 等）
归档在兄弟目录 `dlink_dir-1260_4.5.2_build/`（不删除），本目录只保留交付物：
`poc/`、`evidence/`、`docs/`、顶层 `*.md`、`MANIFEST.json`。
