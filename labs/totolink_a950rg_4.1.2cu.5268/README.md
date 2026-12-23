# TOTOLINK A950RG V4.1.2cu.5268_B20221104 —— 完整固件镜像 + CVE-2026-156347 复现交付

本目录是交付根目录。包含一个原厂 rootfs 的固件拟真镜像（`role=firmware`，rootfs-userspace / qemu-user）
和 CVE-2026-156347（`/bin/cloudupdate_check` 更新响应命令注入）的复现三件套（PoC / PCAP / 报告）。

- 交付契约：`MANIFEST.json`（镜像 digest、固件溯源、checks/verification、tar_sha256/tar_bytes、CVE 条目）
- 固件镜像说明：`FIRMWARE.md`（来源、rootfs 改动集、仿真方式、已知偏差、凭据、验证方式）
- 漏洞报告：`REPORT-CVE-2026-156347.md`
- PoC：`poc/cve-2026-156347.py`
- 证据：`evidence/CVE-2026-156347.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 交付 tar：`a950rg_full-412cu5268.tar`（文件名前缀按插件镜像前缀约定）（sha256 / 字节数见 `MANIFEST.json`）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156347 | PASS | 199 | evidence/CVE-2026-156347.pcap | poc/cve-2026-156347.py | REPORT-CVE-2026-156347.md | forged update-server response (magicid="...;echo <nonce>>/web_cste/pwn-<nonce>...") was fetched by the vendor /bin/cloudupdate_check (started via setting/CloudSrvVersionCheck) and the injected shell command ran: GET /pwn-<nonce>.txt -> 200 with the nonce; benign control response yielded 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['images'][0];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar   # 交付目录里唯一的 tar
docker image inspect --format '{{.Id}}' a950rg_full:4.1.2cu.5268   # 应等于 MANIFEST 的 digest
```

## 启动与访问

```bash
docker run -dP --name a950rg-fw a950rg_full:4.1.2cu.5268
sleep 6
docker port a950rg-fw 80/tcp        # -P 每次重新分配宿主端口，务必现查
PORT=$(docker port a950rg-fw 80/tcp | head -1 | sed 's/.*://')
```

启动后 `docker logs a950rg-fw` 应看到：

```
==== TOTOLINK A950RG V4.1.2cu.5268 boot ... ====
flash: /dev/mtdblock0 <- /emu/mtdblock0.bin (8388608 bytes)
hosts:
  ... 172.17.0.1 update.carystudio.com
starting: /bin/cs_broker -c /etc/mosquitto.conf &  (via qemu-mipsel-static)
starting: /bin/cste_sub -h 127.0.0.1 -t totolink/router/# &  (via qemu-mipsel-static)
starting: /bin/lighttpd -D -f /lighttp/lighttpd.conf -m /lighttp/lib/  (via qemu-mipsel-static)
... (log.c.97) server started
```

一键验证：

```bash
curl --noproxy '*' -sS -o /dev/null -w 'GET /index.htm -> %{http_code}\n' "http://127.0.0.1:$PORT/index.htm"
curl --noproxy '*' -sS -X POST "http://127.0.0.1:$PORT/cgi-bin/cstecgi.cgi" \
     -H 'Content-Type: application/json' --data '{"topicurl":"setting/getLanguageCfg"}' | head -5
# 无 token 调用 CloudSrvVersionCheck 应被拒（对照）：
curl --noproxy '*' -sS -X POST "http://127.0.0.1:$PORT/cgi-bin/cstecgi.cgi" \
     -H 'Content-Type: application/json' --data '{"topicurl":"setting/CloudSrvVersionCheck"}'
```

## 复现 CVE-2026-156347

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
docker rm -f a950rg-fw 2>/dev/null; docker run -d -P --name a950rg-fw a950rg_full:4.1.2cu.5268
sleep 6
PORT=$(docker port a950rg-fw 80/tcp | head -1 | sed 's/.*://')
IP=$(docker inspect --format '{{.NetworkSettings.IPAddress}}' a950rg-fw)
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156347.py \
     --target "http://127.0.0.1:$PORT" --cve CVE-2026-156347 --project . \
     --capture-filter "host $IP" --iface any --force --update-manifest
```

PoC 自带 mock 更新服务器（宿主 `172.17.0.1:80`，容器 `/etc/hosts` 把 `update.carystudio.com` 指向它）：
先做良性对照（`magicid=lab-marker`，`GET /pwn-<nonce>.txt` → 404），再返回注入 `magicid`
（`;echo <nonce> > /web_cste/pwn-<nonce>.txt;#`）触发，最后从固件自己的 lighttpd 取回标记（200，正文
= nonce）。完整说明见 `REPORT-CVE-2026-156347.md`。

## 安全声明

- 镜像运行原厂固件二进制（不可信代码）；仅用于受控实验环境，**严禁暴露到公网或不可信网络**。
- 默认口令弱（`admin`/`admin`）；容器只应在本机回环上验证。
- 容器内不需要任何特权能力，未挂载宿主目录/凭据，未注册宿主 binfmt。

## 未完成 / 边界

- 同一固件的第二个 CVE（CVE-2026-156338，`/lib/cste_modules/firewall.so setPortForwardRules` 的
  Comment 栈溢出）未完成复现，**没有**登记为 PASS/FAIL，也无对应三件套。已做的尝试（未成功）：
  用默认凭据登录取 token 后 `POST setting/setPortForwardRules`（含 `comment="hello"` 的对照请求与
  `comment=76*"A"+"BBBB"` 的溢出请求）在本容器里都约 80 秒后才返回 `web_timeout`（该 handler 在
  仿真环境里耗时长），且两次请求后 `cste_sub` 仍存活（后续 `getLanguageCfg` 正常返回），
  未观察到崩溃或返回地址被改写；需要进一步逆向 handler 的提前返回条件/所需字段或改用
  直接调用 `firewall.so:setPortForwardRules` 的组件级 harness 才能继续，本次时间窗内未完成。
- 本轮同时给了两个种子 CVE，未做 NVD/CVE.org 关键词扩张（不满足「单种子」扩张条件）。
- 其它固件仿真限制见 `FIRMWARE.md`「已知偏差与无法仿真部分」。
