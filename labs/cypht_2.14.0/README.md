# cypht 2.14.0 —— 复现镜像 + CVE-2026-157894 复现交付

本目录是交付根目录。包含一个基于官方 **Cypht v2.14.0** 源码的最小可复现环境（`role=repro`：
php:8.3-cli + 真实 Cypht 源码树 + 一个把 Cypht 的 `Hm_IMAP` / `Hm_SMTP` 连接逻辑暴露成 HTTP API 的
薄包装）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-157894`（CWE-295，CVSS 3.1 **7.4 HIGH**）：Cypht < 2.15.0 的 `Hm_IMAP`、`Hm_SMTP`（以及
  `Hm_Discover_Services`）在建立 TLS 连接时把 stream context 的 `verify_peer` / `verify_peer_name`
  硬编码为 **false**（`modules/imap/hm-imap.php:105-106, 229-234`；`modules/smtp/hm-smtp.php` 的
  `connect()`；`modules/dynamic_login/hm-discover-service.php:158-163`）。处于 Cypht 与邮件服务器
  之间的攻击者可以出示**任意证书**（自签名、主机名不匹配）完成 TLS 握手，截获 LOGIN / AUTH 凭据与
  邮件内容。2.15.0 改为 `verify_peer=true` + `verify_peer_name=true`（`hm_tls_stream_context()`），
  STARTTLS 失败即断开、不再继续认证。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-157894.md`
- PoC：`poc/cve-2026-157894.py`
- 证据：`evidence/CVE-2026-157894.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-157894-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 5 / 候选 4 / 已选 1；
  选中候选 `CVE-2026-157893` 本轮未复现，原因见文档与报告 §7）
- 镜像 tar：`*.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157894 | PASS | 291 | evidence/CVE-2026-157894.pcap | poc/cve-2026-157894.py | REPORT-CVE-2026-157894.md | Cypht 2.14.0 的 Hm_IMAP/Hm_SMTP 以 verify_peer=false 连自签名且 CN/SAN=mail.attacker-mitm.invalid 的 MITM 服务器：IMAP STARTTLS 握手成功并明文 LOGIN(victim@example.test/S3cr3tMailP4ss-157894) 被 MITM 记录，隐式 TLS 同样成功，SMTP AUTH 凭据同样泄露，并读出 MITM 提供的邮件正文；对照 PHP 默认校验握手失败、Cypht 2.15.0 握手被拒且凭据未发送 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'cypht:2.14.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `cypht:2.14.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（一键环境）

```bash
docker run -d --name cypht-repro-157894 -P "$IMG"      # -P 每次重新分配宿主端口，必须现查
docker port cypht-repro-157894 8080/tcp                # 取宿主端口
PORT=$(docker port cypht-repro-157894 8080/tcp | head -1 | awk -F: '{print $NF}')
curl --noproxy '*' "http://127.0.0.1:$PORT/health"
```

预期 `GET /health` 返回：

```json
{"status":"ok","service":"cypht-mail-connection-probe","cypht_2_14_0":"2.14.0","cypht_2_15_0":"2.15.0","php":"8.3.38","openssl":"OpenSSL 3.5.10 ...","endpoints":[...]}
```

容器内没有数据库、没有 webmail 登录、**没有任何默认凭据**（探针 API 不需要认证）。

## 镜像构成

- 基础镜像 `php:8.3-cli`（经本机加速器 `docker.1ms.run` 拉取）。进程用户 root。
- `/opt/cypht-2.14.0`：官方 **Cypht v2.14.0** 源码（GitHub tag `v2.14.0`；tarball sha256
  `ae01c2d867e1a59c74fca2f8ee65641219bd41b9a06a7a0b1a8314e311ff7363`，构建时 `sha256sum -c` 校验）。
  **受影响的真实代码**：`modules/imap/hm-imap.php`、`modules/smtp/hm-smtp.php`、
  `modules/dynamic_login/hm-discover-service.php`。
- `/opt/cypht-2.15.0`：官方 **Cypht v2.15.0** 源码（tarball sha256
  `c5dc4dc43ada5b2bd5ace0929410499ede48259a6d95ddebe2b265512a39d704`），仅作**修复版对照**。
- `/opt/app/router.php`：HTTP 薄包装（`php -S 0.0.0.0:8080`）：
  - `GET /health`
  - `POST /probe`：`{"version":"2.14.0|2.15.0","mode":"imap|smtp","host":"...","port":1993,
    "tls":false,"username":"...","password":"...","fetch":true}` → 加载对应版本的 Cypht
    `lib/framework.php`，用 **`Hm_IMAP::connect()` / `Hm_SMTP::connect()`** 真实连接邮件服务器；
    IMAP 成功后会继续 `select_mailbox('INBOX')` 并 `start_message_stream(1,0)` 读正文。返回
    `connect_result` / `state` / `debug` / `php_warnings`。
  - `POST /control`：`{"host":"...","port":...}` → 原生 PHP `stream_socket_client('tls://...')`
    （默认 context，`verify_peer=true`），作为"PHP 默认会拒绝自签名证书"的对照。

## 一键验证（动态复现）

```bash
# 宿主机 1993 / 1465 端口需要空闲（PoC 会在宿主机起 mock IMAP / SMTP 服务器，
# 用自签名、CN/SAN=mail.attacker-mitm.invalid 的证书；容器经 docker0 网关 172.17.0.1 连它）
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-157894.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-157894 \
    --capture-filter "tcp port 1993 or tcp port 1465 or tcp port $PORT" \
    --project . --update-manifest --force
# 末行应为  REPRO_VERIFY: PASS
```

或手工跑（不抓包）：

```bash
python3 poc/cve-2026-157894.py --target "http://127.0.0.1:$PORT" --mitm-host 172.17.0.1 --json
```

期望输出 7 个 `[PASS]` 断言（C0 对照、T1/T1b/T2/T3 触发、C1/C2 修复版对照）与末行
`REPRO_VERDICT: PASS ...`。

## 已知现象与非直觉的坑

- **PoC 跑一次约 30 秒**：容器 → 宿主机网关的 mock 服务器之间偶发 TCP 重传（每次 SMTP 会话约 15 秒），
  属慢但正确，不是卡死。`repro-verify.sh` 默认 `--timeout 60`，够用。
- **需要 `--mitm-host 172.17.0.1`**：mock 服务器在宿主机上、Cypht 在容器里；容器视角的宿主机是 docker0
  网关。若 docker 用了自定义网络，请换成容器里 `ip route` 的默认网关地址（`docker network inspect
  bridge --format '{{(index .IPAM.Config 0).Gateway}}'`）。
- **宿主机 1993/1465 端口必须空闲**：被别的抓包/服务占用时 PoC 会在启动 mock 服务器时报错退出。
- **宿主机多个 agent 并发抓包时**，曾经出现过一次 dumpcap 只抓到前 15 秒（PCAP 截断）；重跑即可拿到完整
  30 秒 / 291 帧的 PCAP。判 PASS 只要求 PCAP 能验证且含 nonce，但本交付的 PCAP 是完整的（覆盖 6 次 TLS
  握手）。
- **`/probe` 的 `debug` 字段**是 Cypht `show_debug(false, true, true)` 的输出：可能是 list 也可能是带
  `CAPS` 键的关联数组（不是固定 JSON 形状）。
- **mock 服务器强制 TLSv1.2**（`maximum_version=TLSv1_2`），这样证书在 PCAP 里是**明文可见**的
  （`mail.attacker-mitm.invalid`）；TLS1.3 会把证书加密，抓包里就看不到了。
- **凭据与邮件正文本体在 TLS 密文里**：PCAP 能看到的是握手/证书/alert；"MITM 看到凭据"由 PoC 内
  mock 服务器的记录输出证明。nonce 绑定来自明文的 HTTP 头 `X-Repro-Nonce`。

## 这个环境不展示什么（边界）

- 不是可用的完整 Cypht webmail：没有 composer vendor 依赖（`vendor/autoload.php` 是空 stub）、没有
  数据库/会话/web 登录页；**邮件正文的 MIME 解析不可用**（本复现只做原始流读取）。
- 复现调用的是 `Hm_IMAP::connect()` / `Hm_SMTP::connect()`（真实类、真实逻辑），不是 Cypht web 请求
  处理链里的 `Hm_IMAP_List::service_connect()`；因此 2.15.0 新增的 SSRF 主机白名单
  （`hm_mailbox_server_is_allowed()`）在本复现里**没参与**，C1/C2 的拦截只归因于 TLS 校验。
- `Hm_Discover_Services`（dynamic_login）路径只做了静态确认（源码 diff），没动态触发。
- 只用了自签名 + 主机名不匹配证书这一种 MITM 证书；未测其它变体。
- 扩展候选 `CVE-2026-157893`（同批修复的 add-server SSRF）本轮未复现，边界见报告 §7 与候选文档。

## 安全声明

- 本镜像只用于**漏洞复现/教学**：`/probe` 会让服务端去连你指定的任意 host:port 并发送你给的用户名
  密码（没有认证）。**严禁暴露到公网或不可信网络**；用完即 `docker rm -f cypht-repro-157894`。
- 镜像里没有任何真实凭据；PoC 里的 `victim@example.test` / `S3cr3tMailP4ss-157894` 是虚构测试数据。
- 无需 `--privileged` / `--cap-add` / `--device` / `--network host`；默认 `-P` 会把端口发布到宿主所有
  接口，建议加 `-p 127.0.0.1::8080` 只绑本地。
