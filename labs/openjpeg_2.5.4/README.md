# OpenJPEG 2.5.4 OpenJPIP server —— CVE-2026-157917 / CVE-2026-157918 复现环境

OpenJPEG **2.5.4** 的 OpenJPIP 服务端（`opj_server`）两条内存安全漏洞的复现镜像：

| CVE | CVSS | CWE | 漏洞 |
|---|---|---|---|
| CVE-2026-157917 | 8.2 HIGH | CWE-191 | `aux_streaming()` 中 `remlen` 整数下溢，aux TCP 传输把响应缓冲区之后的堆内存发给客户端（堆越界读/泄露） |
| CVE-2026-157918 | 7.5 HIGH | CWE-476 | `recv_ack()` 把 `receive_stream()` 的 NULL 结果传给 `memcmp()`，aux 连接在 ACK 之前 RST 即崩溃 |

镜像里是**未修改的官方 OpenJPEG v2.5.4 源码**用 cmake 编译的 `opj_server`
（`-DBUILD_JPIP=ON -DBUILD_JPIP_SERVER=ON`，Release），按官方 README 的方式跑在
nginx（HTTP 前端，8080）+ FastCGI（`spawn-fcgi -n`，opj_server 是容器 PID1）后面，
带一个可被 OpenJPIP 解析的 JP2 target 文件。

- 每条漏洞的结论见 `REPORT-CVE-2026-157917.md`、`REPORT-CVE-2026-157918.md`
- 机器可读契约见 `MANIFEST.json`
- 镜像 tar 就在本目录顶层（`*.tar`）

> 上游仓库已标记 unmaintained（无修复版本）；本轮是多 CVE 种子，按规则不做扩展复现
> （expand 0 selected (multi-CVE seed)）。

## 1. 导入镜像

```bash
docker load -i *.tar
# 校验 tar：sha256/字节数见 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes
sha256sum *.tar          # 应与 MANIFEST.json 中 tar_sha256 一致
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':2\.5\.4$' | head -1)
echo "$IMG"
```

镜像 digest（可复现锚点）：`sha256:39666013bfe3fa6fe16de68d6d81f66a07059d9aac84aa15fc16d1ce1b4fe845`
（见 `MANIFEST.json` 的 `image.digest`；没有 `.tar.sha256` 伴生文件，校验和以 MANIFEST 为准）。

## 2. 启动

```bash
docker run -d --name opj-repro openjpeg-jpip:2.5.4
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' opj-repro)
echo "$CIP"
```

- 容器内监听：
  - **8080/tcp** —— JPIP over HTTP（nginx → FastCGI `127.0.0.1:9000` → `opj_server`）
  - **60000/tcp** —— JPIP auxiliary TCP transport（`opj_server.c` 里硬编码 `init_JPIPserver(60000, 0)`）
- **请直接访问容器 IP**（`http://$CIP:8080/jpip?...`、`$CIP:60000`）。不要用 `-p 宿主端口:容器端口`
  发布的端口来做 157918 的复现：Docker 的 userland proxy 会把客户端 RST 转成 FIN，服务端
  `recv()` 返回 0 而不是 -1（会 hang 而不是走 NULL 崩溃路径）。直连容器 IP 时行为与 CVE 描述一致。
- 无认证、无默认凭据：任何能连到该端口的人都能发 JPIP 请求。
- 服务端工作目录 `/srv/jpip`，其中 `target.jp2` 是 64x64 灰度 JP2（由官方 OpenJPEG 1.5.2 的
  `image_to_j2k -jpip -TP R` 生成，带 Annex I JPIP `cidx` 索引盒——2.5.4 的 `opj_compress -jpip`
  只写全零占位索引盒，`opj_server` 解析不了）。

## 3. 一键验证

```bash
# 普通 HTTP 请求（能看到 JPIP-cnew 头）
curl --noproxy '*' -sS -i "http://$CIP:8080/jpip?target=target.jp2&cnew=http"
#   -> HTTP/1.1 200 OK ... JPIP-cnew: cid=<hex>,transport=http ... body = 3 字节 EOR

# CVE-2026-157917（每次跑前重置容器：PoC 结尾会把服务打崩，容器 Exited (139)）
docker rm -f opj-repro-157917 2>/dev/null; docker run -d --name opj-repro-157917 openjpeg-jpip:2.5.4; sleep 2
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' opj-repro-157917)
REPRO_NONCE=RV-demo-157917 python3 poc/cve-2026-157917.py --target http://$CIP:8080
#   末行: REPRO_VERDICT: PASS ...

# CVE-2026-157918（同样先重置容器）
docker rm -f opj-repro-157918 2>/dev/null; docker run -d --name opj-repro-157918 openjpeg-jpip:2.5.4; sleep 2
CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' opj-repro-157918)
REPRO_NONCE=RV-demo-157918 python3 poc/cve-2026-157918.py --target http://$CIP:8080
#   末行: REPRO_VERDICT: PASS ...
docker inspect --format '{{.State.Status}} {{.State.ExitCode}}' opj-repro-157918   # 期望: exited 139
```

完整的抓包 + nonce 校验 + MANIFEST 回写流程见两份 REPORT 的第 4 节

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-157917.py \
    --target "http://$CIP:8080" --cve CVE-2026-157917 \
    --capture-filter "host $CIP and tcp" --update-manifest --project .
```

## 4. 已知现象（不是坏了）

- **PoC 会让服务崩溃、容器退出（`Exited (139)`）**：这是预期结果。要重跑就 `docker rm -f` 后重新
  `docker run`。
- 用 `-p` 发布的端口做 157918 复现时会看到服务 hang（单线程空转）而不是崩溃：
  那是 Docker userland proxy 把 RST 变成 FIN 的结果（`receive_stream()` 对 `recv()==0` 没有退出条件，
  `while (remlen > 0)` 死循环）。请直连容器 IP，见 §2。
- 对 aux 端口（60000）做“连接后不发任何数据就关闭”的探活也会让 2.5.4 崩溃
  （`receive_line()` → `fprintf(FCGI_stderr, "Header receive error")` 路径的另一个缺陷）；
  这不在本次两条 CVE 范围内，PoC 里没有这样做。
- 本环境（WSL2 宿主内核）里 AddressSanitizer 不可用：`-fsanitize=address` 构建的 `opj_server`
  一启动就持续输出 `AddressSanitizer:DEADLYSIGNAL`，`setarch -R` 也被容器 seccomp 拒绝。
  镜像因此不含 ASAN 二进制，两条 CVE 的证据都来自无插桩的普通 Release 构建（真实网络可观察行为）。
- nginx 访问日志（`docker logs`）会显示每次 JPIP HTTP 请求（`200 5` 或 `200 13`；响应体里含
  `JPIP-cnew` 头）。容器退出码 139 表示 `opj_server` SIGSEGV。

## 5. 安全声明

- **无认证**，且服务只用于复现：不要把容器暴露到公网或不可信网络；用完 `docker rm -f`。
- 容器不需要特权（无 `--privileged` / `--cap-add` / `--device` / `--network host`）。
- 不要把它当生产 JPIP 服务用（已知堆越界读 + 崩溃）。

## 6. 这个环境不展示什么（边界）

- 没有官方修复版（上游 unmaintained），所以没有“修复版对照组”；报告里给了代码层修复思路。
- 没有 ASAN/gdb 报告（环境不支持），证据是网络可观察行为（堆越界回传字节数、容器退出码 139、
  端口拒绝连接）与源码/反汇编路径对应。
- 没有构造 RCE；157917 的泄露只统计了字节数/非零数/前 64 字节样例，没做进一步利用，也没在
  本轮窗口里截到含 ASCII 字符串（cid、文件名）的泄漏帧。
- target.jp2 由官方 OpenJPEG 1.5.2 的 `image_to_j2k -jpip -TP R` 生成（数据文件，用于让 2.5.4
  服务端能解析出 JPIP 索引）；服务端二进制是 100% 未修改的 2.5.4 源码编译。
- 没测 Apache mod_fastcgi 等其它 FastCGI 宿主、没测 IPv6、没测多通道并发。

## 7. 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157917 | PASS | 252 | evidence/CVE-2026-157917.pcap | poc/cve-2026-157917.py | REPORT-CVE-2026-157917.md | 3-byte JPIP response (control body=000200) overflowed: aux channel cid=6b2c1463643c9869 sent 48 extra 1000-byte frames (47616 bytes of heap out of the 3-byte buffer, 10475 nonzero) |
| CVE-2026-157918 | PASS | 118 | evidence/CVE-2026-157918.pcap | poc/cve-2026-157918.py | REPORT-CVE-2026-157918.md | aux channel cid=6b2c146c643c9869: after sending the cid and resetting the aux TCP connection before the 8-byte ACK the OpenJPIP server died (recv_ack -> memcmp(NULL,...) SIGSEGV): JPIP HTTP port refused connections; control (wrong cid + RST) kept the server alive |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 8. 目录

- `poc/cve-2026-157917.py` —— aux_streaming 下溢 → 堆越界读泄露 PoC（`--target` 接受 `http://host:port`/`host:port`）
- `poc/cve-2026-157918.py` —— recv_ack NULL 解引用 → 崩溃 PoC
- `evidence/CVE-2026-157917.pcap`（252 帧）、`evidence/CVE-2026-157918.pcap`（118 帧）—— 真实抓包
  （sha256 见 `evidence/SHA256SUMS`，溯源见 `evidence/MAP.tsv`）
- `REPORT-CVE-2026-157917.md`、`REPORT-CVE-2026-157918.md` —— 复现报告（判定依据、对照、边界）
- `MANIFEST.json` —— 交付契约
- `*.tar` —— 镜像 tar（见 §1，校验和以 MANIFEST 为准）
