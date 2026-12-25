# LibVNCServer 0.9.15 —— CVE-2026-157866 复现环境

LibVNCServer **0.9.15** 的 Tight 编码器堆缓冲区溢出（CVE-2026-157866，CVSS 9.8，CWE-787）复现镜像。
镜像里是一份源码编译的最小 VNC 服务端（无认证，1024×768 梯度画面），库本体是**未修改的官方
0.9.15 源码**，另附一个打了上游修复补丁的对照组二进制。

- 每个漏洞的结论见 `REPORT-CVE-2026-157866.md`
- 机器可读契约见 `MANIFEST.json`
- 镜像 tar 就在本目录顶层（`*.tar`）

## 1. 导入镜像

```bash
docker load -i *.tar
# 校验 tar：sha256/字节数见 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes
sha256sum *.tar          # 应与 MANIFEST.json 中 tar_sha256 一致
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0.9.15$' | head -1)
echo "$IMG"
```

镜像 digest（可复现锚点）：见 `MANIFEST.json` 的 `image.digest`。

> tar 的文件名含有镜像命名空间前缀，交付文档不写该字面量；一律用 `*.tar` 自发现，
> 校验和以 `MANIFEST.json` 为准（没有 `.tar.sha256` 伴生文件）。

## 2. 启动

```bash
docker run -dP --name libvnc-repro-157866 "$IMG"
docker port libvnc-repro-157866 5900/tcp      # 例：0.0.0.0:33058（-P 每次重建端口都变）
docker logs -f libvnc-repro-157866
```

- 容器内监听 **5900/tcp**（VNC，RFB 3.8）。
- `-P` 会把端口发布到宿主**所有**接口；`docker port` 现查宿主机端口。
- 环境变量：
  - `VNC_VARIANT=vuln|vuln-normal|fixed`（默认 `vuln`）
    - `vuln`：0.9.15 未打补丁 + 页保护分配器（越界即 SIGSEGV，默认复现用）
    - `vuln-normal`：0.9.15 未打补丁 + 普通 glibc malloc（证明确实是漏洞本身崩溃）
    - `fixed`：0.9.15 + 两个上游修复补丁（对照）
  - `VNC_PORT`（默认 5900）、`VNC_WIDTH`/`VNC_HEIGHT`（默认 1024×768）
- **默认凭据：无**。`authPasswdData=NULL` → RFB security type **None (1)**，任何能连到端口的客户端
  都能直接进入会话（复现所需，见安全声明）。

## 3. 一键验证

```bash
HPORT=$(docker port libvnc-repro-157866 5900/tcp | head -1 | sed 's/.*://')
# 完整的抓包 + nonce 校验 + MANIFEST 回写流程见 REPORT 第 4 节（repro-verify.sh ... --capture-port）
REPRO_NONCE=RV-demo-nonce-0001 python3 poc/cve-2026-157866.py --target 127.0.0.1:$HPORT
```

期望：PoC 先做「对照」（32 bpp/depth 24 客户端拿到完整的 Tight 全彩矩形，解码后与梯度一致，
服务存活），再发「触发」（8 bpp/depth 24 客户端 → 服务端只回 4 字节 `FramebufferUpdate` 头就断开，
之后新连接被拒），末行 `REPRO_VERDICT: PASS ...`。

崩溃现场：

```bash
docker logs libvnc-repro-157866 2>&1 | tail -3
# FATAL: SIGSEGV at address 0x... -- guard page of allocation ... size=65536: access at 0x... is +0 bytes past the end of the 65536-byte allocation
docker inspect --format '{{.State.ExitCode}} {{.State.Status}}' libvnc-repro-157866   # 139 exited
```

> 注意：PoC 跑完容器会**退出**（`Exited (139)`），这是漏洞触发导致服务端崩溃，不是镜像坏了。
> 要再跑一次就 `docker rm -f` 后重新 `docker run`（`-P` 会分配新端口）。

### 对照：修复版本

```bash
docker run -dP --name libvnc-fixed -e VNC_VARIANT=fixed "$IMG"
FPORT=$(docker port libvnc-fixed 5900/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-157866.py --target 127.0.0.1:$FPORT --mode fixed     # 期望 PASS（不崩溃）
docker rm -f libvnc-fixed
```

## 4. 已知现象（不是坏了）

- **PoC 会杀死服务**：这是漏洞复现的预期结果（容器 `Exited (139)`）；`vuln-normal` 变体同样会崩。
- **`vuln` 变体额外打印 guard page 信息**：镜像用「页保护分配器」（每个 malloc 块尾部跟一页
  `PROT_NONE`）把堆越界变成确定性 SIGSEGV；库源码没改。想看到「没有插桩也崩」用
  `-e VNC_VARIANT=vuln-normal`。
- 服务端启动日志里会打印 `Pixel format for client ...` / `Using tight encoding for client ...`，
  正常。
- 默认 `serverFormat` 是 32 bpp / depth 32（`rfbGetScreen(...,8,3,4)`），客户端自己发
  `SetPixelFormat` 才会变成其它格式。
- 帧缓冲是确定性梯度 R=x&0xff、G=y&0xff、B=(x+y)&0xff，并**没有光标叠加**（`cursor=NULL`），
  方便 PoC 做字节级断言。

## 5. 安全声明

- **没有认证**（security type None），且 `-P` 会把 5900 发布到宿主所有接口：
  **严禁把本容器暴露到公网或不可信网络**，只在隔离的本地实验环境用，用完 `docker rm -f`。
- 容器不需要特权（无 `--privileged` / `--cap-add` / `--device` / `--network host`）。
- 镜像内的 VNC 服务仅用于复现，不要当生产 VNC 服务用。

## 6. 这个环境不展示什么（边界）

- 只验证了官方 0.9.15 库 + 自建最小 VNC 服务端；没在真实 x11vnc/vncterm 上测。
- 只证明了越界读写导致的服务端崩溃（以及源码路径上越界数据会被压缩回传）；**没有构造 RCE**。
- 没测 24 bpp 客户端路径（上游补丁 2）、没测 16 bpp/depth 24 变体、没测 TightPNG/JPEG 子编码。
- 页保护分配器是插桩；`vuln-normal` 变体证明无插桩也崩，但没有量化演示「越界堆字节回传客户端」。

## 7. 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157866 | PASS | 105 | evidence/CVE-2026-157866.pcap | poc/cve-2026-157866.py | REPORT-CVE-2026-157866.md | libvncserver 0.9.15: 8bpp/depth24 SetPixelFormat + Tight FramebufferUpdateRequest delivered 4 bytes then killed the server (control 32bpp Tight rect decoded OK: 196608 bytes); fresh connections refused afterwards (ConnectionRefusedError: [Errno 111] Connection refused) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 8. 目录

- `poc/cve-2026-157866.py` —— PoC（`--target` 接受 `host:port` 或 `--target host --port N`）
- `evidence/CVE-2026-157866.pcap` —— 105 帧抓包（sha256 见 `evidence/SHA256SUMS`，溯源见 `evidence/MAP.tsv`）
- `REPORT-CVE-2026-157866.md` —— 复现报告（判定依据、对照、边界）
- `docs/` —— 扩展检索候选文档（如有）
- `MANIFEST.json` —— 交付契约
