# BlackVue K970X Plus v1.003

固件仿真镜像 + 三个未认证栈溢出的复现环境。

- 固件：`k970x-plus-v1003-rev1569-eng.zip`，SHA-256 `9de2efb60206d49e683f29882033e5cc98faf824ec442e8bc8288478827911aa`
- 公告：<https://github.com/Zimo-666/cves/tree/main/blackvue-k970x-plus>
- 结论与证据：见 [`REPORT.md`](REPORT.md)

镜像里是**固件自己的** `boa` 和 CGI 二进制，用 qemu-arm-static 跑，没有重写任何组件。
三个 CGI 的 SHA-256 与公告一致，可复核。

---

## 起环境

```bash
docker load -i dist/yixuan-blackvue-k970x-plus-1.003.tar
docker run -itdP --name bvk970 yixuan/blackvue-k970x-plus:1.003
docker port bvk970 80/tcp            # 端口每次重建都会变，必须现查
```

访问时要加 `--noproxy '*'`（本机全局代理会劫持 127.0.0.1）：

```bash
PORT=$(docker port bvk970 80/tcp | cut -d: -f2)
curl --noproxy '*' http://127.0.0.1:$PORT/index.html
```

想固定端口就 `-p 127.0.0.1:18890:80`，然后一直用 18890。

镜像启动日志会打印三个 CGI 的 SHA-256，用来确认跑的是原厂文件：

```
7dcb6494...  blackvue_gps.cgi
e8ecf282...  blackvue_log.cgi
386c8ae1...  blackvue_vod.cgi
```

---

## 跑 PoC

```bash
python3 poc/poc.py --target http://127.0.0.1:18890
```

末行是 `REPRO_VERDICT: PASS|FAIL <证据>`，退出码 0 只在全部通过时。

只跑一条：

```bash
python3 poc/poc.py --target http://127.0.0.1:18890 --cve CVE-2026-151106
```

可选 key：`CVE-2026-150458`（gps）、`CVE-2026-151106`（log）、`CVE-TBD-vod`（vod）。

### 它判什么

不看状态码。Boa 对任何没吐合法 CGI 头的进程都返 502，包括良性的"没有这个文件"，
所以单看 502 什么都证明不了。PoC 每条都跑对照：

```
良性 -> CGI 正常吐头，200
溢出 -> CGI 吐头之前就死了，502
```

良性那侧必须真的拿到 CGI 正文，200→502 才算数。

`blackvue_gps.cgi` 在 qemu-user 下良性请求也拿不到正文（它的 `scandir()` 失败），
这一条 HTTP 层没有差分，PoC 会自动调用 `poc/verify-pc.py` 现场读故障 PC，
不依赖任何历史文件。

---

## 控制流证据（PC）

`poc/verify-pc.py` 把固件自己的 CGI 放进 qemu-arm-static 的 gdb stub，用 gdb
remote 协议直接读故障 PC——不需要 gdb 二进制，镜像内自带 python3 就能跑：

```bash
docker exec bvk970 python3 /fw/poc/verify-pc.py blackvue_gps.cgi
docker exec bvk970 python3 /fw/poc/verify-pc.py blackvue_log.cgi
docker exec bvk970 python3 /fw/poc/verify-pc.py blackvue_vod.cgi
```

期望每条都是：

```
faulting pc  : 0x42424242
REPRO_VERDICT: PASS <cgi>: saved return address overwritten, pc=0x42424242 == marker
```

`poc/poc.py` 在 HTTP 差分不可用时会自动调它，所以 gps 那一条同样是现场取证。

---

## 抓包

```bash
~/.claude/skills/vuln-reproduce/scripts/capture-pcap.sh start bvk --port 18890
python3 poc/poc.py --target http://127.0.0.1:18890
~/.claude/skills/vuln-reproduce/scripts/capture-pcap.sh stop bvk --summary
```

用 `dumpcap` 不是 `tcpdump`：本机 tcpdump 没 file caps 且无免密 sudo。
容器的映射端口流量在宿主机网桥就可见，不用进容器抓。

---

## 从固件重建镜像

```bash
mkdir -p work/extract && cd work/extract
unzip -q ../K970X_Plus_v1003.zip
cd BlackVue/System/upgrade
unsquashfs -d ../x/rootfs rootfs_K970X_Plus
zcat patch_K970X_Plus      | tar x -C ../x     # -> customer/
zcat patch_data_K970X_Plus | tar x -C ../x     # -> data/
```

然后：

```bash
tools/build-root.sh work/extract docker/rootfs
docker build -f docker/Dockerfile -t yixuan/blackvue-k970x-plus:1.003 docker/
```

`build-root.sh` 只做三件事：把 squashfs 骨架和两个工厂 tar 包按真机布局拼起来
（`/res -> /data/res`）、建运行时目录、写 `/tmp/boa.conf`。配置内容逐字来自
`main_app` .rodata（`0x414010`–`0x4141f4` 的 `gen_boa_conf` 格式串）。

---

## 交付物

| 文件 | 说明 |
|---|---|
| `dist/yixuan-blackvue-k970x-plus-1.003.tar` | 镜像包 |
| `dist/yixuan-blackvue-k970x-plus-1.003.tar.sha256` | 校验和 |
| `poc/poc.py` | PoC，末行 `REPRO_VERDICT` |
| `poc/verify-pc.py` | PC 取证（gdb remote 协议，无外部依赖） |
| `evidence/CVE-batch-blackvue-k970x-plus.pcap` | 全量真抓包（dumpcap，120 包） |
| `evidence/by-cve/` | 逐条拆分 pcap + `SHA256SUMS` + `INDEX.md` |
| `evidence/transcript.txt` | `repro-verify.sh` 三态结论 |
| `REPORT.md` | 结论、判定依据、未做到的部分 |
| `analysis/CVE-4-fota-static.txt` | 第 04 条静态分析（未动态复现） |

## 已知限制

- 只有崩溃 + 控制流劫持，**没有完整 RCE 链**。固件非 PIE 理论上可摆 ROP，未验证。
- 第 04 条 DMC FOTA（TCP 9772）**未动态复现**：需要真实后摄才能让固件走到
  `FotaServerInitForDMC`。旁路进入该函数的尝试全部失败，详见 `REPORT.md` §五。
- 未建模：图像传感器、视频编码器、MMC 控制器、Wi-Fi/BT、MICOM 串口、后摄 DMC 总线。
