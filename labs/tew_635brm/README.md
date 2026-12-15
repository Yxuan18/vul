# TRENDnet TEW-635BRM 1.00.1C — CVE 复现（151118 + 15481/15480/151117/151116/151115）

> **新增 5 个 CVE**（151115 / 151116 / 151117 / 15480 / 15481）：见
> **`REPORT-5CVE.md`**，PoC `poc/poc_1511*.py` + `poc/poc_1548*.py`，抓包
> `evidence/CVE-*.pcap` + `evidence/by-cve/`，一键脚本 `run_5cve.sh`，
> 静态分析 `analysis/CVE-2026-151115-151116-151117-15480-15481-analysis.md`。
> 镜像已重建：容器 `8001`→guest 80（mini_httpd/setup.cgi），`8000`→guest 49152
> （upnpd）。下方 README 为原有 CVE-2026-151118 的交付说明（仍有效）。
>
> **另复现 4 项 CVE-TBD 公告条目**（`work/advisory` F5、`work/advisory2` F6/F7）：
> 见 **`REPORT-OTHER.md`**，PoC `poc/poc_f5_upnpd_overflow.py`、
> `poc/poc_f6_pcdb_overflow.py`、`poc/poc_f7_edit_pcdb_list.py`、
> `poc/poc_f7_next_file_overflow.py`，抓包 `evidence/F5-*.pcap` / `F6-*.pcap` /
> `F7-*.pcap`（含 `by-cve/` 索引），一键脚本 `run_extra.sh`。

# CVE-2026-151118 — TRENDnet TEW-635BRM 1.00.1C UPnP 命令注入

| | |
|---|---|
| CVE | CVE-2026-151118（CWE-78，VulDB，2026-12-14 公开） |
| 固件 | TEW-635BRM hardware v1.0R **1.00.1C**（`fw_tew-635brm_v1.0.zip`，sha256 `5e24ec70…`） |
| 组件 | `/usr/sbin/upnpd`（MIPS32 **big endian**, uClibc, linuxthreads, stripped） |
| 入口 | `POST http://<target>:<port>/upnp/control/WANIPConn1`，TCP 49152（镜像映射 8000），**无需认证** |
| 镜像 | `yixuan/tew-635brm:1.00.1C` |
| 结论 | **PASS** — 4 条向量均在设备上执行命令，随机 nonce 文件经 HTTP 读回 |

## 交付物

| 文件 | 说明 |
|---|---|
| `poc/poc.py` | 独立 PoC：`python3 poc/poc.py --target http://127.0.0.1:<port>`，末行输出 `REPRO_VERDICT` |
| `evidence/CVE-2026-151118.pcap` | 真抓包（dumpcap，186 包，覆盖全部注入请求与 nonce 回读响应） |
| `evidence/CVE-2026-151118.pcap.sha256` | 校验和（`cd evidence && sha256sum -c CVE-2026-151118.pcap.sha256`） |
| `evidence/CVE-2026-151118.dumpcap.log` | 抓包日志 |
| `runs/repro-verify.log` | `repro-verify.sh` 全量输出 |
| `REPORT.md` | 完整复现报告（原理、判定依据、路径、限制） |
| `analysis/CVE-2026-151118-analysis.md` | 静态分析记录（地址、格式串、调用点） |
| `dist/yixuan-tew-635brm-1.00.1C.tar` + `.sha256` | 镜像 tar，`docker load` 已回环验证 |

## 一键复现

```sh
docker run -d --name tew635brm -p 127.0.0.1:18083:8000 yixuan/tew-635brm:1.00.1C
timeout 60 sh -c 'until curl -s --noproxy "*" http://127.0.0.1:18083/gateway.xml | grep -q InternetGatewayDevice; do sleep 1; done'
python3 poc/poc.py --target http://127.0.0.1:18083
# 或完整流程（起容器 + 抓包 + repro-verify）：
./run.sh
```

PoC 证据不是 HTTP 200，而是：注入命令把一个**每次运行随机生成**的 nonce
写到 upnpd 的 web root（`/usr/upnp/proof-<nonce>.txt`），PoC 再从同一 HTTP
端口把该文件读回并比对；良性对照请求不会产生该文件（404）。

## 镜像如何构建

```sh
work/fetch-extract.sh        # 解开 zip，sasquatch 解 BE SquashFS 2.0 -> fw/rootfs
docker/build-malta-kernel.sh # 主线 6.1.194 malta 大端 + 4KB 页内核
docker/build-image.sh        # 组装 initrd + docker build + 导出 tar
```

镜像里跑的是**真内核 + 固件自己的 upnpd**（QEMU malta 板，TCG）。为什么不用
qemu-user、为什么必须 4KB 页内核，见 `REPORT.md` 第 1 节；**没测什么、不声称
什么**见 `REPORT.md` 第 6 节。
