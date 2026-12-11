# 证据目录

| 文件 | 内容 |
|---|---|
| `CVE-batch-dir816l.pcap` | 14 个 CVE 的完整流量（lo: tcp/18081 + udp/1900，278 帧） |
| `CVE-batch-dir816l.pcap.sha256` | 上者的 sha256 |
| `by-cve/CVE-<编号>.pcap` | **按 CVE 编号拆分**，一条一个文件 |
| `by-cve/INDEX.md` | 每个文件的判定与内容 |
| `by-cve/SHA256SUMS` | 拆分文件的校验和 |
| `capture.dumpcap.log` | dumpcap 自己的日志 |
| `suite-run.txt` | 抓包同一时刻套件的完整输出（pcap 的注释） |
| `pcap-map.md` | 帧号 ↔ CVE 的对应表 |

## 按 CVE 拆分

```sh
python3 tools/split_pcap.py evidence/CVE-batch-dir816l.pcap evidence/by-cve
cd evidence/by-cve && sha256sum -c SHA256SUMS
```

13 个文件覆盖 14 个 CVE：`CVE-2025-46176` 无文件——镜像里没有 telnet 监听，
没有连接可抓，这正是该条的结论。拆分后各文件帧数合计 278，与源 pcap 相等。

## 为什么抓 lo

guest 跑在 QEMU 里，宿主只能看到 QEMU 的 hostfwd 那一层：`127.0.0.1:18081`
进容器 `:8000`，再被 QEMU 转给 guest 的 `:80`。抓 `lo` 拿到的就是**攻击者视角
发出的原始字节**——这恰好是复现要证明的东西（请求里带了什么，不是设备内部怎么
处理的）。

## 为什么也用 dumpcap 而不是 tcpdump

本机没有免密 sudo，`tcpdump` 打不开抓包设备；`dumpcap` 带
`cap_net_admin,cap_net_raw=eip`，可以。

## 帧号对应

见 `pcap-map.md`，由 `tools/pcap_map.py` 从 pcap 里重新生成，不是手写的。

```sh
python3 tools/pcap_map.py evidence/CVE-batch-dir816l.pcap > evidence/pcap-map.md
```

## 从包里自证结论

不依赖本报告的说法，下面命令能直接从 pcap 重算出关键结论：

```sh
# 无 Cookie 也返回完整页面（CVE-2022-28955）
tshark -r evidence/CVE-batch-dir816l.pcap -q -z follow,tcp,ascii,0 | head -20

# RESULT 的引号闭合了 JS 字符串（CVE-2020-15895）
tshark -r evidence/CVE-batch-dir816l.pcap -q -z follow,tcp,ascii,3 \
  | grep 'ShowMessage'

# Referer 的 <script> 落进 href=""（CVE-2020-25786）
tshark -r evidence/CVE-batch-dir816l.pcap -q -z follow,tcp,ascii,4 \
  | grep 'msgArray'

# 日志端点 404（CVE-2019-7642）
tshark -r evidence/CVE-batch-dir816l.pcap \
  -Y 'http.response.code==404' -T fields -e frame.number -e http.response.code

# SSDP 注入串确实上了线（CVE-2020-15893，但设备未执行）
tshark -r evidence/CVE-batch-dir816l.pcap -Y 'udp.port==1900' \
  -T fields -e frame.number -e udp.payload | grep -i 435645323032303135383933
```

注意 `follow,tcp,ascii,<stream>` 里的数字是 **tcp.stream**，不是帧号；
两者对照见 `pcap-map.md` 的"帧"列与生成脚本。
