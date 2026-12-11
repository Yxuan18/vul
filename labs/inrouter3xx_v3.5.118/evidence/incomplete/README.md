# 未闭环的抓包

这里的 pcap 是分析过程中产生的，**不对应任何已复现的漏洞**，留作过程记录。

| 文件 | 说明 |
|---|---|
| `CVE-2026-142344.pcap` | 142344（DLS 地址注入 curl 命令）的尝试。`/usr/sbin/dls` 里完整的 curl 命令行已定位（文件偏移 0x48c0，`curl -g -u '%s:%s' ... %s -o %s -D %s`，其中 URL 位置的 `%s` 就是 `dls_url`）。但 `dls` 是常驻服务，由 systools 的 `start_dls` 经 syswatcher 服务表启动；syswatcher 在本环境会触发重启环（见 REPRO-STATUS.md），直接执行 `/usr/sbin/dls` 会阻塞不返回。**未打通启动路径，未达成命令执行。** 没有对应报告和 POC——在拿到"命令真的执行了"的证据之前不写。 |

判定标准见 `REPRO-STATUS.md`：**HTTP 请求打通到命令执行才算 PASS**。
