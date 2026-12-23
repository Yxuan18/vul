# nfdump 1.7.8 —— CVE-2026-94552 复现交付

本目录是交付根目录。包含一个基于官方源码 `phaag/nfdump` tag `v1.7.8` 的复现镜像
（`role=repro`，单镜像内同时装有 **受害 1.7.8** 与 **修复版 1.7.9** 两个 nfcapd 二进制）和一条漏洞的
复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-94552`（种子，CVSS 7.5 HIGH，CWE-369 除零）：nfdump 1.7.8 的 `nfcapd`
  （`src/netflow/ipfix.c` `Process_ipfix_option_templates` → `Process_ipfix_nbar_option_data`）
  解析 IPFIX Options Template 时用 16 位 `uint16_t offset` 累加字段长度且无溢出检查；
  scope 字段长度 65535 + option 字段长度 1 使 `offset` 从 65535 回绕到 0 → `optionSize = 0`；
  随后一个选择该模板 id 的 data set（1 字节）在现有零检查之前做 `size_left / option_size` →
  **SIGFPE** 进程终止。触发只需两个未认证 UDP 数据报（34 字节 + 21 字节）。
  1.7.9 在 `Process_ipfix_option_templates` 新增 `length > (UINT16_MAX - offset)` 检查（修复）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-94552.md`
- PoC：`poc/cve-2026-94552.py`
- 证据：`evidence/CVE-2026-94552.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-94552-nvd-candidates.md`

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.7.8$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（`docker images` 里现看），`MANIFEST.json` 的 `image.tag` 只记录
`nfdump:1.7.8` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

容器内 entrypoint 并行启动两个 nfcapd collector，各自只用 `-w` 默认 flow source（**接受任意
exporter 源 IP，无认证**，等同上游默认行为）：

| 宿主端口 | 容器端口 | 角色 |
|---|---|---|
| 127.0.0.1:19995/udp | 19995/udp | 受害 nfdump 1.7.8 nfcapd（`/opt/nfdump-1.7.8/bin/nfcapd`，漏洞版） |
| 127.0.0.1:19996/udp | 19996/udp | 修复版 nfdump 1.7.9 nfcapd（`/opt/nfdump-1.7.9/bin/nfcapd`，对照） |

```bash
docker rm -f nfdump-94552 2>/dev/null || true
rm -rf work/spool && mkdir -p work/spool/vuln work/spool/fixed
docker run -d --name nfdump-94552 --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:19995:19995/udp -p 127.0.0.1:19996:19996/udp \
  -v "$PWD/work/spool:/spool" "$IMG"
sleep 2
cat work/spool/vuln/nfcapd.out    # 应看到 Startup nfcapd. / Total packets received: 0
cat work/spool/fixed/nfcapd.out
```

- `-v "$PWD/work/spool:/spool"` 把宿主目录挂进容器的 `/spool`。两个 collector 分别写
  `/spool/vuln` 与 `/spool/fixed`：`nfcapd.out`（stderr 日志）、`nfcapd.<UTC时间戳>`（每 2 秒轮转的
  flow 文件，`-t 2`）、`pid`，以及 collector 退出后由入口脚本写出的 `exit-status.txt`
  （`name=... pid=... exit_code=... signal=...`）。
- 用 `--user "$(id -u):$(id -g)"` 让宿主可读写 spool（nfcapd 不需要 root）。
- 也可用 `run-app.sh`（`-P` 随机端口，用 `docker port` 现查）；`-P` 每次都重新分配端口。
- 容器内没有 HTTP 服务；「就绪」看 spool 里的 `nfcapd.out` 与每 2 秒新出现的 `nfcapd.*` 文件。

## 手工复现（会崩掉 1.7.8 那个 collector；1.7.9 仍在跑）

```bash
REPRO_NONCE=manual-nonce-94552 python3 poc/cve-2026-94552.py --target 127.0.0.1
# 末行应为：REPRO_VERDICT: PASS ...
cat work/spool/vuln/exit-status.txt    # name=vuln ... exit_code=136 signal=8
tail -5 work/spool/fixed/nfcapd.out    # Process_ipfix: [48879] option template field length exceeds uint16 range
docker logs nfdump-94552 2>&1 | tail -3   # Floating point exception / nfcapd[vuln] exited: rc=136 signal=8
```

（PoC 会把宿主 `work/spool` 当作 spool 目录检查日志与 exit marker；不在项目根运行时用
`--spool <宿主 spool 目录>` 指定。重新测试前要重建干净容器和 spool，因为 1.7.8 nfcapd 已经死了。）

## 一体化抓包 + nonce 绑定 + 校验（需要 dumpcap/tshark，见插件 preflight）

```bash
docker rm -f nfdump-94552 2>/dev/null || true
rm -rf work/spool && mkdir -p work/spool/vuln work/spool/fixed
docker run -d --name nfdump-94552 --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:19995:19995/udp -p 127.0.0.1:19996:19996/udp \
  -v "$PWD/work/spool:/spool" "$IMG"
sleep 2
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-94552.py --project "$PWD" \
  --target 127.0.0.1 --cve CVE-2026-94552 \
  --capture-filter "udp and (port 19995 or port 19996)" --iface lo \
  --max-secs 120 --update-manifest
# 末行：REPRO_VERIFY: PASS
```

说明：UDP 漏洞用 `--capture-filter`（不能用 `--capture-port`）。PoC 开头 1.0s / 结尾 1.5s 的延时
用来等 `dumpcap` 附着并让 pcapng 落盘；整个 PoC 约 12 秒。nonce 位于控制流的 IPFIX data record
（未知 IE 9999）里，PCAP 原始字节可检索到它。

## 已知现象

- 启动后 `work/spool/*/nfcapd.out` 每 2 秒新增一条轮转日志（`-t 2` 是刻意设的，便于宿主观测
  collector 是否还在轮转）；这是正常现象。
- 日志里的 `Sequence Errors: N`：PoC 使用固定的 IPFIX sequence 号（模板 3/4、触发 1/2），
  nfcapd 会累加 sequence 错误计数但**不丢弃数据报**，不影响触发。手工用别的工具发数据报也会看到。
- 触发后 1.7.8 的 `nfcapd.out` 停止增长、`work/spool/vuln/exit-status.txt` 出现
  `exit_code=136 signal=8`、容器日志出现 `Floating point exception` —— 这就是漏洞触发后的正常结果
  （进程崩溃），不是镜像坏了。容器本身不会退出，因为 1.7.9 那个 collector 还在跑。
- 镜像 437MB（含两套官方源码构建出来的全部 nfdump 工具与构建依赖）；只用 `nfcapd` 的话没必要瘦身。
- 入口脚本以 `--user` 非 root 运行时 nfcapd 会打印 `Socket buffer size can only be changed by root!`
  之类的告警（未传 `-B` 时不会出现）；不影响收包。

## 安全声明与边界

- 这是**漏洞复现环境**：nfcapd 以默认 flow source（接受任意源 IP、无认证）监听 UDP，**严禁暴露到
  公网或不可信网络**；只映射到 `127.0.0.1` 或隔离实验网段。
- 该环境只证明 CVE-2026-94552 在 nfdump **1.7.8** 上成立、1.7.9 同输入被显式拒绝且不崩；
  不代表更早版本（1.7.0–1.7.7）逐个验证过。
- 动态触发走的是 **NBAR option data** handler（字段类型 94）；interface-name / vrf-name option data
  共用同一 `size_left / option_size` 表达式但**未单独动态触发**。其他变体未测。详见
  `REPORT-CVE-2026-94552.md` §7。
- `poc/cve-2026-94552.py` 判断 1.7.8 崩溃依赖入口脚本写入 bind-mounted spool 的 `exit-status.txt`
  （把 nfcapd 被 SIGFPE 杀死的退出码转成宿主可见的文件），以及 1.7.9 日志里的
  `exceeds uint16 range` 行；这两处都来自真实运行的进程，不是 PoC 自己编的状态。
- 扩展检索（`docs/CVE-2026-94552-nvd-candidates.md`）：关键词 `nfdump`，通道 `api+cveorg`
  （NVD 网页通道未解析出 CVE 链接，降级走 API + CVE.org），命中 15 条、已选 0 条
  （候选全部因 `av-not-network` / `version-mismatch` / `other-product` 跳过），无新增复现条目。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-94552 | PASS | 9 | evidence/CVE-2026-94552.pcap | poc/cve-2026-94552.py | REPORT-CVE-2026-94552.md | nfdump 1.7.8 nfcapd udp/19995: 34B IPFIX options-template (scope len 65535 + NBAR desc len 1 wrap uint16 offset/optionSize to 0) did not crash alone, then 21B data set -> integer div by zero, process died SIGFPE (exit 136, signal 8); same 2 datagrams on 1.7.9 udp/19996 logged 'option template field length exceeds uint16 range' and stayed alive; nonce-carrying valid IPFIX control flow processed by both before trigger |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
