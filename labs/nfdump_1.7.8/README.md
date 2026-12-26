# nfdump 1.7.8 —— nfcapd 四条漏洞复现交付（CVE-2026-94552 / CVE-2026-102691 / CVE-2026-102694 / CVE-2026-102733）

本目录是交付根目录。包含一个基于官方源码 `phaag/nfdump` tag `v1.7.8`（及修复版 `v1.7.9` 作对照）
的复现镜像（`role=repro`，单镜像内同时装有 **受害 1.7.8** 与 **修复版 1.7.9** 两个 `nfcapd` 二进制，
并以页面保护分配器 `guardmalloc.so` 运行）和四条漏洞的复现三件套（PoC / PCAP / 报告）：

| CVE | 类型 | 一句话 | 触发（未认证 UDP） |
|---|---|---|---|
| CVE-2026-94552 | CWE-369 除零 | IPFIX Options Template 的 16 位 `offset/optionSize` 回绕为 0 → `size_left / option_size` → SIGFPE | IPFIX options template(scope 65535 + NBAR desc 1) + 21B data set |
| CVE-2026-102691 | CWE-190 整数溢出 | NBAR option data 的 `arrayRecordHeader.size`（uint16）回绕，记录头被流量数据覆写 | NetFlow v9 options template(NBAR id2/name2/desc1) + 13090 条 5B 记录（65474B 数据报） |
| CVE-2026-102694 | CWE-476 空指针解引用 | NetFlow v9 模板带 IPFIX 专用字段类型 292（subTemplateListType）→ `GetSubTemplateSequencer()` 遍历未初始化的 `sequencer->next`（NULL）→ SIGSEGV | v9 模板 258（8/4、4/1、292/8）+ data（subTemplateID 0x1111） |
| CVE-2026-102733 | CWE-190 整数溢出 | v9 options template 的 16 位 `offset` 累加器回绕 → `optionSize` 与字段偏移不一致 → 堆越界读（`in_buff + 65556` 越过 65535B UDP 接收缓冲区） | v9 options template(scope 65532 + NBAR desc 4) + 24B option data |

四条漏洞共用同一镜像：`127.0.0.1:19995/udp` 是受害 1.7.8，`127.0.0.1:19996/udp` 是修复版 1.7.9 对照。

交付内容：

- `MANIFEST.json` —— 交付契约（镜像 digest、tar_sha256/tar_bytes、4 条 CVE 条目、nonce、PCAP 绑定）
- `REPORT-CVE-2026-94552.md`、`REPORT-CVE-2026-102691.md`、`REPORT-CVE-2026-102694.md`、`REPORT-CVE-2026-102733.md` —— 漏洞报告
- `poc/cve-2026-94552.py`、`poc/cve-2026-102691.py`、`poc/cve-2026-102694.py`、`poc/cve-2026-102733.py` —— 可独立运行的 PoC
- `evidence/CVE-2026-94552.pcap`、`evidence/CVE-2026-102691.pcap`、`evidence/CVE-2026-102694.pcap`、`evidence/CVE-2026-102733.pcap`
  —— 各 9 帧真实抓包；`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `docs/CVE-2026-94552-nvd-candidates.md` —— CVE-2026-94552 的扩展检索候选文档
- 外部镜像 tar：`docker_tar/nfdump_1.7.8_r2.tar`（19,711,952 字节，sha256
  `fed2c4dcd5580dbecadc70433681c37a8ba1660288b5f9c9be042563b669208b`；不在交付目录内，
  sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes`）

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum <外部目录>/nfdump_1.7.8_r2.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i <外部目录>/nfdump_1.7.8_r2.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.7.8$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（`docker images` 里现看），`MANIFEST.json` 的 `image.tag` 只记录
`nfdump:1.7.8` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名。

## 启动与访问

容器内 entrypoint 并行启动两个 nfcapd collector，各自只用 `-w` 默认 flow source（**接受任意
exporter 源 IP，无认证**，等同上游默认行为），并以 `LD_PRELOAD=/opt/guardmalloc/guardmalloc.so`
页面保护分配器运行（见下「堆检查说明」）：

| 宿主端口 | 容器端口 | 角色 |
|---|---|---|
| 127.0.0.1:19995/udp | 19995/udp | 受害 nfdump 1.7.8 nfcapd（`/opt/nfdump-1.7.8/bin/nfcapd`，四条 CVE 共用） |
| 127.0.0.1:19996/udp | 19996/udp | 修复版对照 nfdump 1.7.9 nfcapd（`/opt/nfdump-1.7.9/bin/nfcapd`） |

```bash
docker rm -f nfdump-4cve 2>/dev/null || true
rm -rf work/spool && mkdir -p work/spool/vuln work/spool/fixed
docker run -d --name nfdump-4cve --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:19995:19995/udp -p 127.0.0.1:19996:19996/udp \
  -v "$PWD/work/spool:/spool" "$IMG"
sleep 2
cat work/spool/vuln/nfcapd.out   # 应看到 Startup nfcapd. / Total packets received: 0
cat work/spool/fixed/nfcapd.out
```

- `-v "$PWD/work/spool:/spool"` 把宿主目录挂进容器的 `/spool`。两个 collector 分别写
  `/spool/vuln` 与 `/spool/fixed`：`nfcapd.out`（stderr 日志）、`nfcapd.<UTC时间戳>`（每 2 秒轮转的
  flow 文件，`-t 2`）、`pid`，以及 collector 退出后由入口脚本写出的 `exit-status.txt`
  （`name=... pid=... port=... bin=... exit_code=... signal=...`）。
- 用 `--user "$(id -u):$(id -g)"` 让宿主可读写 spool（nfcapd 不需要 root）。
- 容器内没有 HTTP 服务；「就绪」看 spool 里的 `nfcapd.out` 与每 2 秒新出现的 `nfcapd.*` 文件。
- 每条 PoC 都会让受害 1.7.8 的 collector 崩溃（或写出被破坏的记录），**重跑前请重建容器 + 干净 spool**。

## 手工复现

```bash
# CVE-2026-94552：IPFIX optionSize 回绕 → SIGFPE（0.2 秒内进程死亡）
REPRO_NONCE=manual-nonce-94552 python3 poc/cve-2026-94552.py --target 127.0.0.1
cat work/spool/vuln/exit-status.txt        # exit_code=136 signal=8
tail -5 work/spool/fixed/nfcapd.out        # Process_ipfix: ... option template field length exceeds uint16 range

# CVE-2026-102694：空指针 SIGSEGV（重建容器/spool 后再跑）
REPRO_NONCE=manual-nonce-102694 python3 poc/cve-2026-102694.py --target 127.0.0.1
cat work/spool/vuln/exit-status.txt        # exit_code=139 signal=11
tail -1 work/spool/vuln/nfcapd.out         # guardmalloc: SIGSEGV at (nil) - ... NULL pointer dereference ...

# CVE-2026-102733：堆越界读 SIGSEGV（重建容器/spool 后再跑）
REPRO_NONCE=manual-nonce-102733 python3 poc/cve-2026-102733.py --target 127.0.0.1
tail -1 work/spool/vuln/nfcapd.out         # guardmalloc: SIGSEGV ... +21 bytes past the end of the 65535-byte allocation
grep "exceeds uint16 range" work/spool/fixed/nfcapd.out

# CVE-2026-102691：array record header 回绕/覆写（重建容器/spool 后再跑；1.7.8 不崩）
REPRO_NONCE=manual-nonce-102691 python3 poc/cve-2026-102691.py --target 127.0.0.1
grep "would overflow array header" work/spool/fixed/nfcapd.out
# 1.7.8 的 spool 文件里出现被覆写的数组记录头：0c 00 aa a7 22 33 ee ff
python3 - <<'EOF'
import glob
for f in sorted(glob.glob('work/spool/vuln/nfcapd.2*'))[-6:]:
    b=open(f,'rb').read()
    i=b.find(bytes.fromhex('0c00aaa72233eeff'))
    if i>=0: print(f, 'corrupted NBAR arrayRecordHeader at', i, b[i:i+20].hex())
EOF
```

PoC 会把宿主 `work/spool` 当作 spool 目录检查日志与 exit marker；不在项目根运行时用
`--spool <宿主 spool 目录>` 指定。

## 一体化抓包 + nonce 绑定 + 校验（需要 dumpcap/tshark，见插件 preflight）

每条 CVE 都在**干净的容器/spool** 上跑一次（UDP 漏洞用 `--capture-filter`，不能用 `--capture-port`）：

```bash
for cve in CVE-2026-94552 CVE-2026-102694 CVE-2026-102733 CVE-2026-102691; do
  docker rm -f nfdump-4cve 2>/dev/null || true
  rm -rf work/spool && mkdir -p work/spool/vuln work/spool/fixed
  docker run -d --name nfdump-4cve --user "$(id -u):$(id -g)" \
    -p 127.0.0.1:19995:19995/udp -p 127.0.0.1:19996:19996/udp \
    -v "$PWD/work/spool:/spool" "$IMG"
  sleep 2
  bash "$KIT/scripts/repro-verify.sh" "poc/cve-${cve#CVE-}.py" --project "$PWD" \
    --target 127.0.0.1 --cve "$cve" \
    --capture-filter "udp and (port 19995 or port 19996)" --iface lo \
    --max-secs 120 --timeout 120 --force --update-manifest
done
# 末行均为：REPRO_VERIFY: PASS
```

（`$KIT` = 插件 kit 目录，例如 `$CLAUDE_PLUGIN_ROOT/kit`。PoC 开头 1.0s / 结尾 1.5s 延时用于等
`dumpcap` 附着与 pcapng 落盘；每条 PoC 约 12–20 秒。）

## 堆检查说明（为何不是 ASan）

本镜像的两个 `nfcapd` 是**未修改的上游源码**直接构建（`-O1 -g`），堆检查由镜像内
`/opt/guardmalloc/guardmalloc.so`（LD_PRELOAD，见构建材料 `guardmalloc.c`）完成：每次 `malloc`
的结尾后紧跟 `PROT_NONE` 保护页，越界读/写立即 SIGSEGV；其 SIGSEGV handler 把故障地址、分配大小
与越界字节数打印到 stderr（`nfcapd.out`），再恢复默认信号动作退出（signal 11）。
原因：本宿主机（WSL2 内核 6.6）上 AddressSanitizer 不可用 —— ASan 二进制在初始化阶段反复输出
`AddressSanitizer:DEADLYSIGNAL`（启动即卡死），`personality(ADDR_NO_RANDOMIZE)` 也被默认 seccomp
拦截，无法用 `setarch -R` 规避。页面保护分配器给出等价的确定性证据（`+21 bytes past the end of
the 65535-byte allocation`、`SIGSEGV at (nil)`），且不修改 nfdump 源码。
CVE-2026-94552 的 SIGFPE（整数除零，signal 8 / exit_code 136）与分配器无关，在最终镜像上复测仍为 SIGFPE。

## 镜像瘦身说明

本次合并交付直接复用 r2 阶段的镜像（digest `sha256:e16bb9af249052fe97524ecc3d7c84619d25e48245625f6e54130a65022b3b4b`，
`docker image inspect .Size = 92,323,064` 字节），**未重建、未做镜像瘦身**，所以 `slimming.before_bytes == slimming.after_bytes`
（原因写在 `MANIFEST.json` 的 `slimming.no_shrink_reason`）。外部交付 tar `nfdump_1.7.8_r2.tar` 由目录流水线做过 xz 压缩（19,711,952 字节），
不改变镜像 digest。

## 已知现象

- 启动后 `work/spool/*/nfcapd.out` 每 2 秒新增一条轮转日志（`-t 2` 是刻意设的，便于宿主观测
  collector 是否还在轮转）；这是正常现象。
- 日志里的 `Sequence Errors: N`：PoC 使用固定的 v9/IPFIX sequence 号，nfcapd 会累加 sequence
  错误计数但**不丢弃数据报**，不影响触发。
- CVE-2026-94552 / CVE-2026-102694 / CVE-2026-102733 触发后 1.7.8 的 `nfcapd.out` 停止增长、
  `work/spool/vuln/exit-status.txt` 出现 `exit_code=136 signal=8`（94552，SIGFPE）或
  `exit_code=139 signal=11`（102694/102733，SIGSEGV），末行是 `guardmalloc:` 的 SEGV 报告（94552 则为 SIGFPE）。
  容器本身不会退出，因为 1.7.9 那个 collector 还在跑。
- CVE-2026-102691 触发后 1.7.8 **不会崩溃**（符合公告：破坏 array record header / flow 数据完整性）；
  证据是 1.7.8 spool 文件里的 NBAR 数组记录头 `0c 00 aa a7 22 33 ee ff`
  （`size=42922` 回绕值、`elementSize=65518` = 攻击者 id 字节 `ee ff`），而 1.7.9 同输入写出正常头
  `0c 00 fe ff fe 1f 08 00`（8190 条截断）+ `NbarAppInfo` `02 00 02 00 01 00`。
- 镜像约 92MB（两套官方源码构建出来的全部 nfdump 工具 + guardmalloc.so；无 ASan/valgrind 依赖）。
- 入口脚本以 `--user` 非 root 运行时 nfcapd 可能打印 `Socket buffer size can only be changed by root!`
  之类告警（未传 `-B` 时一般没有）；不影响收包。

## 安全声明与边界

- 这是**漏洞复现环境**：nfcapd 以默认 flow source（接受任意源 IP、无认证）监听 UDP，**严禁暴露到
  公网或不可信网络**；只映射到 `127.0.0.1` 或隔离实验网段。
- 本环境只证明四条 CVE 在 nfdump **1.7.8** 上成立、1.7.9 同输入被拒绝/不崩/不破坏记录；
  不代表更早版本（1.7.0–1.7.7）逐个验证过。
- CVE-2026-94552：动态触发走的是 NBAR option data handler（字段类型 94）；interface-name / vrf-name
  option data 共用同一表达式但未单独动态触发。
- CVE-2026-102691：未观察到崩溃或越界写（写落点仍在 5MB data block 内），只证明「记录头/记录体被
  攻击者数据覆写」；CVE-2026-102733 只动态触发了 v9 NBAR handler（ifname/vrfname 与 IPFIX 侧
  同模式代码仅源码核对）；CVE-2026-102694 只触发了类型 292（未测 293）。详见各报告 §7。
- `poc/cve-2026-10269x.py` 与 `poc/cve-2026-94552.py` 依赖入口脚本写入 bind-mounted spool 的
  `exit-status.txt`、`nfcapd.out` 与 spool 里的 flow 文件字节；这些都来自真实运行的 nfcapd 进程，
  不是 PoC 自己编的状态。
- 扩展检索：CVE-2026-94552 种子曾做扩展（候选文档 `docs/CVE-2026-94552-nvd-candidates.md`：关键词
  `nfdump`，通道 `api+cveorg`，命中 15 条、已选 0 条）；r2 阶段的三条 CVE 为多 CVE 种子，未扩展。
- 本次合并交付在最终镜像 digest（`e16bb9af…`）上重新跑了全部 4 条 CVE 的 `repro-verify.sh`（新 nonce +
  新 PCAP，每条独立干净容器/spool），详见 `MANIFEST.json`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-94552 | PASS | 9 | evidence/CVE-2026-94552.pcap | poc/cve-2026-94552.py | REPORT-CVE-2026-94552.md | nfdump 1.7.8 nfcapd udp/19995: 34B IPFIX options-template (scope len 65535 + NBAR desc len 1 wrap uint16 offset/optionSize to 0) did not crash alone, then 21B data set -> integer div by zero, process died SIGFPE (exit 136, signal 8); same 2 datagrams on 1.7.9 udp/19996 logged 'option template field length exceeds uint16 range' and stayed alive; nonce-carrying valid IPFIX control flow processed by both before trigger |
| CVE-2026-102691 | PASS | 9 | evidence/CVE-2026-102691.pcap | poc/cve-2026-102691.py | REPORT-CVE-2026-102691.md | nfdump 1.7.8 nfcapd udp/19995: NetFlow v9 NBAR options template id 258 (optionSize 5, elementSize 8) + 13090 records (65474B datagram): arrayRecordHeader.size (uint16) wraps at record 8191, attacker id bytes eeff overwrite header.elementSize -> 65518; NBAR array record in the spool file has header type=12 size=42922 numElements=13090 elementSize=65518 (hits=1); same datagrams on 1.7.9 udp/19996 logged 'nbar record count ... would overflow array header - truncating to ...' and stayed alive; nonce-carrying valid v9 control flow processed by both |
| CVE-2026-102694 | PASS | 9 | evidence/CVE-2026-102694.pcap | poc/cve-2026-102694.py | REPORT-CVE-2026-102694.md | nfdump 1.7.8 nfcapd udp/19995: NetFlow v9 template id 258 with IPFIX-only field type 292 (subTemplateListType) + data flowset (subTemplateID 4369) -> SIGSEGV/NULL deref in GetSubTemplateSequencer (exit 139, signal 11, asan=False); the same 2 datagrams on 1.7.9 udp/19996 left the collector alive; nonce-carrying valid v9 control flow processed by both before trigger |
| CVE-2026-102733 | PASS | 9 | evidence/CVE-2026-102733.pcap | poc/cve-2026-102733.py | REPORT-CVE-2026-102733.md | nfdump 1.7.8 nfcapd udp/19995: NetFlow v9 options template id 257 (scope len 65532 + NBAR desc len 4 wraps uint16 offset so desc.offset=65532 while optionSize=3) followed by 24B option data -> heap OOB read past the 65535-byte UDP receive buffer (guardmalloc: guardmalloc: SIGSEGV at 0x7815f5b26014 - guard page of allocation user=0x7815f5b16000 base=0x7815f5b16000 size=65535: ac), collector died (name=vuln pid=10 port=19995 bin=/opt/nfdump-1.7.8/bin/nfcapd exit_code=139 signal=11 at=2026-12-26T13:25:34Z); same datagrams on 1.7.9 udp/19996 logged 'option template field length exceeds uint16 range' and stayed alive; nonce-carrying valid v9 control flow processed by both before trigger |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
