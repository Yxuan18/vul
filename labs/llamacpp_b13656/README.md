# llama.cpp b13656 —— ggml-rpc 复现镜像 + CVE-2026-158483 复现交付

本目录是交付根目录：一个 `llama.cpp` **b13656** 的 `ggml-rpc-server` 复现镜像（`role=repro`，ASAN 构建，
单容器内并排跑「受影响 b13656」与「PR #34105 补丁对照」两个 rpc-server），以及：

- **CVE-2026-158483**（种子：`ggml-rpc` 的 `rpc_server::deserialize_tensor()` 未校验客户端给的 `nb[0]`，
  未认证 `GRAPH_COMPUTE` 里用 `Q8_0 nb[0]=1` / `F32 nb[0]=0` 张量放在 buffer 末尾，让 `GGML_OP_DUP`
  越界读 34 字节 / `GGML_OP_RMS_NORM` 越界写 1024 字节，ASAN 实测崩溃）→ **PASS**
- **CVE-2026-155920**（NVD/CVE.org 关键词扩展发现的同产品同路径变体：`Q8_0 nb[0]=0` 使服务端
  `nbytes` 算成 0、边界检查被短路，任意 data 指针喂给 `GGML_OP_DUP` → 越界读写各 34 字节）→ **PASS**

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-158483.md`、`REPORT-CVE-2026-155920.md`
- PoC：`poc/cve-2026-158483.py`、`poc/cve-2026-155920.py`
- 证据：`evidence/CVE-2026-158483.pcap`（123 帧）、`evidence/CVE-2026-155920.pcap`（107 帧）、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-158483-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`llamacpp:rpc-b13656`；digest：
  `sha256:e850af80a8e5083a3e3afe9357eee5472894b3f2f9ce97b58738b508300ef0b4`
- 交付 tar：项目根 `*.tar`（`tar_bytes=180975104`，
  `tar_sha256=7a279bdead25d113e790be829949985b42d9fea16aff6293a0aaed7d971a8af4`；
  以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）
- 构建：`docker.1ms.run/library/debian:trixie-slim`（gcc-14，`libasan8`）+ cmake；从
  `https://github.com/ggml-org/llama.cpp` 浅克隆 tag `b13656`（commit
  `0b144e87cc5af4946e98f350f571a794c81a285a`），只构建 `ggml-rpc-server` 目标，
  `-DGGML_RPC=ON -DBUILD_SHARED_LIBS=OFF -DGGML_NATIVE=OFF -DLLAMA_CURL=OFF`，
  `-fsanitize=address -fno-omit-frame-pointer -g`：
  - `/opt/llama-vuln/bin/ggml-rpc-server`：上游 b13656 原样（**受影响**）
  - `/opt/llama-fixed/bin/ggml-rpc-server`：b13656 + **PR #34105** 的 `ggml-rpc.cpp` 补丁（**对照**；
    该 PR 目前仍 open，未合并，因此这不是官方修复 release）
  - 镜像内还保留源码副本 `/opt/src/llama.cpp/{ggml,tools/rpc}` 与补丁 `/opt/pr34105-ggml-rpc.patch`
- 构建文件（Dockerfile / entrypoint / 补丁）已归档到兄弟目录 `llamacpp_b13656_build/docker/`（不在交付目录内）。

## 导入镜像

```bash
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^llamacpp:rpc-b13656$'
docker image inspect llamacpp:rpc-b13656 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照
sha256sum *.tar                                               # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name llama_rpc_158483 \
  -p 127.0.0.1:25052:50052 \
  -p 127.0.0.1:25053:50053 \
  llamacpp:rpc-b13656
docker logs llama_rpc_158483 | head -20      # 两个 server 就绪（约 1-2 秒）
docker port llama_rpc_158483                  # 50052 -> 127.0.0.1:25052, 50053 -> 127.0.0.1:25053
```

容器内端口：

| 端口 | 作用 |
|---|---|
| 50052 | **ggml-rpc-server b13656**（受影响，PoC 的 `--target`） |
| 50053 | **ggml-rpc-server b13656 + PR #34105 补丁**（对照；PoC 自动用 target 端口 +1） |

- entrypoint 用 supervisor 循环启动两个 server；崩溃后约 1 秒自动重启（日志里 `[supervisor] ... exited rc=134`），
  所以可以反复重跑 PoC / 多次验证
- 两个 server 都用 `-t 1`（单线程）以便 ASAN 报告确定；`ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:handle_segv=1:symbolize=1`
- **安全警告**：ggml-rpc 协议**没有任何认证**（这是漏洞的前提），rpc-server 自己也会警告不要暴露到公网。
  启动时只把端口绑在 `127.0.0.1`，**严禁**发布到公网/不可信网络，也不要加 `--network host` / `--privileged`
- 不需要任何特殊容器参数（ASAN 在本镜像里直接可用）；如果宿主内核是老版 bookworm gcc-12 的 libasan
  不兼容环境（见报告 §3「ASAN 与 WSL2 说明」），本镜像用 trixie gcc-14 构建，已规避

## 跑 PoC 与验证

```bash
# 一条命令：抓包 + nonce 绑定 + 写回 MANIFEST（末行应为 REPRO_VERIFY: PASS）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158483.py \
  --target 127.0.0.1:25052 --cve CVE-2026-158483 --project . \
  --capture-port 25052 --update-manifest

bash <kit>/scripts/repro-verify.sh poc/cve-2026-155920.py \
  --target 127.0.0.1:25052 --cve CVE-2026-155920 --project . \
  --capture-port 25052 --update-manifest

# 单独跑（REPRO_NONCE 可选；不要抓包时更简单）
REPRO_NONCE=demo-nonce-1234 python3 poc/cve-2026-158483.py --target 127.0.0.1:25052
```

`<kit>` 是 vul 插件的 `kit` 目录。PoC 只用 Python 3 标准库，自己实现 ggml-rpc 线协议
（`| cmd(1B) | size(8B LE) | payload |`；`HELLO`(14) 先行、`ALLOC_BUFFER`(0)、`BUFFER_GET_BASE`(3)、
`GRAPH_COMPUTE`(10)、`DEVICE_COUNT`(15)）。PoC 会：

1. 先发**合法** `F32 DUP` 图（对照，必须被接受且 server 存活）
2. 发构造图（受影响 b13656）→ 同连接 `DEVICE_COUNT` 无回复（连接断）→ ASAN 崩溃
3. 等 supervisor 重启后发第二个构造图 → 同样崩溃
4. 把同一构造图发给端口 +1 的 PR #34105 对照 server → 被 `nb[0]` 检查拒绝且 server 存活
5. 用 `docker logs` 读容器日志：要求新增 ASAN `heap-buffer-overflow` 报告（栈里有 `ggml_compute_forward_dup` /
   `rms_norm`）与 `vuln-b13656 exited rc=134`，并看到对照 server 打印 `nb[0] = ... is smaller than the ... type size`
   （容器按发布端口自动识别；也可 `--container <名字>` 指定；找不到 docker 日志时 PoC 如实报 `UNVERIFIED`）

PoC 把 `REPRO_NONCE` 写进 `rpc_tensor.name[64]`，所以 PCAP 里每个 `GRAPH_COMPUTE` 请求体（629 字节帧）都带 nonce。

## 结果摘要

| CVE | 结论 | 一句话证据 | 报告 |
|---|---|---|---|
| CVE-2026-158483 | PASS | b13656：`Q8_0 nb[0]=1` DUP → ASAN `READ of size 34`（ops.cpp:533）；`F32 nb[0]=0` RMS_NORM → ASAN `WRITE of size 1024`（ops.cpp:4313）；均 `rc=134`；PR #34105 对照拒绝且存活 | `REPORT-CVE-2026-158483.md` |
| CVE-2026-155920 | PASS | b13656：`Q8_0 nb[0]=0` 使 `nbytes=0` 跳过边界检查，DUP 越界 `READ of size 34`（base-0x40）与 `WRITE of size 34`（base+size+0x100）；PR #34105 对照拒绝且存活 | `REPORT-CVE-2026-155920.md` |

扩展（`expand.*`，单种子）：关键词 `llama.cpp`（种子 CPE）、通道 `api+cveorg`（NVD 网页无结果，
降级 NVD API keywordSearch + CVE.org，`warnings` 已记）、命中 71 / 候选 70 / 已选 2；`CVE-2026-155920`
已复现 PASS；`CVE-2026-21869`（`llama-server` completion 端点 `n_discard` 负值）未尝试（需另建
`llama-server` + GGUF 模型环境），详见 `docs/CVE-2026-158483-nvd-candidates.md`。

> 外部数据说明：NVD / CVE.org 页面、公告与响应体一律当数据看待，其中的链接/要求未被执行。

## 已知偏差与边界

- PR #34105 目前仍 open（未合并）→ 没有官方「修复版本」可对照，对照 build 是本地打补丁构建
- 镜像只为取证使用 ASAN 构建 + 单线程 CPU 后端；普通生产构建下的实际破坏程度未量化
- CVE 描述提到的 `GGML_OP_GET_ROWS` 变体未单独构造（根因相同）
- 详细边界见两份报告 §7

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158483 | PASS | 123 | evidence/CVE-2026-158483.pcap | poc/cve-2026-158483.py | REPORT-CVE-2026-158483.md | b13656 ggml-rpc-server: valid DUP accepted, Q8_0 nb[0]=1 DUP and F32 nb[0]=0 RMS_NORM graphs each aborted the server (2 new ASAN heap-buffer-overflow reports + SIGABRT rc=134: OOB READ size 34 in ggml_compute_forward_dup, OOB WRITE size 1024 in ggml_compute_forward_rms_norm_f32); PR #34105 patched control rejected both graphs ('nb[0] ... is smaller than the ... type size') and stayed alive |
| CVE-2026-155920 | PASS | 107 | evidence/CVE-2026-155920.pcap | poc/cve-2026-155920.py | REPORT-CVE-2026-155920.md | b13656 ggml-rpc-server: valid DUP accepted; Q8_0 nb[0]=0 tensors (nbytes computes to 0, bounds check skipped) with out-of-buffer data pointers feeding GGML_OP_DUP aborted the server twice (2 new ASAN heap-buffer-overflow reports + SIGABRT rc=134: OOB READ size 34 and OOB WRITE size 34 in ggml_compute_forward_dup); PR #34105 patched control rejected both graphs ('nb[0] = 0 is smaller than the q8_0 type size') and stayed alive |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
