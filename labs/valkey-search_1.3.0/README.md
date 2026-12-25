# valkey-search 1.3.0 —— CVE-2026-158720 复现镜像与交付

本目录交付一个可一键启动的 Docker 复现环境（镜像 tar）与 CVE-2026-158720
（CWE-674 无控递归：valkey-search 1.1.0–1.3.0 的 `FT.AGGREGATE ... APPLY` / `FILTER`
表达式遇到长操作符链时，`Dyadic::Evaluate()` 按操作符个数递归求值，绕过
`search.query-string-depth` 的括号深度限制，最终栈溢出导致 valkey-server 段错误退出）
的完整证据链。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-158720.md`
- PoC：`poc/cve-2026-158720.py`
- 证据：`evidence/CVE-2026-158720.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-158720-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`valkey-search:1.3.0`
- digest：`sha256:4a3bba7e551ccaadf71872715b79bdd90b7d46bb955d3404bb65edcd5b792102`
- 交付 tar：项目根 `*.tar`（`tar_bytes=176275456`、`tar_sha256=6da8be56159e8fe1bed7fd39b8d539e33ebfc6b057a61744b58cef087bdc1584`；以 `MANIFEST.json` 为准）
- 内容：`docker.1ms.run/valkey/valkey:9.1.0`（Valkey 9.1.0）+ 从官方 valkey-search 源码
  tag `1.3.0`（commit `e2f9803`）构建的模块 `/opt/valkey-search/libsearch.so`；配置
  `/etc/valkey/valkey.conf` 中 `loadmodule /opt/valkey-search/libsearch.so`。仅加载 search 模块，
  未加载 JSON 模块。
- 构建材料（Dockerfile / `valkey.conf` / `build_module.sh` 构建脚本）已由交付清理归档到兄弟目录
  `valkey-search_1.3.0_build/`（不在交付目录内）；重建步骤见下文「重建镜像」。

## 导入与校验

```bash
sha256sum *.tar        # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对比
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'valkey-search:1\.3\.0$' | head -1)
echo "$IMG"
docker image inspect "$IMG" --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对比
```

## 启动

```bash
docker run -d --name valkey-search-repro -p 127.0.0.1:16379:6379 "$IMG"
docker port valkey-search-repro          # 6379/tcp -> 127.0.0.1:16379
```

- 容器内端口：`6379/tcp`（Valkey RESP 协议）。
- 若用 `-P` 随机映射端口，每次重建端口都会变，务必用 `docker port` 现查。
- 默认**无认证**（`protected-mode no`、未设置密码 / ACL），无 TLS。仅供隔离实验环境使用，
  **严禁暴露公网或不可信网络**。

## 一键验证

```bash
docker exec valkey-search-repro valkey-cli PING
# PONG
docker exec valkey-search-repro valkey-cli MODULE LIST
# 列表中应有 name=search（模块加载成功）
docker exec valkey-search-repro valkey-cli FT.CREATE idx ON HASH PREFIX 1 doc: SCHEMA n NUMERIC
# OK
docker exec valkey-search-repro valkey-cli HSET doc:1 n 1
# (integer) 1
docker exec valkey-search-repro valkey-cli FT.AGGREGATE idx '*' APPLY '1+1+1' AS x
# 对照：短链正常返回 1 行，x=3
```

触发漏洞（会让 valkey-server 段错误退出，容器 Exited (139)）：

```bash
REPRO_NONCE=manualcheck01 python3 poc/cve-2026-158720.py --target 127.0.0.1:16379
docker ps -a --filter name=valkey-search-repro     # 状态 Exited (139)
```

PoC 会先做对照（PING / ECHO nonce / 建索引与文档 / 100 项短链求值 = 100 /
1200 层括号嵌套被 `search.query-string-depth` 拒绝），再发送 150000 项 `1+1+…+1`
的 `FT.AGGREGATE ... APPLY` 触发崩溃，最后确认端口不再响应。触发后容器已死，
需要 `docker rm -f valkey-search-repro` 后重新 `docker run`。

完整证据复跑（自动抓包 + nonce 校验 + 回写 MANIFEST，需要 vul kit 脚本）：

```bash
"$KIT/scripts/repro-verify.sh" poc/cve-2026-158720.py --target 127.0.0.1:16379 \
    --cve CVE-2026-158720 --capture-port 16379 --update-manifest
```

## 漏洞原理与修复

- 组件：valkey-search 1.3.0 `src/expr/expr.cc` 的 `Compiler::DoDyadic()` 与 `Dyadic::Evaluate()`。
- 解析：`DoDyadic()` 用 `while` 循环解析同一优先级的 `+` 链，每读到一个操作符就执行
  `lvalue = make_unique<Dyadic>(lvalue, rvalue, ...)`，把表达式变成 N 层左嵌套的 `Dyadic` 树。
- 求值：`Dyadic::Evaluate()` 先递归 `lexpr_->Evaluate(...)`，再递归 `rexpr_`，因此 N 项链求值
  需要 N 层 C++ 栈帧；N 足够大（PoC 用 150000，约 300 KB 表达式）时栈溢出 SIGSEGV。
  析构 N 层 `unique_ptr` 链同样递归（触发点可在求值或销毁时）。
- 限制被绕过：配置 `search.query-string-depth`（默认 1000）只在 `Primary()`（括号嵌套 /
  子表达式）里 `DepthGuard` 计数；操作符链在 `DoDyadic()` 循环里不经过 `Primary` 递归，
  所以长操作符链不受该限制（PoC 里对照：1200 层括号 `((((1))))` 会被拒绝，返回
  "Expression too complex"，而 150000 项的 `1+1+…` 被接受并打崩服务端）。
- 修复：上游 PR #1833 / commit `7d2aaf2`（`fix(expr): evaluate left-associative operator chains
  in a loop`）把同一优先级的一整条链存为 `Dyadic::Steps` 列表，`Evaluate()`/`Dump()` 循环遍历，
  不再按操作符个数递归；默认 8 MB 栈下 1,000,000 项链也能求值。

### 对照（本机验证，不随交付）

- 对照镜像：`valkey-search-fixed:1.3.0`（本地构建，不随交付）：同一 valkey 9.1.0 基础镜像，
  模块替换为 valkey-search 1.3.0 + 上游修复 commit `7d2aaf2`（#1833，仅 `src/expr/expr.cc`
  一个文件）重新编译的 `libsearch.so`。
- 同一 PoC 在对照镜像（digest `sha256:de86d92730856e6c566e7420ef7519fd05700c0e7faba2f1f73d3facf7939fe5`，本地构建、不随交付）上的结果：对照组全部通过，但 150000 项 `+` 链在 0.54 s 内正常求值为 `150000`（reply `1 y 150000`），服务未崩溃、随后 PING 正常，PoC 判定 FAIL（not reproduced）。

## 重建镜像（build script）

构建材料归档在 `valkey-search_1.3.0_build/`。重建镜像的两步：

1）从源码构建 `libsearch.so`（valkey-search tag 1.3.0 = commit e2f9803）：

```bash
git clone https://github.com/valkey-io/valkey-search.git vs130
git -C vs130 checkout 1.3.0            # tag 1.3.0 -> commit e2f9803
# 依赖：Ubuntu 24.04 + build-essential cmake ninja-build pkg-config libssl-dev
#       libsystemd-dev python3 + valkey-search 官方 deps 包（解到 /opt/valkey-search-deps）
cd vs130
CMAKE_EXTRA_ARGS="-DBUILD_UNIT_TESTS=OFF -DCMAKE_CXX_FLAGS_RELEASE=-O2 -DCMAKE_C_FLAGS_RELEASE=-O2 -DCMAKE_CXX_FLAGS=-DNDEBUG -DCMAKE_C_FLAGS=-DNDEBUG" \
  ./build.sh --jobs=5
# 产物：vs130/.build-release/libsearch.so
# 注：构建时去掉了 cmake/Modules/valkey_search.cmake 里的 -gdwarf-5/-gz=zlib 调试信息选项
#     并改用 -O2 以适配 7 GB 内存构建机；未改动任何功能源码。
```

2）打包镜像（构建上下文 `stage/docker/` 内含 `Dockerfile`、`valkey.conf`、`libsearch.so`）：

```dockerfile
FROM docker.1ms.run/valkey/valkey:9.1.0
COPY libsearch.so /opt/valkey-search/libsearch.so
COPY valkey.conf /etc/valkey/valkey.conf
EXPOSE 6379
CMD ["valkey-server", "/etc/valkey/valkey.conf"]
```

```bash
docker build -t <image_prefix>/valkey-search:1.3.0 stage/docker
```

`/etc/valkey/valkey.conf`：

```conf
bind 0.0.0.0
protected-mode no
port 6379
dir /data
save ""
appendonly no
daemonize no
loglevel notice
loadmodule /opt/valkey-search/libsearch.so
```

（`<image_prefix>` 为内部仓库前缀，按构建环境的 `config.json` 的 `image_prefix` 填写；交付 tar
导入后的实际镜像名用 `docker images` 自发现。）

## 已知现象

- 启动后模块自动加载；`MODULE LIST` 里有 `search`。日志中可见 `Module 'search' loaded ...`。
- `search.reader-threads` / `search.writer-threads` 默认等于宿主机物理核数，大宿主机上会创建
  较多线程，属正常现象。
- 容器内无持久化（`save ""`、`appendonly no`），重启即空数据。
- 未加载 JSON 模块，故只演示 HASH 索引；PoC 不依赖 JSON。
- 触发后容器 `Exited (139)` 是漏洞复现的预期现象，不是镜像损坏。

## 扩展复现（NVD / CVE.org 关键词检索）

按 `expand.*` 配置（NVD + CVE.org，`max_candidates=5`，`same_product_only=true`，`av_network_only=true`，`auto_reproduce=true`）执行：

- 命令：`nvd-search.sh --seed CVE-2026-158720 --project . --out work/nvd-search-CVE-2026-158720.json --write-doc docs/CVE-2026-158720-nvd-candidates.md`
- 关键词：`valkey-search`（来源 CPE）；通道 `api+cveorg`；警告：NVD 网页搜索未解析出 CVE 链接，回退 NVD API keywordSearch；用 CVE.org 种子详情补全 CPE（fail-open，不影响种子交付）。
- 命中 3 条、候选 2 条、已选 1 条：
  - `CVE-2026-148946` —— selected（same-product / av:N / version=match）→ **已复现 PASS**：`poc/cve-2026-148946.py`、`evidence/CVE-2026-148946.pcap`（102 帧）、`REPORT-CVE-2026-148946.md`。Scanner::PopDouble 数值字面量解析时间随 N 二次增长（50k 叶子 0.124s → 100k 0.437s → 200k 1.676s；同长度字符串对照 0.003s），200k 解析期间第二连接 PING 被阻塞 1.374s（主线程 DoS）。
  - `CVE-2026-21441` —— skipped（other-product，urllib3）
- 候选文档：`docs/CVE-2026-158720-nvd-candidates.md`（含完整候选表与复现结果）。

## 边界（本环境不展示 / 不覆盖什么）

- 仅覆盖 valkey-search **1.3.0**（受影响）+ Valkey 9.1.0；不覆盖 valkey-search 1.1.0/1.2.0
  （公告受影响范围同为 1.1.0–1.3.0，但未在本环境验证）及其它 Valkey 版本。
- 修复对照（1.3.0 + #1833）只在本机做过差分验证，**不随交付**；上游修复版本（main 分支）未在
  本交付中打包。
- 本环境只做 `FT.AGGREGATE ... APPLY` 触发（公告另提到 FILTER，同一 `Dyadic` 代码路径，未单独演示）。
- 无认证/无 TLS 是实验配置，不是 valkey-search 的默认生产配置。
- 动态复现结论以 `repro-verify.sh` 实测为准；本 README 的状态表由 `MANIFEST.json` 生成。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158720 | PASS | 71 | evidence/CVE-2026-158720.pcap | poc/cve-2026-158720.py | REPORT-CVE-2026-158720.md | valkey-server crashed on FT.AGGREGATE APPLY with 150000-term '+' chain (connection lost, PING failed after trigger (connection refused/reset)); small 100-term chain returned 100 and 1200-deep parentheses rejected at depth limit 1000 |
| CVE-2026-148946 | PASS | 102 | evidence/CVE-2026-148946.pcap | poc/cve-2026-148946.py | REPORT-CVE-2026-148946.md | Scanner::PopDouble FT.AGGREGATE APPLY parse time grows quadratically: 50k leaves=0.124s, 100k=0.437s (x3.5), 200k=1.676s (x3.8; 50k->200k x13.5); same-length string literal=0.003s; PING from a second client blocked 1.374s during the 200k parse (main thread DoS) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
