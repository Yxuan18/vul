# Amazon Deep Java Library (DJL) 0.38.0 漏洞复现环境（CVE-2026-158040 / CVE-2026-129266）

一个最小 Docker 镜像：里面是一个用 DJL `Criteria` API 加载模型包（zip）的 HTTP 服务，同时装了
**受影响版 DJL 0.38.0** 和 **修复版 DJL 0.39.0** 的 `ai.djl:api`，用环境变量 `DJL_VERSION` 切换。
复现两条 DJL `< 0.39.0` 的漏洞：

- `CVE-2026-158040`（CVSS 9.8 CRITICAL）：模型包内自带的预编译 Java 类 / JAR 在加载模型时被执行 → 任意代码执行。
  详见 `REPORT-CVE-2026-158040.md`。
- `CVE-2026-129266`（CVSS 7.5 HIGH，扩展复现候选）：恶意模型包元数据（`synsetUrl=file://…` /
  `synsetFileName=/…`）导致 DJL 读取任意本地文件并把内容作为分类标签返回。详见 `REPORT-CVE-2026-129266.md`。

## 交付物

| 路径 | 说明 |
|---|---|
| `djl_0.38.0.tar` | 镜像 tar（`docker load` 导入；sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`） |
| `poc/cve-2026-158040.py` | CVE-2026-158040 的 PoC（自建模型包 zip，内嵌 payload class 字节） |
| `poc/cve-2026-129266.py` | CVE-2026-129266 的 PoC（自建 PNG 与 4 个模型包） |
| `evidence/CVE-2026-158040.pcap` | 实测 pcap（帧数/sha256/nonce 见 `MANIFEST.json`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`） |
| `evidence/CVE-2026-129266.pcap` | 同上 |
| `REPORT-CVE-2026-158040.md`、`REPORT-CVE-2026-129266.md` | 每条漏洞的复现报告（环境/步骤/证据/对照/边界） |
| `docs/CVE-2026-158040-nvd-candidates.md` | 扩展检索候选文档（NVD + CVE.org） |
| `MANIFEST.json` | 交付清单（schema=1）：镜像 digest、tar 校验和、每条 CVE 的 verdict/证据/nonce |

## 导入与启动

```bash
# 1) 导入镜像（校验和以 MANIFEST.json 的 image.tar_sha256 / tar_bytes 为准）
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0.38.0$' | head -1)

# 2) 受影响版本（DJL 0.38.0）
docker run -d --name djl038 -e DJL_VERSION=0.38.0 -P "$IMG"
# 3) 修复版对照（DJL 0.39.0）
docker run -d --name djl039 -e DJL_VERSION=0.39.0 -P "$IMG"

# 4) 查端口（-P 每次重新分配宿主端口，必须现查）
docker port djl038 8080/tcp       # 例：0.0.0.0:33082
docker port djl039 8080/tcp       # 例：0.0.0.0:33083
P038=$(docker port djl038 8080/tcp | head -1 | sed 's/.*://')
P039=$(docker port djl039 8080/tcp | head -1 | sed 's/.*://')

# 5) 一键验证
curl -sS --noproxy '*' "http://127.0.0.1:$P038/health"
#   -> {"service":"djl-model-loader","djl_api_version":"0.38.0","status":"ok",...}
```

> 访问宿主机映射端口请加 `--noproxy '*'`（或确保 no_proxy 含 127.0.0.1），否则可能被宿主代理劫持。

服务接口（容器端口 8080，以非 root 用户 `djl` uid 10001 运行）：

| 方法与路径 | 说明 |
|---|---|
| `GET /`、`GET /health` | 服务信息，含 `djl_api_version` |
| `POST /models/load` | 请求体 = 模型包 zip；可选头 `X-Model-Name`、`X-Repro-Nonce`。用 DJL `Criteria` 加载；成功后模型保留供 predict |
| `POST /models/predict` | 请求体 = 图片字节（`Content-Type: image/png`）；对最近加载的模型预测并返回 DJL 的 `Output`（JSON） |
| `GET /markers/<name>` | 读取 `/app/work/markers/<name>`（CVE-2026-158040 的 payload 把 RCE 证据写在这里） |
| `GET /last-load` | 最近一次加载结果 JSON |

环境变量：`DJL_VERSION`（`0.38.0` 默认 / `0.39.0`）、`PORT`（默认 8080）、`APP_HOME`（默认 `/app`）、
`DJL_CACHE_DIR`（默认 `/app/work/djl-cache`）、`DJL_OFFLINE`（默认 true）、`OPT_OUT_TRACKING`（默认 true）。
镜像内还有 `DJL_LOAD_BUNDLED_CLASSES`、`DJL_ALLOW_INSECURE_URL`、`DJL_ALLOW_FILES_OUTSIDE_MODEL_DIR`
等 DJL 自己的开关，可用 `docker run -e ...` 追加，用来演示 0.39.0 的 opt-in / 覆盖行为。

## 一键复跑验证（需要 kit 脚本时）

```bash
# 两个容器都起着（见上），然后：
POC_FIXED_TARGET="http://127.0.0.1:$P039" bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158040.py \
    --target "http://127.0.0.1:$P038" --cve CVE-2026-158040 --project . --capture-port "$P038"
POC_FIXED_TARGET="http://127.0.0.1:$P039" bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-129266.py \
    --target "http://127.0.0.1:$P038" --cve CVE-2026-129266 --project . --capture-port "$P038"
```

不依赖 kit 也可以直接跑 PoC（`--fixed-target` 可省略）：

```bash
python3 poc/cve-2026-158040.py --target 127.0.0.1 --port "$P038" --fixed-target 127.0.0.1 --fixed-port "$P039"
python3 poc/cve-2026-129266.py --target 127.0.0.1 --port "$P038" --fixed-target 127.0.0.1 --fixed-port "$P039"
```

PoC 的约定：末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；如果设置了 `REPRO_NONCE` 环境变量，
它会把 nonce 放进每个请求的 `X-Repro-Nonce` 头（证据绑定用），并校验 payload / 泄露内容里带的是同一个 nonce。

## 已知现象（不是坏了）

- **`GET /health` 的 `djl_api_version` 取决于 `DJL_VERSION`**：同一镜像跑 0.39.0 时是 `0.39.0`。
- **镜像里没有原生深度学习引擎**：服务注册了一个极小的 `ShimEngine`（+ 内存 `ShimNDArray`），
  `Criteria.optBlock(Blocks.identityBlock())`。因此 `POST /models/predict` 的 `probability` 是像素值（255），
  不是真实推理分数——这不影响漏洞复现（两条漏洞都在模型加载 / 元数据处理路径上）。
- **CVE-2026-158040 的 pcap 里最后一条 `POST /models/load`（jar 变体）只有请求没有响应**：抓包在 PoC
  退出时立即停止，dumpcap 还没把最后的响应落盘；PoC 侧确实收到了 200（见 PoC 输出与报告 §5.1）。
- **`MAP.tsv` 的 nonce 与 `MANIFEST.json` 的 nonce 不同**：前者是 `capture-pcap.sh start` 生成的抓包会话标识，
  后者是 `repro-verify.sh` 本次运行的 nonce（PCAP 里能检索到）；门禁以 MANIFEST nonce 为准。
- **0.39.0 上 `synsetFileName=/abs/path` 的包能 load 成功，但 predict 会失败**（报
  `File is outside the model directory`）：修复发生在预测阶段的 `getArtifact` 解析，不是加载阶段。
- **`/app/secrets/app-secret.env` 是演示用的假凭据**（0600，属主 `djl`）：它只用于证明"能读进程可访问的任意文件"，
  不是真实秘密。

## 安全声明

- 本镜像仅用于**本地受控环境**的漏洞复现与验证。服务没有任何认证，`POST /models/load` 会加载任意模型包
  （这本身就是漏洞点），**严禁把 `-P` 映射出的端口暴露到公网或不可信网络**。
- 容器以非 root 用户 `djl` 运行、不申请额外权限（无 `--privileged`/`--cap-add`/`--device`）；如需进一步隔离，
  请自行加 `--network none` 或只绑定 `-p 127.0.0.1::8080`。
- `DJL_OFFLINE=true` 默认关闭 DJL 的联网与遥测（`OPT_OUT_TRACKING=true`）。

## 这个环境不展示什么（边界）

- **不是 DJL Serving 本身**：没有部署 `djl-serving` 发行包 / DJL Spring Boot 等服务，只是一个调用
  `Criteria` 模型加载 API 的最小服务；两条漏洞的调用链在 `ai.djl:api` 原版 jar 里（未改动）。
- **没测 0.7.0 ~ 0.36.x 老版本**（CVE-2026-158040 的影响范围是 `>= 0.7.0 AND < 0.39.0`）：只装了 0.38.0 和 0.39.0。
- **没测 CVE-2026-129266 的其他参数入口**（`encoder`、`clipModelPath`、HuggingFace tokenizer 的
  `tokenizerPath` 等）：它们需要 PyTorch / tokenizers 扩展与模型文件，本镜像没装；只验证了
  `synsetUrl` 与 `synsetFileName`。
- **`CVE-2026-158040` 没测 `.java` 源码动态编译路径**（`DJL_COMPILE_JAVA`，0.38.0 默认已禁止）、
  没测 `translator` / `blockFactory` 参数显式点名包内类的路径。
- **文件读取受服务账号权限限制**（uid 10001），未演示读 root-only 文件。
- **版本口径**：CVE-2026-129266 的 CVE 记录写修复 0.39.0，而 GHSA-xf3w-qp3m-fp62 页面写 patched 0.40.0；
  实测 0.39.0 的 `ai.djl:api` jar 已含修复（见报告 §5.3）。

## 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158040 | PASS | 77 | evidence/CVE-2026-158040.pcap | poc/cve-2026-158040.py | REPORT-CVE-2026-158040.md | DJL 0.38.0 loaded bundled class from model package (translator=evil.EvilTranslator) and executed static initializer: marker shows uid=10001 and nonce=RV-0999b194a3203eab8e0084f5; fixed 0.39.0 control blocked it |
| CVE-2026-129266 | PASS | 111 | evidence/CVE-2026-129266.pcap | poc/cve-2026-129266.py | REPORT-CVE-2026-129266.md | DJL 0.38.0 read /app/secrets/app-secret.env and /etc/passwd through the crafted model package (synsetUrl=file:// and synsetFileName=<abs>) and returned the file contents as classification class names; 0.39.0 refused both |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
