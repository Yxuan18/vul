# ESPnet 202609.post1 —— 漏洞复现交付（CVE-2026-160569）

本目录是交付根目录。包含一个基于官方 `espnet==202609.post1`（受害）与 `espnet==202609.post2`
（修复版对照）的复现镜像（`role=repro`，单容器内含两个 VocoderStudio 实例）和一条漏洞的复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-160569`（种子，CVSS 8.8 HIGH，CWE-502）：ESPnet before 202609.post2 的
  `ParallelWaveGANPretrainedVocoder` 用 `yaml.load(f, Loader=yaml.Loader)` 解析 ParallelWaveGAN
  vocoder 的 `config.yml`，恶意的 vocoder bundle（含 `!!python/object/apply:...` 等 Python 标签）在
  受害者加载模型时执行任意代码。官方修复（202609.post2）改为 `yaml.safe_load(f)`。

交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、
`verified_on`、瘦身审计）。三件套：`poc/cve-2026-160569.py`、`evidence/CVE-2026-160569.pcap`、
`REPORT-CVE-2026-160569.md`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160569 | PASS | 51 | evidence/CVE-2026-160569.pcap | poc/cve-2026-160569.py | REPORT-CVE-2026-160569.md | espnet 202609.post1 /api/load accepted a config.yml starting with !!python/object/apply:builtins.eval; yaml.load(f, Loader=yaml.Loader) executed the payload command and returned fs='PWNED-RV-807a735d2b061a7adec98e63\|e74535dc-9eff-4831-9c3c-83f02cbac30f' (run nonce + runtime UUID) while benign config gave fs=24000; fixed 202609.post2 rejected the same bundle HTTP 422 ConstructorError 'could not determine a constructor for the tag tag:yaml.org,2002:python/object/apply:builtins.eval' with no execution |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
ls -l *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'espnet:202609.post1-w018$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`espnet:202609.post1-w018` 这段仓库名:版本（唯一后缀 `w018`），导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f w018_espnet_repro >/dev/null 2>&1 || true
docker run -d --name w018_espnet_repro \
    -p 127.0.0.1:18310:8080 -p 127.0.0.1:18311:8081 "$IMG"
# 等就绪（约 2-3 秒内两个实例都起来）
curl -sS --noproxy '*' http://127.0.0.1:18310/health
curl -sS --noproxy '*' http://127.0.0.1:18311/health
```

容器内两个实例共用同一份 `app.py`（VocoderStudio 服务），仅 `PYTHONPATH` 不同：

| 宿主端口（本实验固定映射） | 容器端口 | 引擎 | 角色 |
|---|---|---|---|
| 127.0.0.1:18310 | 8080 | espnet **202609.post1** | **受害目标**（CVE-2026-160569 在此复现） |
| 127.0.0.1:18311 | 8081 | espnet **202609.post2**（官方修复版） | 修复版对照 |

服务以非 root 用户 `vocoder`（uid=10001）运行；接口：

- `GET /` / `GET /health` —— `{"status":"ok","service":"VocoderStudio","engine":"espnet2","role":...,"version":...}`
- `GET /api/example` —— 默认 benign bundle 的 `config.yml` 文本（采样率 24000 的极小 ParallelWaveGANGenerator）
- `POST /api/load` —— JSON `{"config_yml": "<text>", "model_b64": "<可选 base64 模型>"}`
  - 把 config.yml 与 vocoder.pkl 写进临时目录后调用上游
    `espnet2.tts.utils.ParallelWaveGANPretrainedVocoder(model_file, config_file)`
  - 成功返回 HTTP 200：`{"ok": true, "role": ..., "version": ..., "fs": "...", "fs_type": "...",
    "vocoder_class": "...", "normalize_before": false}`
  - 加载异常（如修复版 `ConstructorError`）返回 HTTP 422：`{"ok": false, "error": "<ExcType>: <msg>",
    "traceback_tail": [...]}`

无默认口令/账号（服务无鉴权）；`/opt/vocoder_lab/model.pkl` 与 `benign_config.yml` 是镜像构建时用
`parallel_wavegan==0.6.1` 生成的极小 ParallelWaveGANGenerator 权重与对应配置（benign 对照用）。

## 一键验证

```bash
# 跑 PoC（不经 repro-verify 时 nonce 用占位串；正式证据用 repro-verify，见报告 §4）
REPRO_NONCE=manualtest python3 poc/cve-2026-160569.py --target http://127.0.0.1:18310
# 末行应为：REPRO_VERDICT: PASS ...

# 正式复现 + 抓包 + nonce 绑定 + 回写 MANIFEST
bash <插件根>/kit/scripts/repro-verify.sh poc/cve-2026-160569.py \
    --target http://127.0.0.1:18310 --cve CVE-2026-160569 --project . \
    --capture-port 18310 --iface lo --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 行为摘要：两端 `/health` 核对版本（202609.post1 受害 / 202609.post2 对照）→ benign config.yml 在
两端都正常加载（fs=24000）→ 恶意 config.yml（顶层 `!!python/object/apply:builtins.eval`）发到受害
实例，返回 200 且 `fs="PWNED-<nonce>|<运行期 UUID>"`（payload 在 `yaml.load` 时执行 `sh -c` 输出）→
同一恶意 bundle 发到修复版返回 422 `ConstructorError`、无 `fs` → 再发 benign 确认服务仍正常。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`；before 1,421,101,637 bytes → after 958,980,416 bytes（见 MANIFEST `image.slimming`）
- 手段：`pip install --no-cache-dir`、CPU-only torch wheel（无 CUDA/nvidia 负载）、移除
  pip/ensurepip 与 `__pycache__`、删除 numpy/scipy/h5py/torch/setuptools 的测试目录与
  idlelib/lib2to3/pydoc_data、非 root 用户运行；镜像内同时带受影响的 202609.post1 与修复的
  202609.post2 两份 `espnet2` 树（对照实例用）

## 已知现象（不是镜像坏了）

- 首次请求（benign 加载）较慢（约 3 秒，torch 首次建模型）；之后同类请求约 0.03 秒。PoC 超时
  默认 30 秒，足够。
- 修复版（18311，espnet 202609.post2）对带 Python 标签的 config.yml 返回 HTTP 422
  `ConstructorError: could not determine a constructor for the tag 'tag:yaml.org,2002:python/object/apply:builtins.eval'`；
  这是**预期行为**（修复版拦住了），不是服务故障。
- 抓包的是宿主 18310（受害实例）；18311 对照实例流量不在 BPF `tcp port 18310` 内，其结论来自 PoC
  stdout（报告 §5.2 / §6 有原文）。想看对照流量可另用 `--capture-port 18311` 或
  `--capture-filter "tcp port 18310 or tcp port 18311"`。
- `ParallelWaveGANPretrainedVocoder` 的 `__init__` 对 `load_model` 返回的模型调用
  `remove_weight_norm()`（parallel_wavegan 0.6.1 会打印一条 `torch.nn.utils.weight_norm` 的
  FutureWarning），不影响功能。
- `repro-verify.sh --update-manifest` 不会覆盖已存在的 `verified_on`；本交付 `verified_on` 已对齐最终镜像
  digest（`sha256:8ca65b99…`）。重跑验证若换了镜像/重建镜像，请同步更新 `verified_on`。

## 安全声明

- 该镜像是**故意包含漏洞的靶场**：18310 上的 espnet 202609.post1 在解析 vocoder 的 `config.yml` 时使用
  完整 `yaml.Loader`，加载恶意的 `config.yml` 即执行任意 Python。18311 是修复版对照（仅供验证，
  不要当生产用）。
- 默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0` 或发布到公网/不可信网络。
- 做完实验请 `docker rm -f w018_espnet_repro`。

## 这个环境不展示什么（边界）

- 不是 ESPnet 官方服务：VocoderStudio 是为复现搭的最小 HTTP 实验服务，等价于任何把 vocoder
  bundle 交给 `ParallelWaveGANPretrainedVocoder` 加载的 TTS 应用。
- 未安装完整 espnet 依赖（librosa/soundfile/torchaudio/torch_complex/espnet2.gan_tts 等），因此**未测**
  经 `espnet2.tasks.tts.TTSTask.build_vocoder_from_file` / Text2Speech demo 的端到端路径；本服务直接
  调用漏洞所在的 `espnet2.tts.utils.ParallelWaveGANPretrainedVocoder`（与 tts.py 第 399 行同一类同一
  构造参数）。
- 只验证了 202609.post1（受害）与 202609.post2（对照）；未测 202609、202609.post1 之前版本之外的其他
  版本，也未测 `parallel_wavegan` 的其他模型类型/分支。
- 每份报告的「没测 / 未成功的部分」有更细的清单（`REPORT-CVE-2026-160569.md` §7）。
