# keras 3.12.2 —— 复现镜像 + CVE-2026-14284 复现交付

本目录是交付根目录。包含一个基于 PyPI `keras==3.12.2` 的最小可复现环境（`role=repro`，一个模拟
「模型配置接入」的最小 HTTP 服务）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-14284`（CWE-94，CVSS 3.1 **9.8 CRITICAL**）：`keras.Model.from_config()` /
  `keras.Sequential.from_config()` 反序列化恶意模型配置时，**缺少 `module` 键**的 `Lambda` 层配置
  会被路由到 legacy 反序列化器（`keras/src/legacy/saving/saving_utils.py::model_from_config`），
  而 `Lambda.from_config()` 内部的 `safe_mode = safe_mode or serialization_lib.in_safe_mode()`
  在没有 `SafeModeScope` 时得到 `None`（falsy），屏障不生效 —— `python_utils.func_load()` 用
  `marshal.loads()` 把攻击者的 Python 字节码还原成函数，并在模型构图调用该层时执行（RCE）。
  受影响：keras < 3.12.3 与 < 3.15.0；修复 commit
  `55888d3becbdbb45dc16a55b489900f911e2dde5`（3.12.3 起 fail-closed）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-14284.md`
- PoC：`poc/cve-2026-14284.py`
- 证据：`evidence/CVE-2026-14284.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-14284-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 12 / 候选 11 / 已选 0；
  另含同产品 `CVE-2026-13123` 的候选说明）
- 镜像 tar：`keras_3.12.2.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-14284 | PASS | 82 | evidence/CVE-2026-14284.pcap | poc/cve-2026-14284.py | REPORT-CVE-2026-14284.md | keras 3.12.2 的 Model.from_config / Sequential.from_config 对缺 module 键的 Lambda 配置走 legacy 反序列化，safe_mode 为 None(falsy) 被绕过，目标进程执行 id/uname/passwd 并回显 uid=0(root) 与 KERAS-RCE-MARKER-14284；对照 C1 正常 200、C2 带 module 键被 SafeModeScope 拦下、C3 修复版 3.12.3 被拦下 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i keras_3.12.2.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.12.2$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `keras:3.12.2` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `python:3.12-slim`（经本机加速器 `docker.1ms.run` 拉取）。
- `pip install keras==3.12.2 scipy jax` —— keras 3 不绑后端，本镜像用 **numpy 后端**
  （`KERAS_BACKEND=numpy`，不装 tensorflow/torch）；`scipy` 与 `jax` 是 keras 3.12.x 的 numpy 后端
  自身的导入依赖（`keras/src/backend/numpy/linalg.py` 要 scipy、`keras/src/backend/numpy/math.py`
  要 `keras.src.backend.jax.math`，只需 jax 可导入，不启用 jax 后端）。镜像内实测 keras 3.12.2、
  Python 3.12.16、numpy 2.5.5，进程用户 root。
- `/opt/app/server.py`：极简「模型配置接入服务」（标准库 `http.server` + keras），模拟一类常见应用：
  把调用方提交的模型配置 JSON 交给 `keras.Model.from_config()` / `keras.Sequential.from_config()` 还原。
  - `GET /health` → `{"status":"ok","service":"keras-model-ingest","keras":"3.12.2","backend":"numpy"}`
  - `POST /api/v1/models/from-config` → body `{"kind": "model"|"sequential", "config": {...}}`；
    成功 200（返回层摘要），异常 400（返回 `error` 原文与 `traceback_tail` 末 1600 字符）。
- 镜像默认 `APP_PORT=8080`，`CMD ["python3", "/opt/app/server.py"]`，`EXPOSE 8080`（无认证）。
- 构建材料（`Dockerfile`、`server.py`、`gen_payload.py`）不在交付目录，已归档到兄弟目录
  `keras_3.12.2_build/docker/`（可重跑构建，见 `keras_3.12.2_build/docker/`）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`、无认证：

```bash
docker run -d --name keras14284-vuln -p 127.0.0.1:18321:8080 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18321/health
```

（`-p 127.0.0.1:<宿主端口>:8080` 只绑本机回环，比 `-P` 更收敛；端口可自选一个空闲端口。）

修复版对照（可选，不在交付镜像内）：用归档的 `Dockerfile` 以 `--build-arg KERAS_VERSION=3.12.3`
构建，标签自定（例如 `<prefix>/keras:3.12.3-fixed`），同样 `-p 127.0.0.1:<端口>:8080` 启动。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
cd <交付目录>
KERAS_FIXED_TARGET=http://127.0.0.1:<修复版端口> bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-14284.py --target http://127.0.0.1:<vuln端口> --cve CVE-2026-14284 \
    --capture-filter "tcp port <vuln端口> or tcp port <修复版端口>" --iface lo \
    --project "$PWD" --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（无 `KERAS_FIXED_TARGET` 时跳过对照 C3）：

```bash
REPRO_NONCE=manual-nonce-01 KERAS_FIXED_TARGET=http://127.0.0.1:<修复版端口> \
    python3 poc/cve-2026-14284.py --target http://127.0.0.1:<vuln端口>
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

## 默认凭据

**无认证**——`server.py` 是复现靶，不带任何认证机制；漏洞的前提是应用把不可信的模型配置交给
`from_config()`。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`POST /api/v1/models/from-config` 对恶意配置返回 HTTP 400 而不是 200**：这是复现靶的设计 ——
   被拦下的配置（安全模式报错）与被执行的配置（`RuntimeError: KERAS_RCE_OUTPUT ...`）都是 400，
   判定看**响应体**：含 `KERAS_RCE_OUTPUT` / `uid=0(root)` / `KERAS-RCE-MARKER-14284` 才是代码执行。
2. **为什么 PoC 把恶意字节码挂在 Lambda 的 `output_shape` 而不是 `function`**：
   `Lambda.compute_output_shape()` 对 `_output_shape is None` 的默认形状推断包了裸 `except:`，
   会把它调函数时的异常吞成 `NotImplementedError`（看不到命令输出）；而 `callable(self._output_shape)`
   分支不吞异常，命令输出能随异常原文回到响应里。两条路径都是同一个 legacy 反序列化 / `func_load`
   入口，`safe_mode` 绕过条件完全相同（对照 C2 用同一份字节码验证）。
3. **字节码与 Python 版本绑定**：`PAYLOAD_CODE_B64` 是 Python 3.12.16 生成的 marshalled code object；
   换解释器版本需用归档的 `gen_payload.py` 在目标镜像内重新生成并替换 PoC 里的常量。
4. **镜像约 721MB / tar 约 698MB**：主要体积来自 `scipy` + `jaxlib`（numpy 后端依赖）。
5. **`GET /health` 以外路径 404**；`POST` 非上述路径 404。

## 安全声明（必读）

该镜像**默认无认证地暴露一个会把请求体 JSON 交给 `keras.*.from_config()` 反序列化的 HTTP 服务**，
进程为 root，且这正是被复现的漏洞面：任何能访问 8080 的客户端都可以让容器内执行任意 Python 代码。
`docker run -P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、办公网或
任何不可信网络。** 用完及时 `docker rm -f keras14284-vuln`。

## 这个交付不展示什么（边界）

- 不覆盖真实应用的鉴权/限流/输入过滤层：靶服务不做任何校验（这正是攻击面）。
- 不覆盖 `keras.saving.load_model()` / `keras.models.model_from_json()`（公告说明它们自带
  `SafeModeScope(True)`，不受影响），未做这两者的对照。
- 不覆盖 `TorchModuleWrapper.from_config`（同一修复 commit 的同类问题，需 torch）。
- 不在本镜像内复现同产品 `CVE-2026-13123`（`get_file(extract=True)` 符号链接目录穿越）：3.12.2 在
  Python 3.12 下会传 `filter="data"`，被 CPython 的 data filter 兜住；详见报告 §7 与候选文档。
- 抓包在宿主 `lo` 上完成（容器端口绑 127.0.0.1），非容器内抓包；不含 TLS。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-14284.md` —— 漏洞复现报告（结论/环境/步骤/证据/对照/边界）
- `poc/cve-2026-14284.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-14284.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-14284-nvd-candidates.md` —— 扩展检索候选文档
- `keras_3.12.2.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
