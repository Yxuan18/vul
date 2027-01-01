# MONAI Label 0.8.8 漏洞复现镜像（CVE-2026-163527）

最小复现环境：MONAI Label 0.8.8（PyPI 官方 wheel `monailabel==0.8.8`，未修改）+ 最小 `MONAILabelApp`
应用 + 一个占位 NIfTI 研究文件，按**上游默认参数**启动（等价于 `monailabel start_server --app ... --studies ...`，
不传 `--host`、不设置 `MONAI_LABEL_AUTH_ENABLE`）。

种子漏洞 **CVE-2026-163527**（CWE-1188，不安全默认初始化）：`start_server` 默认 `--host 0.0.0.0`
（`monailabel/main.py:54`）且 `MONAI_LABEL_AUTH_ENABLE` 默认 `False`（`monailabel/config.py:32`）；
关闭认证时 `monailabel/endpoints/user/auth.py` 对所有请求返回内置 `DEFAULT_USER`（含 admin 角色），
因此任何能访问该端口的客户端都可以**无认证**读写 studies/images/labels，并调用管理 API
（`/logs/`、`/reload`、`DELETE /datastore/image|label`）。详见 `REPORT-CVE-2026-163527.md`。

同一镜像还复现了一条扩展候选 **CVE-2026-163531**（CWE-639，CVSS 6.5，同产品、0.4.2 ≤ v < 0.8.9）：
`PUT /datastore/label` 只做 annotator 角色校验、不校验标签归属，任意已认证 annotator 可覆盖他人对
同一 image id + tag 的标签。该候选需要**开启认证**运行同一镜像（见下「扩展候选」一节），详见
`REPORT-CVE-2026-163531.md`。

## 交付物与导入

- 镜像 tar 在**交付目录之外**的外部 tar 目录（本次交付位于 base 目录下的 `docker_tar/`）；
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准；交付目录内不含任何 `*.tar`。
- 导入与自发现镜像名：

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0\.8\.8$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 MANIFEST.json 的 image.digest
```

- 镜像 digest：`sha256:4bda58796eec25a1964f3380674b4be383e3769b6b40451602a3f52292059734`
  （tag `monailabel:0.8.8`）。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：profile `repro-rebuild`，before 3,875,171,577 字节
  → after 2,920,512,896 字节；方法：`pip install --no-cache-dir`（不保留 pip 缓存层）、
  删除 `__pycache__`/`*.pyc`、删除随包附带的测试目录、同层清理临时 wheel 与缓存。
- 依赖说明：`monailabel==0.8.8` 以 `--no-deps` 安装，并安装 `monailabel.app` 与 datastore / info /
  logs / model 端点实际导入的依赖子集（fastapi/uvicorn/pydantic-settings/dicomweb-client、pydicom、highdicom、
  pynetdicom、girder-client、SimpleITK、itk、pynrrd、PIL、google-auth、nibabel、watchdog、filelock、
  timeloop、schedule、cachetools、passlib、bcrypt、pyjwt 等）、`monai==1.4.0` 与 CPU 版
  `torch==2.5.1`（不含 CUDA torch、mlflow、tensorboard、sam2、scikit-image）。因此**没有模型推理能力**。

## 启动

```bash
docker rm -f monai-w010-run 2>/dev/null
docker run -d --name monai-w010-run -p 127.0.0.1::8000 "$IMG"
docker port monai-w010-run 8000        # 查看宿主端口（-P 每次重建都重新分配，必须现查）
```

- 容器内监听：`8000/tcp`（HTTP）。默认启动即 **监听 `0.0.0.0:8000`**（这正是漏洞的一部分；容器内日志见
  `USING:: host = 0.0.0.0` 与 `Uvicorn running on http://0.0.0.0:8000`）。
- 启动约 3–8 秒（导入 torch/monai 较慢）。就绪判断：

```bash
PORT=$(docker port monai-w010-run 8000 | awk -F: '{print $2}')
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/info/"   # 返回 {"name":"MinimalLabApp",...}
```

## 默认凭据 / 认证

- **没有认证**：`MONAI_LABEL_AUTH_ENABLE` 默认为 `false`，`/info/`、`/datastore/*`、`/logs/`、`/reload`、
  `DELETE /datastore/*` 全部对未认证访问者开放（这就是 CVE-2026-163527）。
- 对照（开启认证）实例：

```bash
docker run -d --name monai-w010-ctrl -p 127.0.0.1::8000 \
  -e MONAI_LABEL_AUTH_ENABLE=true "$IMG"
CPORT=$(docker port monai-w010-ctrl 8000 | awk -F: '{print $2}')
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$CPORT/info/"   # 401
```

  开启认证后需要一个 Keycloak/OIDC realm（`MONAI_LABEL_AUTH_REALM_URI`，默认 `http://localhost:8080/realms/monailabel`）
  才能签发 token；本镜像不包含它，因此对照实例只用于证明未认证请求被拒（401）。

## 一键验证

```bash
cat /home/wsl/chat/monailabel_0.8.8/evidence/SHA256SUMS   # pcap 校验和
cd /home/wsl/chat/monailabel_0.8.8
CONTROL_TARGET="http://127.0.0.1:$CPORT" \
  bash ../../../yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-163527.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-163527 --capture-port "$PORT" \
    --project . --update-manifest
# 末行：REPRO_VERIFY: PASS
```

PoC 断言（全部无凭据）：对照实例 401；默认实例 `GET /info/` 200、`GET /datastore/?output=all` 列出
`study001`、下载 `study001` 与镜像内文件逐字节一致、上传新影像/标签并回读成功、读取管理员 `/logs/`、
调用管理员 `POST /reload` 与 `DELETE /datastore/label|image`，最后 datastore 恢复原状。

## 扩展候选：CVE-2026-163531（需开启认证运行同一镜像）

候选来自 `docs/CVE-2026-163527-nvd-candidates.md`（CVE.org 通道，`same-product,av:N,version=match`）。
复现时用同一镜像 `monailabel:0.8.8`，但以**开启认证**的方式启动，并在容器内 127.0.0.1:8080 起一个
最小 mock OIDC realm（只提供 `GET <realm_uri>` 与 `/.well-known/openid-configuration` 两份 JSON，
公钥为一次性实验 RSA 密钥；PoC 内嵌配对的实验私钥签发测试 JWT）：

```bash
docker rm -f monai-w010-auth 2>/dev/null
# realm_server.py 内容与公钥见 REPORT-CVE-2026-163531.md 第 3 节；放在外部构建目录挂载（只读）
docker run -d --name monai-w010-auth -p 127.0.0.1::8000 \
  -v <构建目录>/authlab:/authlab:ro \
  -e MONAI_LABEL_AUTH_ENABLE=true \
  -e MONAI_LABEL_AUTH_REALM_URI=http://127.0.0.1:8080/realms/monailabel \
  "$IMG" sh -c 'python3 /authlab/realm_server.py & exec monailabel start_server --app /opt/monailabel_app --studies /opt/studies'
APORT=$(docker port monai-w010-auth 8000 | awk -F: '{print $2}')
bash ../../../yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-163531.py \
  --target "http://127.0.0.1:$APORT" --cve CVE-2026-163531 --capture-port "$APORT" \
  --project . --update-manifest
# 末行：REPRO_VERIFY: PASS
```

PoC 断言：无 token 401、无 annotator 角色 403；annotator-a 上传影像并写入 `final` 标签后，
annotator-b（非属主）对同一 image/tag `PUT /datastore/label` 返回 200，标签内容被替换
（sha256 变化）且服务端日志显示 `Saving Label ... by annotator-a` 后出现 `... by annotator-b`。
该 PoC **需要认证开启**的环境（`MONAI_LABEL_AUTH_ENABLE=true` + 可验签的 realm 公钥端点）。

## 已知现象

- 首次请求前启动需 3–8 秒（导入 torch/monai）；`/info/` 返回 200 即就绪。
- `docker run -P` 会把端口发布到宿主**所有**接口；本 README 的启动命令用 `-p 127.0.0.1::8000` 仅发布到回环。
- 本地 datastore 带文件监视器（watchdog）：删除对象后 `datastore_v2.json` 会异步重写，立即读取
  `/datastore/?output=all` 可能仍看到刚删的条目，稍等即消失（PoC 对此有短暂轮询）。
- `/logs/` 读取的是容器内 `/opt/monailabel_app/logs/app.log`，只有服务启动并写日志后才有内容。
- 会话目录在容器内 `/root/.cache/monailabel/sessions`（可写）。
- 容器内无模型（`/info/` 的 `models: {}`），`/infer`、`/train` 等任务端点会返回「模型不存在」类错误，
  属预期，不是镜像坏了。

## 安全声明

- 该镜像默认**无认证**且监听 `0.0.0.0`，这是被复现的漏洞本身。**严禁把容器端口暴露到公网或任何不可信网络**；
  仅在本地回环 / 隔离实验室网络使用，用完 `docker rm -f monai-w010-run monai-w010-ctrl`。

## 这个环境不展示什么（边界）

- 不演示模型推理/训练类端点的利用（镜像无模型）；不演示真实 Keycloak/OIDC 登录流程（对照与候选使用
  最小 mock realm + 一次性实验 RSA 密钥签发的测试 JWT，校验仍走 0.8.8 自己的 RS256 验签与 RBAC）。
- 不包含 0.8.9 修复版镜像；修复取自上游 commit `9f1e6b995ecac0690f786118de243652778d1e43` 的代码比对。
- 容器只发布到宿主回环，跨主机可达性由 uvicorn 默认绑定 `0.0.0.0` 决定（启动日志已证实），未从第二台主机实测。

## 目录结构与证据

- `MANIFEST.json` —— 交付契约（镜像 digest/tar/slimming、2 条 CVE 条目、nonce、pcap 校验和）
- `REPORT-CVE-2026-163527.md` —— 种子漏洞复现报告（结论、环境、步骤、PCAP 摘要、对照、边界；含 mock realm 脚本）
- `REPORT-CVE-2026-163531.md` —— 扩展候选（标签归属授权绕过）复现报告
- `poc/cve-2026-163527.py`、`poc/cve-2026-163531.py` —— 单文件 PoC（末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-163527.pcap`、`evidence/CVE-2026-163531.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 真实抓包与索引
- `docs/CVE-2026-163527-nvd-candidates.md` —— 扩展候选检索文档（候选/跳过/复现结果）

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163527 | PASS | 149 | evidence/CVE-2026-163527.pcap | poc/cve-2026-163527.py | REPORT-CVE-2026-163527.md | MONAI Label 0.8.8 默认配置（host 0.0.0.0 + MONAI_LABEL_AUTH_ENABLE=false）无任何凭据：control(auth=true) 同名请求 401，目标 GET /info/ 200 MinimalLabApp、/datastore 列出 study001 并下载 sha256=c1489474fd8d1e93… 逐字节一致，PUT image/label 上传并回读成功，管理员 GET /logs/ 与 POST /reload 及 DELETE label/image 均 200 |
| CVE-2026-163531 | PASS | 164 | evidence/CVE-2026-163531.pcap | poc/cve-2026-163531.py | REPORT-CVE-2026-163531.md | MONAI Label 0.8.8 开启认证时：无 token 401、无 annotator 角色 403，annotator-a 创建影像 pocimg_<nonce> 并写入 final 标签（sha256=328bbd79e99762cc…，日志 Saving Label ... by annotator-a）；annotator-b（非属主）同 image/tag PUT /datastore/label 返回 200，标签内容变为 sha256=c9a82c83ebde4669…，日志显示 annotator-b 覆盖同一标签 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
