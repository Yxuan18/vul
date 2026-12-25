# twig 3.32.0 —— CVE-2026-156287 复现镜像与四条 Twig 漏洞复现交付

本目录是交付根目录。包含一个基于 Composer 包 `twig/twig` 3.32.0 的最小可复现环境（`role=repro`，真实 Twig 沙箱渲染封装成的 HTTP 靶）与四条漏洞的三件套（PoC / PCAP / 报告）：

| CVE | 类型 | 结论 | 一句话 |
|---|---|---|---|
| CVE-2026-156287 | CWE-362 / CWE-693（7.7 HIGH） | PASS | deprecated `{% sandbox %}` 标签与 `include(..., sandboxed: true)` 用单个共享 sandbox flag；同一 Environment 的并发交错渲染中先离开的渲染清掉 flag，另一仍在沙箱段内的渲染 include 不可信模板不再检查，`{{ ["id"]|map("system")|join }}` 执行代码（RCE） |
| CVE-2026-156285 | CWE-79（2.3 LOW） | PASS | `embed` 标签的 block 忽略外层 `{% autoescape 'js' %}` 策略，用模板默认（HTML）策略转义，JS 模板字面量 `${...}` 未转义（XSS） |
| CVE-2026-156286 | CWE-79（2.3 LOW） | PASS | 定义在 `{% autoescape 'js' %}` 标签内的 macro 忽略该 autoescape 策略，JS 模板字面量 `${...}` 未转义（XSS） |
| CVE-2026-156288 | CWE-693（5.3 MEDIUM） | PASS | sandbox 下 `__toString()` 许可检查不覆盖运算符结果：`([obj] + [])|join` 可让被策略拒绝的对象触发 `__toString()`（泄露） |

- 受影响：`twig/twig` `< 3.32.1`（本次复现版本 **3.32.0**）；修复版本 **3.32.1**（修复提交 `twigphp/Twig@c421ceaf433c8c593c127ee0afe09df874ea5e58` 同时覆盖上述 4 项）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、4 条 CVE 条目、nonce、PCAP 绑定；其中 CVE-2026-156285/156286/156288 带 `discovered_from: CVE-2026-156287`）
- 四条报告：`REPORT-CVE-2026-156287.md` / `REPORT-CVE-2026-156285.md` / `REPORT-CVE-2026-156286.md` / `REPORT-CVE-2026-156288.md`
- PoC：`poc/cve-2026-156287.py`、`poc/cve-2026-156285.py`、`poc/cve-2026-156286.py`、`poc/cve-2026-156288.py`
- 证据：`evidence/CVE-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索记录：`docs/CVE-2026-156287-nvd-candidates.md`（NVD API + CVE.org；关键词 `twig`，命中 247，已选 3 条同产品候选并全部复现）
- 镜像 tar：`twig_3.32.0.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156287 | PASS | 40 | evidence/CVE-2026-156287.pcap | poc/cve-2026-156287.py | REPORT-CVE-2026-156287.md | twig/twig 3.32.0 的 HTTP 靶上，{% sandbox %}(victim) 与 include(..., sandboxed: true)(leaver) 两个 Fiber 交错渲染：leaver 先离开清掉共享 sandbox flag 后，victim 内 include 的不可信 payload.twig 执行 map('system') -> command_stdout='uid=0(root) gid=0(root) groups=0(root)'，/tmp 标记='TWIG-SBX-RCE-156287'；单渲染对照 C1 被 SecurityNotAllowedFilterError 拦下（无输出/无标记）；3.32.1 同一交错 payload 被拦下（SecurityNotAllowedFilterError，无命令输出/无标记） |
| CVE-2026-156285 | PASS | 30 | evidence/CVE-2026-156285.pcap | poc/cve-2026-156285.py | REPORT-CVE-2026-156285.md | twig/twig 3.32.0 的 embed block 忽略外层 autoescape 'js' 策略：渲染输出为原始 $'{alert(document.domain)}'（payload_unescaped=True，output='X[const name = ${alert(document.domain)};]\nY'），直接 autoescape 对照 C1 正确 JS 转义；3.32.1 同一 embed 模板被 JS 转义（${...） |
| CVE-2026-156286 | PASS | 30 | evidence/CVE-2026-156286.pcap | poc/cve-2026-156286.py | REPORT-CVE-2026-156286.md | twig/twig 3.32.0 的 autoescape 'js' 内 macro 忽略该策略：渲染输出为原始 $'{alert(document.domain)}'（payload_unescaped=True，output='const name = ${alert(document.domain)};'），直接 autoescape 对照 C1 正确 JS 转义；3.32.1 同一 macro 模板被 JS 转义（${...） |
| CVE-2026-156288 | PASS | 32 | evidence/CVE-2026-156288.pcap | poc/cve-2026-156288.py | REPORT-CVE-2026-156288.md | twig/twig 3.32.0 sandbox 内不可信模板 ([obj] + [])\|join 绕过 __toString 许可检查：直接 join 对照 C1 抛 SecurityNotAllowedMethodError（Twig\Sandbox\SecurityNotAllowedMethodError），而数组并集结果输出 'UNIT288[GUESSME]'（泄露策略拒绝的 __toString()）；3.32.1 同一 ([obj] + [])\|join 被沙箱拦下（SecurityNotAllowedMethodError） |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum twig_3.32.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i twig_3.32.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'twig:3.32.0$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `twig:3.32.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `php:8.3-cli`（本机经加速器 `docker.1ms.run` 拉取），从 `composer:2` 镜像取 composer 二进制，
  用 `composer require twig/twig:3.32.0` 安装**真实** Twig（构建时仅对本项目关闭 composer 的漏洞版本安装拦截
  `policy.advisories.block=false`）；镜像内 `composer show twig/twig` 为 `v3.32.0`。
- `/opt/app/public/router.php`：PHP 内置 server（监听 8080，单进程）把真实 Twig 渲染包成 HTTP 靶：
  - `GET /health` → `{"status":"ok","service":"twig-sandbox-interleave-repro","twig_version":"3.32.0","php_version":"8.3.38","sapi":"cli-server"}`
  - `GET /render?scenario=control` → CVE-2026-156287 对照：单个渲染 `{% sandbox %}{% include 'attacker.twig' %}{% endsandbox %}`（无交错）
  - `GET /render?scenario=trigger` → CVE-2026-156287 触发：同一 Environment 的两个 Fiber 渲染交错
    （leaver 用 `include('benign.twig', sandboxed: true)`；victim 用 `{% sandbox %}{% include 'attacker.twig' %}{% endsandbox %}`），
    不可信模板 `payload.twig` 执行 `{{ ["id"]|map("system")|join }}` 等
  - `GET /marker` → 读取 `/tmp/twig-sbx-rce-marker.txt`（命令落盘证据）
  - `GET /render?scenario=cve285` / `cve285-control` → CVE-2026-156285（embed block + autoescape 'js'）
  - `GET /render?scenario=cve286` / `cve286-control` → CVE-2026-156286（autoescape 'js' 内 macro）
  - `GET /render?scenario=cve288` / `cve288-control` → CVE-2026-156288（sandbox `__toString()` 检查绕过）
  - 沙箱策略：`SecurityPolicy(['sandbox','include'], [], [], [], ['include','pause'], [])`；自定义模板函数 `pause()` 在 Fiber 内 `Fiber::suspend()`（模拟模板里会挂起渲染的 I/O）；Environment `use_yield=true`。
- 容器以 root 运行、无认证、`EXPOSE 8080`。构建材料（`Dockerfile`、`router.php`、`templates/*.twig`）已归档到兄弟目录 `twig_3.32.0_build/docker/`。

## 启动与访问

```bash
# 受影响版本（交付镜像）
docker run -d --name twig-rce   -p 127.0.0.1:38600:8080 <image_prefix>/twig:3.32.0
# 修复版对照（3.32.1，非交付 tar；用 twig_3.32.0_build/docker/Dockerfile 以 --build-arg TWIG_VERSION=3.32.1 构建）
docker build -f twig_3.32.0_build/docker/Dockerfile --build-arg TWIG_VERSION=3.32.1 -t <image_prefix>/twig:3.32.1-fixed twig_3.32.0_build/docker
docker run -d --name twig-fixed -p 127.0.0.1:38800:8080 <image_prefix>/twig:3.32.1-fixed

curl -sS --noproxy '*' http://127.0.0.1:38600/health
curl -sS --noproxy '*' 'http://127.0.0.1:38600/render?scenario=control'
curl -sS --noproxy '*' 'http://127.0.0.1:38600/render?scenario=trigger'
curl -sS --noproxy '*' http://127.0.0.1:38600/marker
```

（`<image_prefix>` 为配置 image_prefix，交付文档不写字面量；容器只绑 127.0.0.1，验证完 `docker rm -f twig-rce twig-fixed`。）

## 复现与校验

```bash
# 逐条验证（seed + 3 条扩展候选），一步完成抓包 + nonce 绑定 + 回写 MANIFEST
export TWIG_FIXED_TARGET=http://127.0.0.1:38800
for C in CVE-2026-156287 CVE-2026-156285 CVE-2026-156286 CVE-2026-156288; do
  bash "$KIT/scripts/repro-verify.sh" poc/cve-${C#CVE-}.py --target http://127.0.0.1:38600 \
       --cve "$C" --capture-port 38600 --update-manifest --project .
done
# 结构门禁（clean-delivery 会先归档非交付物再跑门禁）
bash "$KIT/scripts/clean-delivery.sh" .
```

## 已知现象 / 说明

- **交错方式**：PHP 内置 server 一次只处理一个请求，因此 CVE-2026-156287 的两个渲染在同一个 HTTP 请求里用两个 PHP Fiber
  手动调度（与 Twig 上游 `tests/Extension/SandboxTest.php` 的 Fiber 回归用例同构），挂起点是允许的模板函数 `pause()` 里的
  `Fiber::suspend()`，模拟异步服务器里模板函数 I/O 挂起渲染；真实异步服务器（AMPHP/Revolt/ReactPHP+react/async/Swoole）的
  「两个并发请求」版本未搭建，**真实 Twig 3.32.0 代码路径未做任何模拟**。
- **修复版对照**：`twig/twig` 3.32.1 的 `SecurityChecker` 改为计数（`sandboxDepth` + `enterSandbox()/leaveSandbox()`），同一触发
  被拦下（`SecurityNotAllowedFilterError`），无命令输出/无标记；三条候选在 3.32.1 也全部被正确处理。
- 3.32.1 不是交付 tar 的一部分（只用于对照），需要时按上面命令重新构建（同一 Dockerfile）。
- 对「每进程一次渲染」的部署（PHP-FPM / FrankenPHP / RoadRunner）CVE-2026-156287 不适用；全局沙箱、`Twig\Sandbox\Sandbox`
  类与 `render_sandboxed()` 不受影响（本轮未复现，公告称不受影响）。
- CVE-2026-156285 / 156286 只证明输出未按 JS 策略转义（XSS 判据），未在浏览器中执行；CVE-2026-156288 只证明 `__toString()`
  检查可被运算符结果绕过（泄露被拒对象字符串），未扩展为完整利用链。详见各报告 §7。

## 安全声明

- 本镜像/服务仅为漏洞复现靶，**无认证、容器内以 root 运行、可执行模板 payload（`system()`）**，严禁暴露到公网或不可信网络；
  启动时只绑 `127.0.0.1`，实验结束 `docker rm -f` 清理。容器未申请 `--privileged`/`--cap-add`/`--device`/`--network host`。

## 边界

- 本轮为单 CVE 种子（CVE-2026-156287）。扩展检索默认按种子 CPE 推导关键词 `twig/twig` 首次返回 `NVD_SEARCH: EMPTY keyword=twig/twig`，
  按 playbook 用 `--keyword twig` 重跑得 `NVD_SEARCH: OK found=247 selected=3 channel=api+cveorg keyword=twig`（NVD 网页不可用降级到
  NVD API，CVE.org 补强），3 条已选候选全部复现（`CVE-2026-156285/156286/156288`）；其余候选按同产品/AV:N/版本匹配规则跳过，
  只出现在 `docs/CVE-2026-156287-nvd-candidates.md` 正文，未创建文件。
- 结构门禁通过不等于动态结论：动态结论以 `repro-verify.sh` 的 `REPRO_VERIFY: PASS` 与各条 PCAP（含本次 nonce）为准。
