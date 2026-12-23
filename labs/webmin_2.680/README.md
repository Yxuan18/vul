# Webmin 2.680 —— 复现镜像 + CVE-2026-156569 / CVE-2026-146398 复现交付

本目录是交付根目录。包含一个基于官方 `webmin_2.680_all.deb` 的通用复现镜像（`role=repro`）
和两条 Webmin 2.680 漏洞的复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156569`：miniserv full PAM conversation login 空格字段注入认证绕过（CVSS 9.8）
- 扩展候选 `CVE-2026-146398`：登录 banner `page` 参数属性注入（预认证 XSS，CVSS 4.7；
  由种子经 NVD/CVE.org 关键词 `webmin` 扩展检索得到，`discovered_from=CVE-2026-156569`，
  需先按 §「CVE-2026-146398 的运行时配置」做容器配置）

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156569.md`、`REPORT-CVE-2026-146398.md`
- PoC：`poc/cve-2026-156569.py`、`poc/cve-2026-146398.py`
- 证据：`evidence/*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/`（含 NVD/CVE.org 扩展候选文档 `docs/CVE-2026-156569-nvd-candidates.md`）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156569 | PASS | 580 | evidence/CVE-2026-156569.pcap | poc/cve-2026-156569.py | REPORT-CVE-2026-156569.md | Webmin 2.680 PAM 对话登录：用户名 'root 1' / Host 头 '<host> root 1' 的空格注入把失败 PAM 应答 'x2 root 1 0 0 0' 的字段后移，split 后 ok=1、user=root → 302+Set-Cookie sid，随后 /shell/index.cgi 以 uid=0(root) 执行 OS 命令；对照（root+错误口令）登录失败且无 sid |
| CVE-2026-146398 | PASS | 96 | evidence/CVE-2026-146398.pcap | poc/cve-2026-146398.py | REPORT-CVE-2026-146398.md | Webmin 2.680（legacy 主题）预登录 banner 的 page 参数未做属性上下文转义：page=" autofocus onfocus=document.title='<nonce>' x=" 使响应出现 <a href="" autofocus onfocus=... x="（未认证即可触发，/?page=、/session_login.cgi、/pam_login.cgi 三个入口均成立）；对照 page=/ 无注入、<script> 载荷被 filter_javascript 过滤 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum webmin_2.680.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i webmin_2.680.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'webmin:2.680' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：镜像名带本机私有前缀（见 `docker images` 输出），MANIFEST 的 `image.tag` 只记录
`webmin:2.680` 这段仓库名:版本，导入后按上面的 `grep 'webmin:2.680'` 取实际镜像名即可。

## 启动与访问

```bash
docker run -dP --name webmin-cve156569 "$IMG"
PORT=$(docker port webmin-cve156569 10000/tcp | head -1 | sed 's/.*://')   # -P 每次端口不同，务必现查
curl --noproxy '*' -sS -o /dev/null -w 'GET / -> %{http_code}\n' "http://127.0.0.1:$PORT/"
docker exec webmin-cve156569 tail -8 /var/webmin/miniserv.error
```

启动日志应包含 `miniserv.pl started` 与 `PAM authentication enabled`。

对照（应失败、无 sid）与触发（应 302 + sid）的手工 curl 步骤见 `REPORT-CVE-2026-156569.md` §4；
一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156569.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-156569 \
    --capture-port "$PORT" --iface lo --update-manifest
```

## CVE-2026-146398 的运行时配置（扩展候选）

镜像为默认主题（`authentic-theme`，其 `print_banner()` 会对 `page` 做 `html_escape`，不会触发）。
复现该候选需在容器内写下预登录 banner、切到 legacy 主题并重启（镜像本身未改；`docker restart`
后 `-P` 映射的宿主端口会变，重启后请重新 `docker port` 查；完整步骤见
`REPORT-CVE-2026-146398.md` §3）：

```bash
docker exec webmin-cve156569 sh -c 'cat > /etc/webmin/loginbanner.html <<EOF
<html><body>
<h3>Webmin lab login banner</h3>
<p><a href="LOGINURL">Continue to Webmin login</a></p>
</body></html>
EOF'
docker exec webmin-cve156569 sh -c 'grep -q "^loginbanner=" /etc/webmin/config || echo "loginbanner=/etc/webmin/loginbanner.html" >> /etc/webmin/config'
docker exec webmin-cve156569 sh -c 'sed -i "s/^preroot=.*/preroot=/" /etc/webmin/miniserv.conf; sed -i "s/^theme=.*/theme=/" /etc/webmin/config'
docker restart webmin-cve156569
PORT=$(docker port webmin-cve156569 10000/tcp | head -1 | sed 's/.*://')
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-146398.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-146398 \
    --capture-port "$PORT" --iface lo --update-manifest
```

前置条件：管理员配置了带 `LOGINURL` 占位符的预登录 banner（非默认，`loginbanner`），且使用
legacy 主题（无主题覆盖，`preroot=`/`theme=` 为空；默认 authentic-theme 不可复现）。

## 环境配置（与 deb 默认安装的差异）

- 镜像：`debian:bookworm-slim` + 官方 `webmin_2.680_all.deb`（解包 payload 后用其 `setup.sh`
  非交互安装，`login=root crypt=x` → `/etc/webmin/miniserv.users` 为 `root:x:0`，即 Webmin 用户
  `root` 走 PAM 认证；`webmin.acl` 给 root 全部模块）。
- `/etc/webmin/miniserv.conf` 相对默认安装加了三处：
  - `ssl=0`：HTTP 明文（默认 `ssl=1` 自签 HTTPS）。仅为让本次验证的 nonce 明文出现在 PCAP 里。
  - `pam_conv=1`：支持 full PAM conversations（漏洞所在分支；默认无此项）。
  - `pamany=root`：允许只通过 PAM 校验的用户以 Webmin 用户 `root` 的权限登录（漏洞所需；默认无此项）。
- 系统 root 口令设为 `WebminLab-Pam-2.680`（仅实验用，供"对照"实验做一次错误口令登录；
  漏洞利用不需要任何口令）。
- 其余如 `port=10000`、`session=1`、`blockhost_failures=5`、`passdelay=1` 均为 setup.sh 默认值。

## 默认凭据

- Unix root 口令：`WebminLab-Pam-2.680`（Webmin 用户 `root` 的 `pass=x` 表示走 PAM，所以用这个
  Unix 口令可以正常登录）。**这是实验环境口令，仅用于对照实验**。
- 没有其它账号。镜像不含任何持久化数据；`docker rm` 后重建即回到初始状态。

## 安全声明

- 本镜像按漏洞条件配置了 `pam_conv=1` + `pamany=root`，**存在可被未认证利用的 CVE-2026-156569**
  （单个 HTTP 请求序列即可拿到 root 会话并在容器内以 root 执行命令）。
- `docker run -P` 会把端口发布到宿主**所有接口**；**严禁**把该容器暴露到公网或不可信网络，
  只在受控/隔离实验环境（建议 `-p 127.0.0.1:<port>:10000` 仅绑回环）中使用。
- 容器内进程以 root 运行（Webmin 正常部署也是 root），但没有挂载宿主目录/凭据，
  没有 docker.sock，不需要 `--privileged` / `--cap-add` / `--device` / `--network host`。

## 已知现象 / 边界

- 这是通用复现镜像（`role=repro`），不是固件或整机仿真：Debian 12 容器 + 官方 2.680 源码，
  miniserv 直接前台运行（`--nofork`），无 systemd、无真实主机服务管理。
- `CVE-2026-156569` 只在 `pam_conv=1` 且 `pamany=<webmin 用户>` 同时启用时成立（公告所述
  “PAM conversation logins and PAM-only users” 条件）；默认配置不满足。
- `CVE-2026-146398` 只在管理员配置了带 `LOGINURL` 的预登录 banner 且使用 legacy 主题时成立
  （默认 authentic-theme 有 `html_escape`，不成立）；未在真实浏览器里确认 JS 自动触发
  （headless/后台标签下 `autofocus` 的 focus 事件未触发；服务端未转义注入本身已实测）。
- 另一个扩展候选 `CVE-2026-146399`（`status/edit_mon.cgi` 存储型 XSS）未复现，见候选文档。
- 未在 HTTPS（`ssl=1`）路径下抓包验证；未实测修复版本（2.681+）——修复点仅做源码静态比对。
- 更完整的边界与未测项见两份报告 §7。
