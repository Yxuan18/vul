# Conquest DICOM Server 1.5.0g5 漏洞复现交付

漏洞：CVE-2026-160550（CWE-22 路径遍历，CVSS 7.5 HIGH）——Conquest DICOM Server before 1.5.0h 的
Ladle webserver 未认证攻击者经 `/app/luiz/*rest` 或 `/app/ohiftop/third_party/*rest` 路由请求含 `../`
的路径，可读取 webroot 外服务器可读文件（包括 `dicom.ini`）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160550 | PASS | 62 | evidence/CVE-2026-160550.pcap | poc/cve-2026-160550.py | REPORT-CVE-2026-160550.md | 未认证 GET /app/luiz/../../../../dicom.ini 与 /app/ohiftop/third_party/../../../../../dicom.ini 均 HTTP 200 并返回 webroot 外 dicom.ini 配置（[sscscp]/MicroPACS/LadlePort/SQLServer），/app/luiz/../../../../../../etc/passwd 返回 root 账行；对照 /app/luiz/index.html 200、直接 /dicom.ini 不泄露、不存在文件 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 环境

- 镜像：`conquest:1.5.0g-w019`
  - digest：`sha256:b628b9153df928c828ae466228d2c24a728e5c1577174ee18f837ee99732c116`（role=`repro`）
  - 版本：Conquest DICOM Server 1.5.0g5（上游 commit `05fa6f5ce8ead30db6cff3d8654b3ed3ce60c290`），
    按官方 `install/installer.lua` 的 luabuiltin 参数从源码编译（自带 lua 5.1.5 / luasocket / sqlite3 /
    jpeg-6c / charls / openjpeg）。
  - 瘦身：multi-stage + slim base（`debian:bookworm-slim`）；before 610238935 bytes → after 147955681 bytes。
- 启动（仅绑定本机回环，实验用）：

  ```bash
  docker run -d --name conquest-w019-repro -p 127.0.0.1::8086 conquest:1.5.0g-w019
  PORT=$(docker port conquest-w019-repro 8086/tcp | sed 's/.*://')
  ```

- 验证（抓包一体化，PCAP 含本次 nonce）：

  ```bash
  bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160550.py \
    --target "http://127.0.0.1:${PORT}" --cve CVE-2026-160550 \
    --capture-port "${PORT}" --update-manifest
  ```

## 扩展检索

- `docs/CVE-2026-160550-nvd-candidates.md`：`NVD_SEARCH: OK found=2 selected=0 channel=cveorg keyword=conquest-dicom-server`
  （NVD 网页未解析出结果，走 CVE.org 通道；唯一候选 CVE-2020-35308 为 `no-cvss` 被跳过，无已选候选，因此未做候选复现）。
- 原始检索结果在工作目录 `work/nvd-search-CVE-2026-160550.json`（构建期材料，交付时归档到 sibling `_build`）。

## 边界

- 只测内嵌 Ladle webserver（端口 8086）的 GET 静态路由；未测 Windows 版、Apache/PHP/CGI 形态、POST/PUT、
  DICOM 5678 端口本身。详见 `REPORT-CVE-2026-160550.md` §2/§7。
- 镜像里的 `webserver/htdocs/app/ohiftop` 由官方源码树自带的 `ohiftop.7z` 解包而来（未解包时该目录不存在，
  ohiftop 路由会 404）。
