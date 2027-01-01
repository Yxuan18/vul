# AnQiCMS 3.9.1 漏洞复现交付

## 概述

- 软件/版本：AnQiCMS 3.9.1（上游 GitHub tag `v3.9.1`，公告影响范围 `< 3.9.2`；修复 commit
  `0ad495434affebd6fbd1fab33189efcd5c058742`）
- 镜像：`anqicms:3.9.1`（role=`repro`），digest
  `sha256:1b1e5bf4459bd85f309b693c18a98344149e17b1bf017fa071953c1c57db7ae2`
- 单容器实验环境：Alpine 3.23 + PostgreSQL 16 + AnQiCMS Go 服务（API 端口 `8001/tcp`）
- 外部镜像 tar（**不在交付目录内**）：`<外部 tar 目录>/anqicms_3.9.1_w030.tar`，
  209007104 字节，sha256 `ce2a2a5da9f9cf40fdc797cc8b53af0ea2c3ed7129e0238739753d05f25f5410`
  （与 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 一致）
- 交付 CVE：
  - `CVE-2026-163644`（种子，PASS）—— `/api/retailer/info` 缺少 `UserAuth` 中间件，
    未认证按 `retailer_id` 遍历读取会员记录（邮箱、手机号、真实姓名、余额、邀请码，CWE-639）
  - `CVE-2026-163642`（种子，PASS）—— `/system/api/website/login`（`LoginSubWebsite`）缺少授权
    （CWE-862）：任意权限组后台管理员都能为默认站点签发 admin 登录票据，兑换后得到超管会话
  - `CVE-2026-163643`（种子，PASS）—— 模板上传 `UploadDesignZip()` 的包名（`template/config.json`
    的 `package` 字段）未校验导致路径穿越（CWE-22）：已认证后台管理员可向模板目录外写 `.html/.json/.db`
    与 `config.json`，并可覆盖 `public/static` 下已存在的静态资源
- 每条 CVE 的详细报告：`REPORT-CVE-2026-163644.md`、`REPORT-CVE-2026-163642.md`、`REPORT-CVE-2026-163643.md`
- 扩展检索记录：
  - `docs/CVE-2026-163644-nvd-candidates.md`（关键词 `anqicms`，通道 `api+cveorg`，命中 7 / 候选 6 /
    已选 2：`CVE-2026-163643`、`CVE-2026-163642`，均为本轮队列中的其他 seed，`QUEUE_SEED_CVE` 跳过）
  - `docs/CVE-2026-163642-nvd-candidates.md`（关键词 `anqicms`，通道 `api+cveorg`，命中 7 / 候选 6 /
    已选 1：`CVE-2026-163643`，本轮队列其他 seed，`QUEUE_SEED_CVE` 跳过，未新增候选 CVE）
  - `docs/CVE-2026-163643-nvd-candidates.md`（关键词 `anqicms`，通道 `api+cveorg`，命中 7 / 候选 6 /
    已选 0：其余候选为 `already-present`（`CVE-2026-163644`、`CVE-2026-163642`）或
    `version-mismatch`/`other-product`，未新增候选 CVE）

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内）
docker load -i <外部 tar 目录>/anqicms_3.9.1_w030.tar
docker images | grep 'anqicms.*3.9.1'

# 2) 启动单容器环境（-P 每次分配新的随机宿主机端口；验证前用 docker port 现查）
docker run -d --name anqicms-repro -P anqicms:3.9.1
PORT=$(docker port anqicms-repro 8001/tcp | head -1 | sed 's/.*://')
echo "api=http://127.0.0.1:$PORT"

# 3) 就绪探针（首次启动约 10~20 秒：initdb + 建库 + 首次 AutoMigrate + 夹具用户写入）
for i in $(seq 1 90); do
  curl -sS --noproxy '*' -m 3 -o /dev/null "http://127.0.0.1:$PORT/" && echo ready && break
  sleep 1
done
```

- 容器内：PostgreSQL 16（`127.0.0.1:5432`，库 `anqicms`，角色 `anqicms`，口令 `anqicms_lab_pw`）、
  AnQiCMS server（`/app/anqicms -port 8001`，监听 `0.0.0.0:8001`）。
- 只暴露 `8001/tcp`。运行时不需要特权、宿主网络、docker.sock 或额外挂载（容器以 `postgres` 用户运行）。
- 夹具数据：入口脚本 `/opt/anqicms/entrypoint.sh` 在站点首次自动迁移后执行
  `/opt/anqicms/seed-users.sql`，写入 3 条合成会员记录（id=2 `retailer_zhang`、id=3 `member_li`、
  id=4 `retailer_wang`；邮箱为 `*.lab.example`、假手机号；非真实个人数据）。
- 另有后台夹具（`/opt/anqicms/seed-admin.sql`，同时用于后续同版本 CVE 追加复现）：默认管理员
  `admin`（AnQiCMS 初始化自带，口令 `123456`）、受限权限分组 `lab-editor`（仅 `/archive`）下的
  管理员 `editor`（口令同 `123456`），并把 `safe.admin_captcha_off` 置 1（关闭后台登录图形验证码，
  入口脚本随后重启一次 AnQiCMS 让设置生效）。均为实验夹具配置，生产环境请勿照搬。

## 2. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163644 | PASS | 60 | evidence/CVE-2026-163644.pcap | poc/cve-2026-163644.py | REPORT-CVE-2026-163644.md | 未认证 GET /api/retailer/info?retailer_id=2..4 返回 code=0 与完整会员记录（id=2 email=zhang.wei@lab.example phone=13900000002 real_name=张伟 balance=123456 invite_code=INV-8F3K2A9C；id=3 非分销员同样泄露；共 3 条不同用户 PII）；对照：同组 /api/retailer/statistics 与 /api/user/detail 未登录返回 code=1001 需要登录，retailer_id=999999 返回 code=-1 查询失败 |
| CVE-2026-163642 | PASS | 113 | evidence/CVE-2026-163642.pcap | poc/cve-2026-163642.py | REPORT-CVE-2026-163642.md | 低权限后台账号 editor（group_id=2 仅 /archive，admin/list 与 setting/system 均 1002 权限不足）POST /system/api/website/login{site_id:1} 返回 code=0 与 admin 登录链接（user_name=admin sign_len=64 nonce 存在）；兑换票据 /system/api/login 拿到 id=1 group_id=1 is_super=true 超管会话，该会话访问 /system/api/admin/list 与 /system/api/setting/system 均 code=0（editor 同接口 1002 被拒）；对照：匿名 website/login code=1001 需登录、篡改 sign 票据登录失败 |
| CVE-2026-163643 | PASS | 172 | evidence/CVE-2026-163643.pcap | poc/cve-2026-163643.py | REPORT-CVE-2026-163643.md | 后台管理员 admin 上传模板包，template/config.json 的 package 字段未校验：package="../public" 返回 code=0，template/<proof>.html 被写到模板目录外 /app/public 并由 GET /w103-trav-RV3dbb3a58451cee27cf65f08e.html 返回 200 含 nonce 标记，writeDesignInfo 同时写出 /app/public/config.json（GET /config.json HTTP 200，package=../public）；package="../static/default/css" 覆盖模板目录外已存在静态文件 /app/public/static/default/css/style.css（HTTP 内容由镜像原样式变为含 nonce 标记）；匿名上传 code=1001 被拒；正常包名只落 template/<pkg>（design/info 可见，HTTP /hello 404，/config.json 触发前 404）；design/info?package=../public code=-1 被拒（仅上传路径缺校验） |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 3. 快速复现

```bash
# 对照：同组挂了 UserAuth 的接口未登录被拒
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/retailer/statistics"
#   -> {"code":1001,"msg":"该操作需要登录，请登录后重试"}

# 触发：未认证读取任意会员记录（email / phone / real_name / balance / invite_code）
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/retailer/info?retailer_id=2"
```

完整 PoC（含对照组、遍历 3 个 id、nonce 绑定）见 `poc/cve-2026-163644.py`；
交付证据为 `evidence/CVE-2026-163644.pcap`（sha256 见 `evidence/SHA256SUMS`）。

## 4. 边界说明

- 夹具用户为合成数据，非真实个人信息；报告只描述自建 3.9.1 单容器的实测结果。
- 修复版本 3.9.2 的行为仅做源码 diff 对照，未在交付镜像内运行。
- 本容器使用弱默认口令（数据库角色 `anqicms`、后台 `admin`/`editor` 口令 `123456`），只应用于
  隔离的实验环境；**严禁暴露到公网或不可信网络**。
- 扩展：本轮 NVD/CVE.org 检索出的 2 个候选均为队列中的其他 seed（`QUEUE_SEED_CVE`），按规则跳过，
  未在本项目复现，也未创建候选文件；详见 `docs/CVE-2026-163644-nvd-candidates.md`。
  种子 `CVE-2026-163642` 的扩展检索同理只选中 `CVE-2026-163643`（其他 seed，`QUEUE_SEED_CVE`），
  未新增候选 CVE；详见 `docs/CVE-2026-163642-nvd-candidates.md`。
- `CVE-2026-163642` 的复现依赖后台夹具（`editor`/`123456`，权限组 `lab-editor` 仅 `/archive`；
  `safe.admin_captcha_off=1`），仅用于隔离实验环境；生产环境请勿照搬。
