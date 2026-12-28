# geek-navigation f5b0bcb —— 复现镜像 + CVE-2026-160160 复现交付

本目录是交付根目录：一个 geekape **geek-navigation**（`geekape-nav-server`，commit
`f5b0bcbe1d8f3ff12e454f7e5858554999a203c7`）的单容器漏洞复现镜像（`role=repro`），以及种子
CVE-2026-160160 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160160.md`
- PoC：`poc/cve-2026-160160.py`；证据：`evidence/CVE-2026-160160.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160160-nvd-candidates.md`（`found=1 selected=0`，无候选）

## 漏洞一句话

`geekape-nav-server/config/config.default.ts` 第 35 行把 JWT 签名密钥硬编码为
`xiaobing_19960412_jwttoken`；`app/middleware/auth.ts` 对所有不在 `config.routerAuth` 白名单中的路由
只做 `app.jwt.verify(token, app.config.jwt.secret)`，不校验用户是否存在。任何能访问服务的攻击者
用该密钥自签 HS256 JWT（无需登录）即可调用受保护管理接口（`POST /api/tag`、`POST /api/category`、
`PUT /api/nav/audit` 等）（CWE-320 / CWE-321，CVSS 7.3 HIGH）。

## 镜像

- 交付镜像 tag：`geek-navigation:f5b0bcb-w027`（按既有项目惯例采用无 image_prefix 的 tag）
- digest：`sha256:a4f2d7e0f53429c188827c3f4ec4202db55505003d6947f79766b2ba8bb6aa08`
- 大小：421,764,610 字节（瘦身前 baseline 972,609,917 → 最终 421,764,610；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`node-bookworm-slim-runtime-base`、
  `drop-devdependencies-npm-prune`、`tslib-runtime-keep`、`drop-npm-cli-and-npm-cache`、
  `apt-no-install-recommends`、`same-layer-cleanup`）
- 来源/构成：上游 `geekape-nav-server/`（commit `f5b0bcbe1d8f3ff12e454f7e5858554999a203c7`）原样；
  多阶段构建——builder 用 `node:22-bookworm-slim` 编译 TypeScript（上游 `npm run tsc`）并
  `npm prune --omit=dev` 去掉 devDependencies；runtime 用 `node:22-bookworm-slim` + 精简系统库 +
  从 `mongo:6.0` 复制的 `mongod` 二进制 + 编译产物与生产依赖；不含 npm CLI / npm 缓存 / devDependencies。
- 依赖解析：`package.json` 未锁版本，`npm install --ignore-scripts` 解析结果记录在
  `../geek-navigation_f5b0bcb_build/work/ctx/nm/package-lock.json`（egg 2.37.0、egg-mongoose 3.x、
  mongoose 5.13.x、mongodb driver 3.6.x、egg-jwt 3.x）。镜像在 builder 阶段离线 `npm prune`，运行期依赖
  只有编译产物的 `require("egg")` 与 `require("tslib")`（`tslib` 在上游 package.json 里列为
  devDependency，但 `tsc` 的 `importHelpers` 输出运行期需要它，瘦身镜像显式保留）。
- 构建材料归档在兄弟目录 `../geek-navigation_f5b0bcb_build/`（Dockerfile、Dockerfile.before、
  entrypoint.sh、package-lock.json、构建日志等）。

### 容器内服务与 lab 配置

- 入口脚本：先启动 `mongod --dbpath /data/db --bind_ip 127.0.0.1 --port 27017`（仅容器内回环），
  再 `egg-scripts start --workers=1 --port=3002 --env=repro` 运行编译后的服务端（监听 3002）。
- 唯一源码新增：`config/config.repro.ts`（`EGG_SERVER_ENV=repro` 时加载），把
  `cluster.listen.hostname` 从上游默认的 `localhost` 改为 `0.0.0.0`，使容器端口可从宿主访问；
  `config.default.ts`（硬编码 JWT 密钥、白名单）和 `app/middleware/auth.ts` 均为上游原文。
- lab 数据：MongoDB 数据库 `navigation` 初始为空；上游 `app/service/User.ts` 在 User 集合为空时
  会用第一次 `POST /api/login` 的请求体创建管理员（PoC 借这一行为建立「合法登录」对照）。

## 怎么用

```bash
# 起容器（务必只绑宿主机回环地址）
docker run -d --name geek-nav-w027 -p 127.0.0.1:13027:3002 geek-navigation:f5b0bcb-w027
# 等就绪（公开接口，DB 往返）
curl -s --noproxy '*' http://127.0.0.1:13027/api/category/list
# 跑 PoC（自动带 nonce 头；也可由 repro-verify.sh 一体化抓包）
python3 poc/cve-2026-160160.py --target http://127.0.0.1:13027
# 清理
docker rm -f geek-nav-w027
```

## 安全声明

**本镜像是合成实验环境：MongoDB 无鉴权、服务使用硬编码 JWT 密钥、首个 `/api/login` 请求会创建
管理员，属于故意脆弱的靶场。不要发布到公网或不可信网络；`-p` 一律只绑 `127.0.0.1`；验证完
`docker rm -f geek-nav-w027`。**

## 这个环境不展示什么（边界）

- 只验证了 commit `f5b0bcbe...`（克隆时仓库 HEAD，2021-09-29，仍含硬编码密钥）；滚动发布仓库没有
  版本号，未比对修复提交。
- 只实测了 `POST /api/tag` 与 `POST /api/category` 两个受保护写接口；其余受保护路由
  （`PUT /api/nav/audit`、`DELETE/PUT /api/tag`、`POST/PUT/DELETE /api/nav`）共用同一中间件，
  未逐一实机请求。
- 未构建/未测前端 `geekape-nav-main` 与管理后台 `geekape-nav-admin`；未测 nginx/TLS/多 worker。
- 入口以 root 运行，MongoDB 与 Node 同容器；与真实分机部署不同。
- 扩展检索：`NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg keyword=geek-navigation`
  （NVD 网页搜索未解析出链接 → 降级用 NVD API keywordSearch；CVE.org 种子详情补全 CPE；唯一命中为种子
  自身被排除，无同产品其它候选），因此**没有扩展候选复现**；候选文档见
  `docs/CVE-2026-160160-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160160 | PASS | 117 | evidence/CVE-2026-160160.pcap | poc/cve-2026-160160.py | REPORT-CVE-2026-160160.md | hard-coded JWT secret accepted: forged HS256 token (payload username=attacker-w027, never logged in) created tag CVE-2026-160160-forged-RV-05638bbd931e77dee18ff429 (id=6b318e96fa9d8700498311c6) via protected POST /api/tag and category CVE-2026-160160-cat-RV-05638bbd931e77dee18ff429 via POST /api/category; controls: no-token 401, wrong-secret 401, tampered 401, wrong-password login rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
