# Community Store 2.8.1（Concrete CMS 9.5.8）漏洞复现环境

本目录是 CVE-2026-158257（Community Store for Concrete CMS < 2.8.2，`Cart::add()` 选项归属校验缺失，
CWE-20）的**可复现交付包**：一键 Docker 环境（真实 Concrete CMS 9.5.8 + community_store 2.8.1，
Apache 2 + mod_php 8.2 + MariaDB 10.11，单容器）+ PoC + PCAP 证据 + 复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest / tar 校验和 / 漏洞条目 / nonce 可追溯）
- 镜像 tar：见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`（导入前用 `sha256sum *.tar` 核对）
- 复现报告：`REPORT-CVE-2026-158257.md`
- PoC：`poc/cve-2026-158257.py`
- 抓包证据：`evidence/CVE-2026-158257.pcap`（sha256 见 `evidence/SHA256SUMS`）

## 1. 导入镜像

镜像标签为 `community-store:2.8.1`（镜像标签带构建时前缀）（`<prefix>` 来自构建时的镜像前缀，与本交付文档无关）。
tar 文件位于本目录顶层：

```bash
docker load -i community-store-2.8.1-image.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'community-store:2.8.1$' | head -1)
echo "$IMG"
```

镜像内已预装（构建期完成，容器启动只需数秒）：

- Concrete CMS 9.5.8（`/var/www/html`，站点名 "Community Store Demo"，起始点 atomik_blank）
- community_store 2.8.1（`/var/www/html/packages/community_store`，另在 `/opt/community_store/2.8.2`
  保留修复版，供对照容器使用）
- 商店 fixture（产品 A 单价 100.00 / 无选项；产品 B 单价 50.00 带 option group "Gift options"，
  其中一个 option item 的 priceAdjust = -100.00；产品页 `/product-a`、`/product-b`）
- 匿名可读的 `/store-fixture.json`（描述 pID / poID / poiID，供 PoC 自发现）

## 2. 启动（漏洞版 2.8.1）

```bash
docker run -d --name cs281-repro -p 127.0.0.1:18081:80 "$IMG"
# 首启约 1-2 分钟（entrypoint 启动 MariaDB、chown docroot、启动 Apache；Dockerfile 构建期已预装好站点）
# 用健康检查或直接轮询：
curl -fsS http://127.0.0.1:18081/store-fixture.json
```

- 站点地址：`http://127.0.0.1:18081/`（Concrete 首页 "Community Store Demo"）
- 产品页：`/index.php/product-a`、`/index.php/product-b`；购物车：`/index.php/cart`
  （官方 Concrete zip 不带根 `.htaccess`，本镜像未启用漂亮 URL，统一走 `/index.php/...` 路由）
- Concrete 后台：`http://127.0.0.1:18081/index.php/dashboard`
- 后台管理员（仅本机演示用）：`admin@example.com` / `StoreDemo!2026`

停止/删除：`docker rm -f cs281-repro`。容器内数据（`/var/lib/mysql`）为镜像内预装数据的副本，
删除容器即恢复初始状态；如需在容器内保留改动，可挂载自己的数据卷（首次请用空卷）。

## 3. 启动修复版对照（2.8.2）

同一镜像可用环境变量 `STORE_VERSION=2.8.2` 起对照容器（仅替换 `packages/community_store` 的源码为
2.8.2 修复版；数据库 / fixture 与漏洞版一致，产品与选项 ID 相同）：

```bash
docker run -d --name cs282-fixed -e STORE_VERSION=2.8.2 -p 127.0.0.1:18082:80 "$IMG"
curl -s http://127.0.0.1:18082/store-fixture.json   # store_version 应为 2.8.2
```

## 4. 动态复现（PoC + 抓包 + nonce 绑定）

PoC 只用 Python 标准库；可用 `--fixed-target`（或环境变量 `FIXED_TARGET`）同时跑修复版对照：

```bash
FIXED_TARGET=http://127.0.0.1:18082 python3 poc/cve-2026-158257.py --target http://127.0.0.1:18081
```

PoC 步骤（匿名、无需登录）：

1. `GET /store-fixture.json` 取得产品 A 的 pID、产品 B 的 option group poID 与负价 option item poiID；
2. `GET /product-a` 取匿名 `ccm_token`（Concrete CSRF token）；
3. 对照 C0：`POST /cart/add`（pID=A, quantity=1）→ `GET /cart/getCartSummary` 小计/总额 100.00；
4. `POST /cart/clear`；
5. 触发 C1：`POST /cart/add` 追加别家参数 `po<poID>=<poiID>`（即产品 B 的 -100 选项）→
   2.8.1 接受该选项 → `getCartSummary` 小计/总额从 100.00 变为 **0.00**（itemCount=1）；
6. 修复版对照 C3（空车）/ C2（先正常加购 A 到 100.00 再发同一攻击请求）→ 返回 `error=1`、
   未加入，总额保持 100.00。

完整验证（由验证器自动抓包并回写 MANIFEST，nonce 通过 `X-Repro-Nonce` 请求头带入 PCAP 绑定）：

```bash
KIT=/path/to/vul/kit       # vul 插件 kit 目录
FIXED_TARGET=http://127.0.0.1:18082 "$KIT/scripts/repro-verify.sh" poc/cve-2026-158257.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-158257 \
    --capture-port 18081 --project . --update-manifest
```

## 5. 判定与对照

| 步骤 | 2.8.1 漏洞版 | 2.8.2 修复版 |
|---|---|---|
| 正常加购产品 A | error=0，小计/总额 100.00 | error=0，小计/总额 100.00 |
| 带 `po<poID>=<poiID>` 加购产品 A | **error=0，小计/总额 0.00** | error=1，未加入，总额保持 100.00 |
| 空车直接发攻击请求 | 购物车出现 0 元条目 | error=1，购物车仍为空 |

根因见 `REPORT-CVE-2026-158257.md`（`Cart::add()` L364-L391：只按提交的 groupID/itemID 查
`ProductOptionItem::getByID()` 并累加 `getPriceAdjustment()`，未校验选项 item 属于提交的选项组、
选项组属于当前加购的产品）。2.8.2 增加两道校验（item 的 optionID 必须等于提交 groupID；option 组的
productID 必须等于加购产品 pID）。

## 6. 已知现象 / 边界

- 镜像首次启动无需安装（构建期已预装），只启动 MariaDB + Apache；`STORE_VERSION=2.8.2` 对照容器
  只替换插件源码文件，数据库里 `Packages.pkgVersion` 仍记 2.8.1（运行时 `Cart::add()` 只读源码逻辑，
  不影响判定；`/store-fixture.json` 的 `store_version` 取自 `/var/www/html/store-version.txt`）。
- `/store-fixture.json` 是 fixture 生成的非敏感描述文件，为让 PoC 自发现 ID，默认公开可读。
- 商店未配置支付/配送/税率；产品均设为不可配送、不征税，因此小计=总额，便于对照。
- Concrete CMS 9.5.8 / Community Store 2.8.1 是真实官方发布包（zip 来源为 GitHub Release / 官网下载，
  sha256 见 `MANIFEST.json` 的 `image.sources`）。
- 仅复现 `Cart::add()` 这一条路径；未覆盖下单/结账全流程与其他 Cart 方法（update/remove 等）。

## 7. 安全声明

- 容器内管理员口令为公开的演示弱口令（`admin@example.com` / `StoreDemo!2026`），数据库口令
  `concrete/concrete`；**严禁将此容器暴露到公网或不可信网络**，仅用于本机复现。
- 运行时不需要 `--privileged`、`--cap-add`、`--device` 或 `--network host`。
- 已知 Weakness：Apache 以 www-data 运行、MariaDB 仅监听 127.0.0.1:3306（容器内）。

## 8. 交付文件

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / tar sha256+bytes / CVE 条目 / nonce） |
| `REPORT-CVE-2026-158257.md` | 复现报告（环境、步骤、判定依据、边界） |
| `poc/cve-2026-158257.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT:`） |
| `evidence/CVE-2026-158257.pcap` | 本次验证的真实抓包（含 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `community-store-2.8.1-image.tar` | 镜像 tar（校验和见 MANIFEST） |

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158257 | PASS | 88 | evidence/CVE-2026-158257.pcap | poc/cve-2026-158257.py | REPORT-CVE-2026-158257.md | community_store 2.8.1: Cart::add() 接受别家产品选项 po1=1(priceAdjust=-100) -> 产品A(100.00) 购物车 subTotal/total 10000->0 分, itemCount=1; 对照 C0 正常加购总额 10000 分; 修复版 2.8.2 同一请求 error=1 被拒且总额保持 10000 分 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
