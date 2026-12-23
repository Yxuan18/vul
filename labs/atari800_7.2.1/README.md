# atari800 7.2.1 —— CVE-2026-156766 复现交付

本目录是交付根目录。包含一个基于官方源码 `atari800/atari800` tag `ATARI800_7_2_1` 的复现镜像
（`role=repro`；同一镜像内同时装有 **受害 7.2.1** 与 **修复 7.3.0** 两个带 libcurl download
支持的二进制），以及该漏洞的复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156766`（CVSS 8.8 HIGH，CWE-787）：atari800 7.2.1（7.3.0 之前）启用 libcurl
  download 支持时，`src/download.c` 的 `Download_And_Extract()` 对 stored zip 条目按
  `malloc(uncomp_size)` 分配后直接 `memcpy(out_data, ..., comp_size)`，没有校验
  `comp_size <= uncomp_size`（7.2.1 源码 `src/download.c:199`）。攻击者提供的畸形 stored zip
  （`comp_size > uncomp_size`）在通过 `atari800 http://<url>`（`src/atari.c:994`）或
  `atari800 -download-roms http://<url>`（`src/atari.c:777`）下载解析时越界写堆，
  实测触发 glibc 堆破坏并 **SIGABRT** 崩溃。
- 修复：上游 commit `04ce4c266b673369ab92d422cd0e64e496e6d9c0`（“Validate zip entry sizes
  when unpacking downloaded archives”，进入 7.3.0）在 malloc/memcpy 之前增加
  `comp_size > buf.size - offset || (compression == 0 && comp_size > uncomp_size)` 检查并放弃
  该 zip；镜像内 `/opt/atari800-7.3.0` 就是用官方 7.3.0 源码构建的修复对照。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156766.md`
- PoC：`poc/cve-2026-156766.py`
- 证据：`evidence/CVE-2026-156766.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156766-nvd-candidates.md`（NVD API + CVE.org 检索，
  候选均因 `AV:L` 跳过，未新增复现，见报告 §7）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156766 | PASS | 82 | evidence/CVE-2026-156766.pcap | poc/cve-2026-156766.py | REPORT-CVE-2026-156766.md | atari800 7.2.1 (iface harness http://127.0.0.1:18510, nonce RV-0812bfda234b1cb04cfde342): 畸形 stored zip(comp_size=4096>uncomp_size=16) 经位置参数 http URL 与 -download-roms 均使 Download_And_Extract() 堆溢出并 SIGABRT (SIGABRT, glibc 'malloc_consolidate(): invalid chunk size'); 对照：7.2.1+合法 zip/非 zip 均 exit 3 不崩溃；7.3.0+同一畸形 zip 均无崩溃(exit 3 'No matching files found in archive') |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum atari800_7.2.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i atari800_7.2.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'atari800:7.2.1' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`atari800:7.2.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

镜像内是 headless 构建的 atari800（`--with-video=no --with-sound=no --enable-download`，
`atari_basic.c` 主程序，`src/download.c` 已编译）+ 一个很薄的 Python harness
（`/usr/local/bin/atari-runner.py`，容器端口 8080）。

- `GET /health`：返回两个二进制的 `--version` 输出（7.2.1 vuln / 7.3.0 fixed）。
- `POST /run?binary=vuln|fixed&mode=positional|download-roms&name=<文件名>&nonce=<nonce>`，
  body = 归档原始字节：
  1. harness 把 body 写入 `/var/lib/atari-runner/uploads/<name>`，由内置文件服务在容器
     `127.0.0.1:18081` 提供（真实 HTTP + libcurl 下载）；
  2. 执行 `/opt/atari800-<ver>/bin/atari800 -no-autosave-config [-download-roms] http://127.0.0.1:18081/<name>`
     （超时 8s）；
  3. 返回 JSON（`exit_code` / `signal` / `crashed` / `timed_out` / `stdout` / `stderr`）。

```bash
docker rm -f atari800-repro 2>/dev/null || true
docker run -d --name atari800-repro -p 127.0.0.1:18510:8080/tcp "$IMG"
sleep 2
curl -s --noproxy '*' http://127.0.0.1:18510/health
```

固定宿主端口 `127.0.0.1:18510` 映射容器 `8080`（抓包过滤器 `tcp port 18510`，接口 `lo`）。
也可用 `run-app.sh`（`-P` 随机端口，用 `docker port` 现查）。

| 宿主端口 | 容器端口 | 角色 |
|---|---|---|
| 127.0.0.1:18510/tcp | 8080/tcp | 复现 harness（触发 `/run`，`/health`） |

注意：harness 无认证，仅供本机复现实验；请只绑定 `127.0.0.1`，**不要暴露到公网/不可信网络**。

## 复现

```bash
# 手动跑一次 PoC（自动生成 MANUAL-RUN 标记，不抓包）
python3 poc/cve-2026-156766.py --target http://127.0.0.1:18510

# 一体化抓包 + nonce 绑定 + 回写 MANIFEST（推荐；会覆盖已有 pcap，需 --force）
bash <插件kit>/scripts/repro-verify.sh poc/cve-2026-156766.py \
    --target http://127.0.0.1:18510 --cve CVE-2026-156766 --project . \
    --capture-port 18510 --iface lo --update-manifest --force

# 收尾
docker rm -f atari800-repro
```

PoC 交互（对照 → 触发 → 修复对照）：
1. `7.2.1 + 合法 stored zip (comp=uncomp=16)`（`-download-roms`）→ exit 3，不崩溃；
2. `7.2.1 + 非 zip 文本`（`-download-roms`）→ exit 3，不崩溃；
3. `7.2.1 + 畸形 stored zip (comp=4096 > uncomp=16)` 经位置参数 `http://` URL → **SIGABRT**，
   stderr `malloc_consolidate(): invalid chunk size`；
4. `7.2.1 + 同一畸形 zip` 经 `-download-roms` → **SIGABRT** 同上；
5. `7.3.0 + 同一畸形 zip` 经 `-download-roms` → exit 3，`No matching files found in archive`；
6. `7.3.0 + 同一畸形 zip` 经位置参数 URL → 无信号/无崩溃（harness 8s 超时终止）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1：镜像 digest、tar、CVE 条目、nonce、pcap 校验） |
| `REPORT-CVE-2026-156766.md` | 完整复现报告（环境/步骤/判定依据/对照/边界） |
| `poc/cve-2026-156766.py` | 可独立运行的 PoC，末行 `REPRO_VERDICT: PASS ...` |
| `evidence/CVE-2026-156766.pcap` | 82 帧抓包（含本次 nonce、上传的 zip 字节） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `docs/CVE-2026-156766-nvd-candidates.md` | NVD/CVE.org 关键词扩展候选（无新增可复现候选） |
| `atari800_7.2.1.tar` | 镜像 tar 交付物（sha256/字节数见 MANIFEST） |

构建用 Dockerfile、runner 源码与源码 tarball 不放在交付目录，已归档到兄弟目录
`atari800_7.2.1_build/`（clean-delivery 保留，不删除）。
