# Ionize CMS 1.0.8.1 — CVE-2026-163459 复现交付

- 软件/版本：Ionize CMS 1.0.8.1（PHP / CodeIgniter 2.0.2 + MariaDB）
- 漏洞：`TagManager_User::process_data()`（`application/libraries/Tagmanager/User.php` L495–515）
  批量赋值 —— 已登录普通用户在 profile 表单 POST 中附带 `id_role=1`，`array_merge($fields, $this->input->post())`
  把 `id_role` 原样带进 `User()->update()`，`user_model::_clean_user_data()` 只按表列过滤，最终把
  `user.id_role` 改成 1（super-admin），解锁 `/admin` 后台。
- 镜像：`ionize:1.0.8.1`，role=`repro`，digest `sha256:b1f747cbdfa908000bba53fcb7a6a52897270f9c066edf7a2d0cc97c7da1436c`
- 外部 tar（交付目录之外，位于 `docker_tar/` 外部目录）：文件名遵循镜像前缀约定，其 sha256/bytes
  以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本文档按纪律不写该前缀字面量）。
- 复现环境与边界：见 `REPORT-CVE-2026-163459.md`（镜像内置 12 个 fixture 普通用户
  `w043user01..12@example.test` / `W043Pass!2026`，仅用于实验；站点自带 demo 页面 `my-account` 提供
  profile 表单）。
- 安全提示：镜像内为弱默认口令、仅供本地隔离实验；严禁将容器端口暴露到公网或不可信网络。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163459 | PASS | 88 | evidence/CVE-2026-163459.pcap | poc/cve-2026-163459.py | REPORT-CVE-2026-163459.md | w043user01@example.test 以普通用户登录（/admin 被重定向 login）；提交不含 id_role 的 profile 表单仍被拒；同一表单追加 id_role=1 后 GET /admin 返回 200 后台首页 (title=Administration \| Ionize CMS Demo) 且重新登录仍为管理员 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
