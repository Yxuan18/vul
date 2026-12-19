# O2OA 9.5.4 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155220 | PASS | 214 | evidence/CVE-2026-155220.pcap | poc/cve-2026-155220.py | REPORT-CVE-2026-155220.md | O2OA 9.5.4 missing authorization: plain user pocuser9b391313be (tokenType=user, no roles/identities) was denied row write before exploitation (ExceptionAccessDenied), then PUT /x_query_assemble_designer/jaxrs/table/a0c610fa-962c-479e-ae6a-44aefe26e3d0 with editPersonList=[pocuser9b391313be@12a6e009-2c78-47d2-a747-34e983e89e50@P] returned success and the same token inserted row AFTER-9b391313be (value=1) and read it back via surface paging (table=poctbl9b391313be, query=pocq9b391313be) |
| CVE-2025-9737 | UNVERIFIED | 54 | evidence/CVE-2025-9737.pcap | poc/cve-2025-9737.py | REPORT-CVE-2025-9737.md | O2OA 9.5.4 candidate /x_query_assemble_designer/jaxrs/importmodel: POST /x_query_assemble_designer/jaxrs/importmodel stored description payload verbatim (entity importmodel id=a9e619b9-4df7-46d4-8819-e8c531614e67, GET readback matched). Stored-side confirmed; browser rendering/script execution not exercised, so XSS is not confirmed. |
| CVE-2025-9736 | UNVERIFIED | 54 | evidence/CVE-2025-9736.pcap | poc/cve-2025-9736.py | REPORT-CVE-2025-9736.md | O2OA 9.5.4 candidate /x_query_assemble_designer/jaxrs/statement: POST /x_query_assemble_designer/jaxrs/statement stored description payload verbatim (entity statement id=dcd6e752-5ad3-4cde-94fc-d04f7a841f6c, GET readback matched). Stored-side confirmed; browser rendering/script execution not exercised, so XSS is not confirmed. |
| CVE-2025-9735 | UNVERIFIED | 54 | evidence/CVE-2025-9735.pcap | poc/cve-2025-9735.py | REPORT-CVE-2025-9735.md | O2OA 9.5.4 candidate /x_query_assemble_designer/jaxrs/table: POST /x_query_assemble_designer/jaxrs/table stored description payload verbatim (entity table id=09783a5c-8078-4edf-a5d7-06db5373eecc, GET readback matched). Stored-side confirmed; browser rendering/script execution not exercised, so XSS is not confirmed. |
| CVE-2025-9734 | UNVERIFIED | 36 | evidence/CVE-2025-9734.pcap | poc/cve-2025-9734.py | REPORT-CVE-2025-9734.md | O2OA 9.5.4 candidate /x_query_assemble_designer/jaxrs/stat: POST /x_query_assemble_designer/jaxrs/stat stored description payload verbatim (entity stat id=f11a1891-415d-4876-93b9-718fde986187, GET readback matched). Stored-side confirmed; browser rendering/script execution not exercised, so XSS is not confirmed. |
| CVE-2025-9719 | UNVERIFIED | 54 | evidence/CVE-2025-9719.pcap | poc/cve-2025-9719.py | REPORT-CVE-2025-9719.md | O2OA 9.5.4 candidate /x_processplatform_assemble_designer/jaxrs/script: POST /x_processplatform_assemble_designer/jaxrs/script stored description payload verbatim (entity script id=0948c22c-7f40-43c6-b22b-aae190339b27, GET readback matched). Stored-side confirmed; browser rendering/script execution not exercised, so XSS is not confirmed. |

总计 6 条：PASS=1 FAIL=0 UNVERIFIED=5
<!-- STATUS:END -->

## 环境

- 目标软件：O2OA 9.5.4（官方 Docker Hub 镜像 `o2oa/o2server:latest`，本地镜像 ID `sha256:307ce0f1a4dbde7f9a67e519a2d4c3d990fd4029ef106213c1c7c4709541cba6`，linux/amd64）
- 容器：`o2oa954`，`docker run -itdP` 随机宿主端口；本次实测 `80/tcp -> 0.0.0.0:56217`
- 初始管理员：xadmin / `O2oaLab@2026`（首次启动经 init server `POST /jaxrs/secret/set` 设置）
- 复现细节、步骤、证据与边界见 `REPORT-CVE-2026-155220.md`
