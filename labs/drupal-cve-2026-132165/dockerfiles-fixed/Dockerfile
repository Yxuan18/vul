# syntax=docker/dockerfile:1
#
# yixuan/drupal:11.3.22 —— CVE-2026-132165 (SA-CORE-2026-017, "Fail2Install")
#
# 补丁版对照环境：Drupal 11.3.22 + Apache(mpm_prefork) + PostgreSQL，单容器。
# 一条 `docker run -itdP` 即用（无 compose、无多服务）。
#
# 为什么选 Apache + PostgreSQL：
#   这是公开分析里竞态最容易打赢的组合 —— prefork 有 150 个 MaxRequestWorkers，
#   而 PostgreSQL 默认 max_connections=100（其中 3 个保留给超级用户）。
#   worker 数天然多于连接槽，所以能先把连接槽压满，再精确释放一个，
#   制造安装器眼中的「失败 / 失败 / 成功」三连判定。

FROM drupal:11.3.22-apache

ENV DEBIAN_FRONTEND=noninteractive \
    PGDATA=/var/lib/postgresql/data \
    PG_MAJOR=17 \
    DRUPAL_DB_NAME=drupal \
    DRUPAL_DB_USER=drupal \
    DRUPAL_DB_PASS=drupal \
    DRUPAL_DB_HOST=127.0.0.1 \
    DRUPAL_DB_PORT=5432 \
    DRUPAL_ADMIN_USER=admin \
    DRUPAL_ADMIN_PASS=admin \
    DRUPAL_SITE_NAME="Drupal 11.3.22 Patched Lab" \
    DRUPAL_SITE_MAIL=admin@example.com \
    LAB_MODE=clean

# ── 1. PostgreSQL + 运行期工具（同层清 apt lists，避免 overlay2 残层）──
# 瘦身：postgresql-17 硬依赖 libllvm19(126MB)+libz3-4(27MB)，只为 JIT 编译。
# 关掉 JIT 后强拆这两个包，PG 功能完整（实测建表/十万行插入/聚合/jit=on 均正常）。
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        postgresql-${PG_MAJOR} \
        postgresql-client-${PG_MAJOR} \
        curl \
        ca-certificates \
 && dpkg --force-depends -r libllvm19 libz3-4 \
 && rm -rf /var/lib/apt/lists/* \
             /var/lib/postgresql/${PG_MAJOR}/main \
             /usr/share/doc/* /usr/share/man/* \
 && mkdir -p "$PGDATA" /var/run/postgresql \
 && chown -R postgres:postgres "$PGDATA" /var/run/postgresql

# ── 2. 站点目录准备 + Apache 并发与覆盖设置 ──────────────────────────
# docker-php.conf 已给 /var/www 设 AllowOverride All，Drupal 自带 .htaccess 生效。
# MaxRequestWorkers 显式写成 150，与文章里的默认部署模型对齐。
RUN mkdir -p /var/www/html/sites/default/files \
 && sed -i 's/^MaxRequestWorkers.*/MaxRequestWorkers       150/' \
        /etc/apache2/mods-enabled/mpm_prefork.conf \
 && grep -q '^MaxRequestWorkers' /etc/apache2/mods-enabled/mpm_prefork.conf

# ── 3. 脚本 ──────────────────────────────────────────────────────────
COPY entrypoint.sh    /usr/local/bin/entrypoint.sh
COPY install-site.php /usr/local/bin/install-site.php
COPY lab-state.php    /usr/local/bin/lab-state.php
RUN chmod 0755 /usr/local/bin/entrypoint.sh \
 && chmod 0644 /usr/local/bin/install-site.php /usr/local/bin/lab-state.php

HEALTHCHECK --interval=15s --timeout=5s --start-period=120s --retries=12 \
    CMD curl -fsS -o /dev/null http://127.0.0.1/ || exit 1

EXPOSE 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["apache2-foreground"]

LABEL org.opencontainers.image.title="yixuan/drupal:11.3.22" \
      org.opencontainers.image.description="Drupal 11.3.22 (patched) lab for CVE-2026-132165 (SA-CORE-2026-017)" \
      org.opencontainers.image.vendor="yixuan" \
      cve="CVE-2026-132165"
