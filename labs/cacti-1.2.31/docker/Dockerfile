#
# topsec/cacti:1.2.31 —— Cacti "4HTTP2ROOT" 复现环境
#
# 一个 Cacti 1.2.31 站点（Apache + PHP + MariaDB 单容器），
# 一条 `docker run -itdP` 即用（无 compose、无多服务）。
#
# 漏洞链（四步，全部无需登录）：
#   1. GET  auth_profile.php            → 拿到 guest 会话 + CSRF token
#   2. POST auth_profile.php?action=update_data
#          name=preview_graphs_per_page&value=<原始文本>
#          → 任意字符串写进一个"数字"设置（存储层是 prepared statement，安全；
#            但没有任何类型检查）
#   3. GET  graph_view.php?action=preview&clear=1
#          → 该设置被当作默认值回填到 'graphs' 过滤器。关键点：默认值路径
#            不经过 FILTER_VALIDATE_INT，直接拼进 SQL 的 LIMIT 子句。
#            PDO 允许堆叠语句，于是任意 UPDATE 落地。
#   4. GET  graph_realtime.php?action=init&local_graph_id=1
#          → 起 realtime poller，读 poller_item.arg1 送进 popen()。
#
# 镜像同时提供 1.2.31（漏洞版）。本漏洞在 1.2.31 时无官方修复，
# 因此对照组的做法是"关掉 guest 用户"，而不是换一个补丁版本
# （Cacti 官方至今未发布 1.2.32）。详见 README 的诚实边界一节。

FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=UTC \
    CACTI_VERSION=1.2.31 \
    CACTI_ROOT=/var/www/html/cacti \
    CACTI_DB_NAME=cacti \
    CACTI_DB_USER=cacti \
    CACTI_DB_PASS=cacti \
    CACTI_DB_HOST=127.0.0.1 \
    CACTI_DB_PORT=3306 \
    CACTI_ADMIN_USER=admin \
    CACTI_ADMIN_PASS=admin \
    LAB_MODE=exploit \
    LAB_GUEST_PASSWORD_MARKER=/var/www/html/cacti/.lab-guest-enabled

# ── 1. Web + DB 运行时 ───────────────────────────────────────────────
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        apache2 \
        libapache2-mod-php8.2 \
        php8.2-cli \
        php8.2-mysql \
        php8.2-gd \
        php8.2-xml \
        php8.2-mbstring \
        php8.2-ldap \
        php8.2-snmp \
        php8.2-curl \
        php8.2-zip \
        php8.2-gmp \
        php8.2-intl \
        mariadb-server \
        mariadb-client \
        rrdtool \
        perl \
        snmp \
        curl \
        ca-certificates \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* /var/lib/mysql/*

# ── 2. Cacti 源码 ────────────────────────────────────────────────────
COPY cacti-src/ ${CACTI_ROOT}/

# config.php 由 entrypoint 在首次启动时按环境变量生成
RUN rm -f ${CACTI_ROOT}/include/config.php \
 && mkdir -p ${CACTI_ROOT}/log \
             ${CACTI_ROOT}/rra \
             ${CACTI_ROOT}/cache \
 && chown -R www-data:www-data ${CACTI_ROOT}/log \
                               ${CACTI_ROOT}/rra \
                               ${CACTI_ROOT}/cache \
                               ${CACTI_ROOT}/include

# ── 3. Apache：挂 Cacti 到 /cacti，放开 .htaccess ─────────────────────
RUN a2enmod rewrite \
 && printf '%s\n' \
      '<Directory /var/www/html/>' \
      '    AllowOverride All' \
      '    Require all granted' \
      '</Directory>' \
      'Alias /cacti /var/www/html/cacti' \
    > /etc/apache2/conf-available/cacti.conf \
 && a2enconf cacti \
 && sed -i 's/^export APACHE_RUN_USER=.*/export APACHE_RUN_USER=www-data/' /etc/apache2/envvars

# ── 4. PHP 配置（Cacti 需要的时区/上传/内存）──────────────────────────
RUN { \
      echo 'date.timezone = UTC'; \
      echo 'memory_limit = 512M'; \
      echo 'max_execution_time = 300'; \
      echo 'upload_max_filesize = 64M'; \
      echo 'post_max_size = 64M'; \
      echo 'session.save_path = /var/lib/php/sessions'; \
      echo 'session.gc_maxlifetime = 3600'; \
      echo 'display_errors = Off'; \
      echo 'log_errors = On'; \
      echo 'error_log = /var/www/html/cacti/log/php-errors.log'; \
    } > /etc/php/8.2/apache2/conf.d/99-cacti.ini \
 && { \
      echo 'date.timezone = UTC'; \
      echo 'memory_limit = 512M'; \
      echo 'max_execution_time = 300'; \
    } > /etc/php/8.2/cli/conf.d/99-cacti.ini \
 && mkdir -p /var/lib/php/sessions /var/run/mysqld \
 && chown -R www-data:www-data /var/lib/php/sessions \
 && chown -R mysql:mysql /var/run/mysqld

# ── 5. 脚本 ──────────────────────────────────────────────────────────
COPY entrypoint.sh      /usr/local/bin/entrypoint.sh
COPY install-cacti.php  /usr/local/bin/install-cacti.php
COPY lab-state.php      /usr/local/bin/lab-state.php
RUN chmod 0755 /usr/local/bin/entrypoint.sh \
 && chmod 0644 /usr/local/bin/install-cacti.php /usr/local/bin/lab-state.php

HEALTHCHECK --interval=15s --timeout=5s --start-period=90s --retries=10 \
    CMD curl -fsS -o /dev/null http://127.0.0.1/cacti/index.php || exit 1

EXPOSE 80

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]

LABEL org.opencontainers.image.title="topsec/cacti:1.2.31" \
      org.opencontainers.image.description="Cacti 1.2.31 lab for the 4HTTP2ROOT unauthenticated RCE chain" \
      org.opencontainers.image.vendor="topsec" \
      advisory="4HTTP2ROOT / 4HTTP2SHELL (no CVE assigned)"
