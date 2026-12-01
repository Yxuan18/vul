#!/bin/bash
# topsec/cacti:1.2.31 启动脚本
#
# 单容器内同时跑 MariaDB 和 Apache，顺序：
#   初始化数据库目录 → 起 mariadbd → 建库建用户 → 导入 cacti.sql
#   → 生成 include/config.php → 跑 Cacti 安装器（仅首次）
#   → 按需调整实验状态 → 起 Apache
#
# 不用 exec 直接切 Apache：需要捕获信号优雅关闭 MariaDB。

set -uo pipefail

CACTI_ROOT="${CACTI_ROOT:-/var/www/html/cacti}"
MYSQL_DATA=/var/lib/mysql
DB_NAME="${CACTI_DB_NAME:-cacti}"
DB_USER="${CACTI_DB_USER:-cacti}"
DB_PASS="${CACTI_DB_PASS:-cacti}"
DB_HOST="${CACTI_DB_HOST:-127.0.0.1}"
DB_PORT="${CACTI_DB_PORT:-3306}"
ADMIN_USER="${CACTI_ADMIN_USER:-admin}"
ADMIN_PASS="${CACTI_ADMIN_PASS:-admin}"
INSTALL_MARKER="$CACTI_ROOT/include/.lab-installed"

log() { echo "[entrypoint] $*"; }

# ── 优雅关闭 ─────────────────────────────────────────────────────────
cleanup() {
  log "收到停止信号，正在关闭…"
  if [ -n "${APACHE_PID:-}" ] && kill -0 "$APACHE_PID" 2>/dev/null; then
    kill -TERM "$APACHE_PID" 2>/dev/null || true
    wait "$APACHE_PID" 2>/dev/null || true
  fi
  if [ -S /var/run/mysqld/mysqld.sock ] || [ -f "$MYSQL_DATA/ibdata1" ]; then
    mysqladmin --protocol=socket --socket=/var/run/mysqld/mysqld.sock \
               -u root shutdown 2>/dev/null || true
  fi
  log "已停止。"
  exit 0
}
trap cleanup SIGTERM SIGINT SIGQUIT

# ── 1. 初始化数据库目录 ──────────────────────────────────────────────
if [ ! -d "$MYSQL_DATA/mysql" ]; then
  log "初始化 MariaDB 数据目录…"
  mkdir -p "$MYSQL_DATA" /var/run/mysqld
  chown -R mysql:mysql "$MYSQL_DATA" /var/run/mysqld
  mariadb-install-db --user=mysql --datadir="$MYSQL_DATA" \
                     --auth-root-authentication-method=normal >/dev/null 2>&1 || {
    log "初始化失败"; exit 1;
  }
fi

# Cacti 的会话表用 utf8mb4，且需要非严格模式（部分老 schema 有零值日期）
cat > /etc/mysql/conf.d/lab.cnf <<EOF
[mysqld]
bind-address            = 127.0.0.1
port                    = ${DB_PORT}
max_connections         = 151
sql_mode                = NO_ENGINE_SUBSTITUTION
character-set-server    = utf8mb4
collation-server        = utf8mb4_general_ci
skip-name-resolve
EOF

# ── 2. 启动 MariaDB ──────────────────────────────────────────────────
log "启动 MariaDB…"
mariadbd --user=mysql --datadir="$MYSQL_DATA" --skip-networking=0 \
         --socket=/var/run/mysqld/mysqld.sock >"$MYSQL_DATA/lab-stderr.log" 2>&1 &
MARIADB_PID=$!

for _ in $(seq 1 60); do
  mysqladmin --protocol=socket --socket=/var/run/mysqld/mysqld.sock \
             -u root ping >/dev/null 2>&1 && break
  sleep 1
done
mysqladmin --protocol=socket --socket=/var/run/mysqld/mysqld.sock -u root ping >/dev/null 2>&1 || {
  log "MariaDB 启动失败，日志："; tail -40 "$MYSQL_DATA/lab-stderr.log"; exit 1;
}
log "MariaDB 就绪（port=${DB_PORT}, max_connections=151）"

MYSQL_ROOT="mysql --protocol=socket --socket=/var/run/mysqld/mysqld.sock -u root"

# ── 3. 建库建用户（幂等）─────────────────────────────────────────────
$MYSQL_ROOT -e "CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\`
                CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;"
$MYSQL_ROOT -e "CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';"
$MYSQL_ROOT -e "CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';"
$MYSQL_ROOT -e "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'127.0.0.1';"
$MYSQL_ROOT -e "GRANT ALL PRIVILEGES ON \`${DB_NAME}\`.* TO '${DB_USER}'@'localhost';"
$MYSQL_ROOT -e "FLUSH PRIVILEGES;"

# ── 4. 生成 include/config.php ───────────────────────────────────────
cat > "$CACTI_ROOT/include/config.php" <<EOF
<?php
/* 由 entrypoint.sh 生成 —— 实验环境，凭据故意设弱，严禁暴露公网 */
\$database_type     = 'mysql';
\$database_default  = '${DB_NAME}';
\$database_hostname = '${DB_HOST}';
\$database_username = '${DB_USER}';
\$database_password = '${DB_PASS}';
\$database_port     = '${DB_PORT}';
\$database_retries  = 5;
\$database_ssl      = false;
\$database_ssl_key  = '';
\$database_ssl_cert = '';
\$database_ssl_ca   = '';
\$database_persist  = false;
EOF
chown www-data:www-data "$CACTI_ROOT/include/config.php"

# ── 5. 首次启动：导入 schema 并运行安装器 ────────────────────────────
if [ ! -f "$INSTALL_MARKER" ]; then
  TABLE_COUNT=$($MYSQL_ROOT -N -B -e \
     "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema='${DB_NAME}';" 2>/dev/null)
  if [ "${TABLE_COUNT:-0}" -lt 10 ]; then
    log "导入 cacti.sql（${TABLE_COUNT:-0} 张表 → 期望 113 张）…"
    $MYSQL_ROOT "$DB_NAME" < "$CACTI_ROOT/cacti.sql" || { log "导入失败"; exit 1; }
  fi

  log "运行 Cacti 安装器（非交互）…"
  cd "$CACTI_ROOT" || exit 1
  php /usr/local/bin/install-cacti.php || { log "安装器失败"; exit 1; }

  # 安装器以 root 跑，生成的日志/缓存归 root；Apache 是 www-data，得改回来
  chown -R www-data:www-data "$CACTI_ROOT/log" "$CACTI_ROOT/cache" "$CACTI_ROOT/rra"

  touch "$INSTALL_MARKER"
  chown www-data:www-data "$INSTALL_MARKER"
  log "安装完成。"
else
  log "检测到已安装，跳过安装。"
  # 容器重启后也可能因挂卷等原因属主变化，每次都纠正一次
  chown -R www-data:www-data "$CACTI_ROOT/log" "$CACTI_ROOT/cache" "$CACTI_ROOT/rra"
fi

# ── 6. 按需调整实验状态 ──────────────────────────────────────────────
# LAB_MODE=exploit：guest 用户启用 + 一个可被实时轮询的本地设备（默认）
# LAB_MODE=clean  ：guest 用户禁用（对照组 —— 同样的攻击请求全部失败）
log "应用 LAB_MODE=${LAB_MODE:-exploit}…"
cd "$CACTI_ROOT" && php /usr/local/bin/lab-state.php "${LAB_MODE:-exploit}" || {
  log "警告：实验状态设置未完全成功，站点仍会启动（见上面的输出）"
}

# ── 7. 起 Apache ─────────────────────────────────────────────────────
# Debian 的 apache2 需要前台模式 + 避免它自己去 fork 到后台
log "启动 Apache…"
# envvars 里有未定义变量引用，set -u 下会炸，临时关掉
set +u
. /etc/apache2/envvars
set -u
apache2 -DFOREGROUND &
APACHE_PID=$!
log "就绪：http://127.0.0.1/cacti/  （管理员 ${ADMIN_USER} / ${ADMIN_PASS}）"

wait "$APACHE_PID"
