#!/bin/bash
# topsec/drupal:11.3.22 启动脚本
#
# 单容器内同时跑 PostgreSQL 和 Apache，顺序：
#   初始化 PGDATA → 起 postgres → 等就绪 → 建角色/库 → 装 Drupal（仅首次）
#   → 按需植入实验状态 → 起 Apache
#
# 不用 exec 直接切 Apache：需要捕获信号优雅关闭 PostgreSQL，
# 否则每次 docker stop 都会让 PG 走非正常关闭。

set -uo pipefail

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
PG_MAJOR="${PG_MAJOR:-17}"
PGPORT="${DRUPAL_DB_PORT:-5432}"
DRUPAL_ROOT=/var/www/html
INSTALL_MARKER="$DRUPAL_ROOT/sites/default/.lab-installed"

log() { echo "[entrypoint] $*"; }

# ── 优雅关闭 ─────────────────────────────────────────────────────────
cleanup() {
  log "收到停止信号，正在关闭…"
  if [ -n "${APACHE_PID:-}" ] && kill -0 "$APACHE_PID" 2>/dev/null; then
    kill -TERM "$APACHE_PID" 2>/dev/null || true
    wait "$APACHE_PID" 2>/dev/null || true
  fi
  if [ -r "$PGDATA/postmaster.pid" ]; then
    su postgres -c "/usr/lib/postgresql/${PG_MAJOR}/bin/pg_ctl -D '$PGDATA' -m fast -w stop" 2>/dev/null || true
  fi
  log "已停止。"
  exit 0
}
trap cleanup SIGTERM SIGINT SIGQUIT

# ── 1. 初始化 PostgreSQL 数据目录 ────────────────────────────────────
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  log "初始化 PostgreSQL 数据目录…"
  mkdir -p "$PGDATA" /var/run/postgresql
  chown -R postgres:postgres "$PGDATA" /var/run/postgresql
  chmod 700 "$PGDATA"
  su postgres -c "/usr/lib/postgresql/${PG_MAJOR}/bin/initdb -D '$PGDATA' \
      --auth-local=trust --auth-host=scram-sha-256 --encoding=UTF8 --locale=C" >/dev/null
fi

# 监听本机 TCP，并把 max_connections 调到 100（PG 默认值，正是文章里
# 「Apache 150 worker vs 100 连接槽」的那个比例）
cat >> "$PGDATA/postgresql.conf" <<EOF

# --- lab overrides ---
listen_addresses = '127.0.0.1'
port = ${PGPORT}
max_connections = 100
superuser_reserved_connections = 3
# 镜像里拆掉了 libllvm/libz3（瘦身），JIT 必须关闭，否则查询时会报错
jit = off
EOF
chown postgres:postgres "$PGDATA/postgresql.conf"

# 本机回环用 scram 认证（PG 17 initdb 默认就是 scram-sha-256）
grep -q '^host.*127.0.0.1/32' "$PGDATA/pg_hba.conf" || \
  echo "host all all 127.0.0.1/32 scram-sha-256" >> "$PGDATA/pg_hba.conf"

# ── 2. 启动 PostgreSQL ───────────────────────────────────────────────
log "启动 PostgreSQL…"
su postgres -c "/usr/lib/postgresql/${PG_MAJOR}/bin/pg_ctl -D '$PGDATA' \
    -l '$PGDATA/server.log' -w -t 60 start" >/dev/null || {
  log "PostgreSQL 启动失败，日志："; tail -40 "$PGDATA/server.log"; exit 1;
}

for _ in $(seq 1 60); do
  su postgres -c "/usr/lib/postgresql/${PG_MAJOR}/bin/pg_isready -h 127.0.0.1 -p ${PGPORT}" >/dev/null 2>&1 && break
  sleep 1
done
log "PostgreSQL 就绪（max_connections=100, port=${PGPORT}）"

# ── 3. 建角色和库（幂等）─────────────────────────────────────────────
DB_NAME="${DRUPAL_DB_NAME:-drupal}"
DB_USER="${DRUPAL_DB_USER:-drupal}"
DB_PASS="${DRUPAL_DB_PASS:-drupal}"

su postgres -c "psql -tAc \"SELECT 1 FROM pg_roles WHERE rolname='${DB_USER}'\"" | grep -q 1 || \
  su postgres -c "psql -c \"CREATE ROLE \\\"${DB_USER}\\\" LOGIN PASSWORD '${DB_PASS}' CREATEDB\"" >/dev/null

su postgres -c "psql -tAc \"SELECT 1 FROM pg_database WHERE datname='${DB_NAME}'\"" | grep -q 1 || \
  su postgres -c "createdb -O '${DB_USER}' '${DB_NAME}'"

# ── 4. 首次启动时安装 Drupal ─────────────────────────────────────────
if [ ! -f "$INSTALL_MARKER" ]; then
  log "首次启动，安装 Drupal 11.3.22（PostgreSQL 后端）…"
  cd "$DRUPAL_ROOT" || exit 1
  php /usr/local/bin/install-site.php || { log "安装失败"; exit 1; }
  chown -R www-data:www-data "$DRUPAL_ROOT/sites/default/files"
  touch "$INSTALL_MARKER"
  chown www-data:www-data "$INSTALL_MARKER"
  log "安装完成。"
else
  log "检测到已安装站点，跳过安装。"
fi

# ── 5. 按需植入实验状态 ──────────────────────────────────────────────
# LAB_MODE=stuck：把 install_task 从 'done' 改成安装中某一步，
#   复刻「站点装完但安装器没记下最后一步」的卡死状态。
#   这是**预置状态**，用于单独观察接管后果；攻击者远程制造该状态的
#   途径是让数据库在校验时临时不可达（资源耗尽竞态），见 README。
if [ "${LAB_MODE:-clean}" = "stuck" ]; then
  log "LAB_MODE=stuck：植入卡死安装状态（install_task≠done）"
  cd "$DRUPAL_ROOT" && php /usr/local/bin/lab-state.php stuck || {
    log "状态植入失败"; exit 1;
  }
fi

# ── 6. 起 Apache ─────────────────────────────────────────────────────
log "启动 Apache…"
apache2-foreground &
APACHE_PID=$!
log "就绪：http://127.0.0.1/ （管理员 ${DRUPAL_ADMIN_USER:-admin} / ${DRUPAL_ADMIN_PASS:-admin}）"

wait "$APACHE_PID"
