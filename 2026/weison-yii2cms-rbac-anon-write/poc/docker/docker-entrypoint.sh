#!/bin/bash
# Init MariaDB in the image's own datadir, install the schema, seed one admin,
# then hand off to Apache. Everything runs in this container so that
# `docker run -itdP <image>` is the whole launch command.
set -euo pipefail

DATADIR=/var/lib/mysql
SOCKET=/run/mysqld/mysqld.sock
DB_NAME=yii2cms
DB_USER=yii2cms
DB_PASS=yii2cms
ADMIN_USER=admin
ADMIN_PASS=admin123
ADMIN_EMAIL=admin@example.com

start_mysql() {
    mysqld --user=root --datadir="$DATADIR" --socket="$SOCKET" \
           --skip-networking=0 --bind-address=127.0.0.1 --port=3306 \
           --skip-name-resolve --innodb-buffer-pool-size=64M &
    MYSQLD_PID=$!
    for _ in $(seq 1 90); do
        if mysqladmin --socket="$SOCKET" ping --silent >/dev/null 2>&1; then
            return 0
        fi
        if ! kill -0 "$MYSQLD_PID" 2>/dev/null; then
            echo "mysqld exited during startup" >&2
            return 1
        fi
        sleep 1
    done
    echo "mysqld did not become reachable" >&2
    return 1
}

if [ ! -d "$DATADIR/mysql" ]; then
    echo "initialising database"
    mysql_install_db --user=root --datadir="$DATADIR" --basedir=/usr/local/mariadb \
        --auth-root-authentication-method=normal \
        > /tmp/mysql-init.log 2>&1 || { cat /tmp/mysql-init.log >&2; exit 1; }
fi

start_mysql

mysql --socket="$SOCKET" -uroot <<SQL
CREATE DATABASE IF NOT EXISTS ${DB_NAME} CHARACTER SET utf8;
CREATE USER IF NOT EXISTS '${DB_USER}'@'127.0.0.1' IDENTIFIED BY '${DB_PASS}';
CREATE USER IF NOT EXISTS '${DB_USER}'@'localhost' IDENTIFIED BY '${DB_PASS}';
GRANT ALL PRIVILEGES ON ${DB_NAME}.* TO '${DB_USER}'@'127.0.0.1';
GRANT ALL PRIVILEGES ON ${DB_NAME}.* TO '${DB_USER}'@'localhost';
FLUSH PRIVILEGES;
SQL

cat > /app/protected/core/config/dynamic.php <<PHP
<?php return array (
  'name' => 'yii2-cms',
  'language' => 'en',
  'components' =>
  array (
    'db' =>
    array (
      'class' => 'yii\\db\\Connection',
      'dsn' => 'mysql:host=127.0.0.1;port=3306;dbname=${DB_NAME}',
      'username' => '${DB_USER}',
      'password' => '${DB_PASS}',
      'charset' => 'utf8',
    ),
    'cache' =>
    array (
      'class' => 'yii\\caching\\FileCache',
      'keyPrefix' => 'basic',
    ),
  ),
  'params' =>
  array (
    'installed' => true,
    'databaseInstalled' => true,
  ),
);
PHP
chown www-data:www-data /app/protected/core/config/dynamic.php

if ! mysql --socket="$SOCKET" -u"${DB_USER}" -p"${DB_PASS}" -N -e \
     "select 1 from information_schema.tables where table_schema='${DB_NAME}' and table_name='admin'" | grep -q 1; then
  # `yii migrate` resolves to yii\console\controllers\MigrateController through
  # the framework's coreCommands map, not to core\commands\MigrateController.
  # Two consequences: that subclass's migrationPath (@core/migrations) never
  # applies, and its --includeModuleMigrations switch is unreachable from the
  # CLI. Both paths are therefore passed explicitly. Order matters -- the base
  # migration creates `setting`, which the file module's migration reads.
  echo "running migrations"
  cd /app/protected
  php yii migrate --interactive=0 --migrationPath=@core/migrations
  for m in file home news products; do
    php yii migrate --interactive=0 --migrationPath="@core/modules/${m}/migrations"
  done
  cd /app
fi

# Seeded admin. Its password is a normal Yii hash, so it logs in through the
# real form -- the lab has to be able to show a legitimate login first, or the
# forged cookie proves nothing about bypassing authentication.
if [ "$(mysql --socket="$SOCKET" -u"${DB_USER}" -p"${DB_PASS}" "${DB_NAME}" -N -e 'select count(*) from admin')" = "0" ]; then
  echo "seeding admin user ${ADMIN_USER}"
  cd /app/protected
  php -r '
    require "/app/protected/vendor/autoload.php";
    require "/app/protected/vendor/yiisoft/yii2/Yii.php";
    // console.php, not web.php: web.php declares an errorAction and the identity
    // cookie components, and a console ErrorHandler rejects errorAction outright.
    $cfg = yii\helpers\ArrayHelper::merge(
        require "/app/protected/core/config/common.php",
        require "/app/protected/core/config/console.php",
        require "/app/protected/core/config/dynamic.php"
    );
    new core\components\console\Application($cfg);
    $a = new core\modules\admin\models\Admin();
    $a->username = "admin";
    $a->email    = "admin@example.com";
    $a->status   = core\modules\admin\models\Admin::STATUS_ACTIVE;
    $a->password = "admin123";
    if (!$a->save()) { fwrite(STDERR, print_r($a->getErrors(), true)); exit(1); }
    echo "admin id=", $a->id, PHP_EOL;
  '
  cd /app
fi

exec apache2-foreground
