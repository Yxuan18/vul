<?php

/**
 * @file
 * 非交互安装 Cacti 1.2.31（仅由 entrypoint.sh 在首次启动时调用）。
 *
 * schema 由 entrypoint 用 `mysql < cacti.sql` 导入；本脚本负责剩下的初始化：
 * 数据源 profile、默认模板、轮询器设置，以及几个跟容器路径相关的配置。
 *
 * 用 Cacti 自带的 cli/install_cacti.php 而不是手写 SQL，
 * 是因为安装器会写入一串 install_* 状态键，漏了它站点会一直认为没装完。
 */

$root = getenv('CACTI_ROOT') ?: '/var/www/html/cacti';
chdir($root);

if (!file_exists($root . '/include/config.php')) {
	fwrite(STDERR, "[install] 缺少 include/config.php\n");
	exit(1);
}

// ── 1. 跑 Cacti 自带 CLI 安装器 ──────────────────────────────────────
// rrdtool 版本必须传纯版本号（如 1.7），cron 只接受 60 或 300
$rrd_ver = trim(shell_exec('rrdtool --version 2>/dev/null | head -1') ?: '');
preg_match('/([0-9]+\.[0-9]+)/', $rrd_ver, $m);
$rrd_ver = $m[1] ?? '1.7';

$cmd = sprintf(
	'php %s --accept-eula --install --mode=1 --rrdtool=%s --theme=modern --cron=300 2>&1',
	escapeshellarg($root . '/cli/install_cacti.php'),
	escapeshellarg($rrd_ver)
);

echo "[install] 执行: $cmd\n";

$output = [];
$rc = 0;
exec($cmd, $output, $rc);

foreach ($output as $line) {
	// 安装器输出很多，只保留有信息量的
	if (stripos($line, 'error') !== false ||
	    stripos($line, 'fail') !== false ||
	    stripos($line, 'complete') !== false ||
	    stripos($line, 'install') !== false) {
		echo "  " . $line . "\n";
	}
}

// 安装器即使成功也可能返回非 0，真正的判据是数据库里的 install 状态
require_once $root . '/include/cli_check.php';

$install_step = read_config_option('install_step', true);
echo "[install] install_step = " . var_export($install_step, true) . "\n";

if ($install_step != 100 && $install_step != 98) {
	// 98 = STEP_COMPLETE, 100 = PROGRESS_COMPLETE
	fwrite(STDERR, "[install] 安装未完成（install_step={$install_step}），退出\n");
	foreach ($output as $line) {
		fwrite(STDERR, "  " . $line . "\n");
	}
	exit(1);
}

// ── 2. 补容器相关路径 ────────────────────────────────────────────────
$rrdtool = trim(shell_exec('command -v rrdtool') ?: '');

$settings = [
	'path_php_binary'     => PHP_BINARY,
	'path_rrdtool'        => $rrdtool ?: '/usr/bin/rrdtool',
	'path_cactilog'       => $root . '/log/cacti.log',
	'realtime_cache_path' => $root . '/cache',
	'realtime_enabled'    => 'on',
];

foreach ($settings as $name => $value) {
	set_config_option($name, $value);
	echo "[install] {$name} = {$value}\n";
}

// ── 3. 设置管理员口令 ────────────────────────────────────────────────
// cacti.sql 里 admin 的口令是 md5('admin')，Cacti 会照用；
// 环境变量给了不同口令时才覆盖。
$admin_user = getenv('CACTI_ADMIN_USER') ?: 'admin';
$admin_pass = getenv('CACTI_ADMIN_PASS') ?: 'admin';

if ($admin_pass !== 'admin') {
	$hash = password_hash($admin_pass, PASSWORD_DEFAULT);
	db_execute_prepared("UPDATE user_auth SET password = ?
		WHERE username = ? AND realm = 0",
		[$hash, $admin_user]);
	echo "[install] 已设置 {$admin_user} 的口令\n";
}

echo "[install] 完成\n";
db_close();
