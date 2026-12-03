<?php

/**
 * @file
 * 在构建期以非交互方式安装 Drupal 11.3.22 站点（PostgreSQL 后端）。
 *
 * 复刻 core/scripts/drupal 里 InstallCommand::install() 的做法：给
 * install_drupal() 传 $settings 数组，installer 就会走非交互分支，
 * 用 'forms' 里的值代替浏览器表单提交。
 *
 * 只用于实验室环境，不要在生产里用。
 */

use Drupal\Component\Utility\Crypt;

$root = '/var/www/html';
chdir($root);

$class_loader = require_once $root . '/autoload.php';

// installer 以 CLI 运行时需要这几个超全局量
$_SERVER['HTTP_HOST'] = 'localhost';
$_SERVER['REQUEST_URI'] = '/core/install.php';
$_SERVER['REMOTE_ADDR'] = '127.0.0.1';
$_SERVER['SCRIPT_NAME'] = '/core/install.php';
$_SERVER['REQUEST_METHOD'] = 'GET';

$db_name = getenv('DRUPAL_DB_NAME') ?: 'drupal';
$db_user = getenv('DRUPAL_DB_USER') ?: 'drupal';
$db_pass = getenv('DRUPAL_DB_PASS') ?: 'drupal';
$db_host = getenv('DRUPAL_DB_HOST') ?: '127.0.0.1';
$db_port = (int) (getenv('DRUPAL_DB_PORT') ?: 5432);

$admin_user = getenv('DRUPAL_ADMIN_USER') ?: 'admin';
$admin_pass = getenv('DRUPAL_ADMIN_PASS') ?: 'admin';
$site_name  = getenv('DRUPAL_SITE_NAME') ?: 'Drupal 11.3.22 Lab';
$site_mail  = getenv('DRUPAL_SITE_MAIL') ?: 'admin@example.com';

$site_path = 'sites/default';

// 和 InstallCommand 一样：先把目录和 settings.php 准备好
if (!is_dir($root . '/' . $site_path)) {
  mkdir($root . '/' . $site_path, 0775, TRUE);
}
if (!file_exists($root . '/' . $site_path . '/settings.php')) {
  copy($root . '/sites/default/default.settings.php',
       $root . '/' . $site_path . '/settings.php');
}

$pgsql_ns = 'Drupal\\pgsql\\Driver\\Database\\pgsql';

$parameters = [
  'interactive' => FALSE,
  'site_path' => $site_path,
  'parameters' => [
    'profile' => 'standard',
    'langcode' => 'en',
  ],
  'forms' => [
    'install_settings_form' => [
      'driver' => $pgsql_ns,
      $pgsql_ns => [
        'database' => $db_name,
        'username' => $db_user,
        'password' => $db_pass,
        'host' => $db_host,
        'port' => (string) $db_port,
        'prefix' => '',
      ],
    ],
    'install_configure_form' => [
      'site_name' => $site_name,
      'site_mail' => $site_mail,
      'account' => [
        'name' => $admin_user,
        'mail' => $site_mail,
        'pass' => [
          'pass1' => $admin_pass,
          'pass2' => $admin_pass,
        ],
      ],
      'enable_update_status_module' => TRUE,
      // Checkboxes::valueCallback() 要求程序化提交时用 NULL 表示不勾选
      'enable_update_status_emails' => NULL,
    ],
  ],
];

require_once $root . '/core/includes/install.core.inc';

try {
  install_drupal($class_loader, $parameters, function ($install_state) {
    static $last = NULL;
    $task = $install_state['active_task'] ?? '';
    if ($task !== $last) {
      $last = $task;
      fwrite(STDERR, "  [install] $task\n");
    }
  });
}
catch (\Throwable $e) {
  fwrite(STDERR, "[-] 安装失败: " . get_class($e) . ': ' . $e->getMessage() . "\n");
  exit(1);
}

// 收紧 settings.php 权限（模拟真实站点的加固状态，也是 advisory 提到的缓解点）
@chmod($root . '/' . $site_path . '/settings.php', 0644);

fwrite(STDERR, "[+] Drupal 安装完成\n");
fwrite(STDERR, "    管理员: $admin_user / $admin_pass\n");
exit(0);
