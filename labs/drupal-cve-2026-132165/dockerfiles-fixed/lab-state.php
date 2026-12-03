<?php

/**
 * @file
 * 实验室状态操作工具（仅用于 yixuan/drupal:11.3.22 对照镜像）。
 *
 * 用法：
 *   php lab-state.php status           # 打印当前安装状态
 *   php lab-state.php stuck            # 植入「卡死安装」状态
 *   php lab-state.php clean            # 恢复成正常已安装状态
 *
 * 「卡死安装」的含义：站点已经装完、内容和用户都在，但 state 里的
 * install_task 不是 'done'。这正是 CVE-2026-132165 成立的**前提状态**。
 *
 * 说明清楚：这个状态在本实验里是**预置**的，不是攻击者通过网络能制造的。
 * 攻击者真正能远程制造它的途径是让数据库在安装器做校验时临时不可达
 * （资源耗尽竞态），那是另一套动作，见 README 的「诚实边界」一节。
 */

use Drupal\Core\DrupalKernel;
use Drupal\Core\Site\Settings;

$root = '/var/www/html';
chdir($root);

$class_loader = require_once $root . '/autoload.php';

$kernel = new DrupalKernel('prod', $class_loader, FALSE);
$kernel::bootEnvironment();
$kernel->setSitePath('sites/default');
Settings::initialize($kernel->getAppRoot(), $kernel->getSitePath(), $class_loader);
$kernel->boot();

$state = \Drupal::state();
$mode = $argv[1] ?? 'status';

switch ($mode) {
  case 'status':
    $task = $state->get('install_task');
    $time = $state->get('install_time');
    printf("install_task  = %s\n", var_export($task, TRUE));
    printf("install_time  = %s\n", var_export($time, TRUE));
    printf("判定          = %s\n", $task === 'done'
      ? '正常已安装（install.php 会拒绝重装）'
      : '卡死状态（install.php 会继续安装流程）');
    break;

  case 'stuck':
    // 真实的卡死形态：装完了、install_time 有值，但 install_task 停在
    // configure-site 表单之前的那一步。
    $state->set('install_task', 'install_install_profile');
    if (!$state->get('install_time')) {
      $state->set('install_time', \Drupal::time()->getRequestTime());
    }
    echo "[+] 已植入卡死安装状态：install_task=install_install_profile\n";
    break;

  case 'clean':
    $state->set('install_task', 'done');
    echo "[+] 已恢复为正常已安装状态：install_task=done\n";
    break;

  default:
    fwrite(STDERR, "用法: php lab-state.php {status|stuck|clean}\n");
    exit(1);
}

$kernel->shutdown();
