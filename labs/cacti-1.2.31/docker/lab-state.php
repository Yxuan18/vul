<?php

/**
 * @file
 * 实验室状态设置（仅用于 topsec/cacti:1.2.31 复现镜像）。
 *
 * 用法：
 *   php lab-state.php exploit    # 攻击模式：启用 guest + 备好可轮询的图
 *   php lab-state.php clean      # 对照组：禁用 guest 用户
 *   php lab-state.php status     # 打印当前状态
 *
 * ── exploit 模式 ─────────────────────────────────────────────────────
 * Cacti 出厂时 guest 用户就存在（cacti.sql 里有 id=3 的 guest 行），
 * 但 settings.guest_user 默认是 '0'（No User），等于没启用。
 * 把它设成 'guest'，匿名访客才被认成 guest 身份 —— 这是攻击链第一步。
 * 这是 Cacti 的正常配置项，不是我们造的洞。
 *
 * 第 4 步 graph_realtime.php 需要 local_graph_id，所以还要有一张图。
 * 用 Cacti 自带的 Local Linux Machine 模板给本机建一个设备再建图；
 * 该设备的 poller_item 里会有一行 action=1（SCRIPT），
 * 正是第 3 步要 UPDATE 的那一行。
 *
 * ── clean 模式 ───────────────────────────────────────────────────────
 * settings.guest_user 设回 '0'。匿名请求拿不到 guest 身份，
 * 同样四个请求全部失败 —— 对照组。
 * Cacti 官方至今未发布 1.2.32，所以对照组只能靠关功能，
 * 不能靠换补丁版本。README 里说明了这一点。
 */

$root = getenv('CACTI_ROOT') ?: '/var/www/html/cacti';
chdir($root);

require_once $root . '/include/cli_check.php';

$mode = $argv[1] ?? 'status';

/* ── 辅助 ──────────────────────────────────────────────────────────── */

function lab_guest_id() {
	return db_fetch_cell("SELECT id FROM user_auth WHERE username = 'guest' LIMIT 1");
}

/** 找一张可用的图 id */
function lab_pick_graph() {
	return db_fetch_cell("SELECT gl.id
		FROM graph_local AS gl
		INNER JOIN graph_templates_graph AS gtg ON gtg.local_graph_id = gl.id
		WHERE gl.host_id > 0
		ORDER BY gl.id LIMIT 1");
}

/** 跑一个 Cacti CLI 工具，返回 [rc, 输出] */
function lab_cli($script, $args) {
	global $root;
	$cmd = sprintf('php %s %s 2>&1',
		escapeshellarg($root . '/cli/' . $script), $args);
	$out = [];
	$rc  = 0;
	exec($cmd, $out, $rc);
	return [$rc, implode("\n", $out)];
}

/**
 * 确保存在「设备 + 图 + poller_item 行」。
 * 全程用 Cacti 自己的 CLI，避免手写这么多关联表。
 */
function lab_ensure_graph() {
	// 1) 找 Local Linux Machine 设备模板
	$ht = db_fetch_cell("SELECT id FROM host_template
		WHERE name = 'Local Linux Machine' LIMIT 1");
	if (empty($ht)) {
		echo "[lab] 找不到 Local Linux Machine 模板\n";
		return false;
	}

	// 2) 建设备（已存在就复用）
	$host_id = db_fetch_cell("SELECT id FROM host WHERE description = 'Lab Localhost' LIMIT 1");
	if (empty($host_id)) {
		list($rc, $out) = lab_cli('add_device.php', sprintf(
			'--description=%s --ip=127.0.0.1 --template=%d --avail=none --version=0 --quiet',
			escapeshellarg('Lab Localhost'), (int) $ht
		));
		$host_id = db_fetch_cell("SELECT id FROM host WHERE description = 'Lab Localhost' LIMIT 1");
		echo "[lab] add_device rc={$rc} host_id=" . var_export($host_id, true) . "\n";
		if (empty($host_id)) {
			echo "  " . trim($out) . "\n";
			return false;
		}
	} else {
		echo "[lab] 设备已存在 host_id={$host_id}\n";
	}

	// 3) 已有图就直接用
	$graph = lab_pick_graph();
	if (!empty($graph)) {
		echo "[lab] 图已存在 local_graph_id={$graph}\n";
		return $graph;
	}

	// 4) 建图：该设备模板下的图模板
	$gt = db_fetch_cell_prepared("SELECT id FROM graph_templates
		WHERE id IN (SELECT graph_template_id FROM host_template_graph WHERE host_template_id = ?)
		ORDER BY id LIMIT 1", [$ht]);
	if (empty($gt)) {
		$gt = db_fetch_cell("SELECT id FROM graph_templates ORDER BY id LIMIT 1");
	}

	list($rc, $out) = lab_cli('add_graphs.php', sprintf(
		'--graph-type=cg --graph-template-id=%d --host-id=%d --quiet',
		(int) $gt, (int) $host_id
	));
	$graph = lab_pick_graph();
	echo "[lab] add_graphs rc={$rc} local_graph_id=" . var_export($graph, true) . "\n";
	if (empty($graph)) {
		echo "  " . trim($out) . "\n";
		return false;
	}

	return $graph;
}

/** 确认 poller_item 里有 action=1 的行（第 3 步 UPDATE 的目标） */
function lab_report_poller_items() {
	$n = db_fetch_cell("SELECT COUNT(*) FROM poller_item WHERE action = 1");
	echo "[lab] poller_item action=1 的行数 = " . var_export($n, true) . "\n";
	return $n;
}

/* ── 主流程 ────────────────────────────────────────────────────────── */

switch ($mode) {
	case 'status':
		$guest = read_config_option('guest_user');
		printf("guest_user 设置      = %s\n", var_export($guest, true));
		printf("guest 账号 id        = %s\n", var_export(lab_guest_id(), true));
		printf("可用 local_graph_id  = %s\n", var_export(lab_pick_graph(), true));
		printf("poller_item(action=1)= %s\n", var_export(
			db_fetch_cell("SELECT COUNT(*) FROM poller_item WHERE action = 1"), true));
		printf("判定                 = %s\n", ($guest == 'guest')
			? '攻击模式（guest 身份可用）'
			: '对照组（guest 被禁用）');
		break;

	case 'exploit':
		set_config_option('guest_user', 'guest');
		echo "[lab] settings.guest_user = guest\n";

		set_config_option('realtime_enabled', 'on');
		set_config_option('realtime_cache_path', $root . '/cache');
		echo "[lab] realtime_enabled = on\n";

		lab_ensure_graph();
		lab_report_poller_items();

		// 清掉 guest 的 settings_user 残留，保证从干净状态开始
		$gid = lab_guest_id();
		if (!empty($gid)) {
			db_execute_prepared("DELETE FROM settings_user WHERE user_id = ?", [$gid]);
		}
		echo "[lab] 已清空 guest 的用户设置\n";
		echo "[+] exploit 模式就绪\n";
		break;

	case 'clean':
		set_config_option('guest_user', '0');
		echo "[lab] settings.guest_user = 0（guest 身份已禁用）\n";

		$gid = lab_guest_id();
		if (!empty($gid)) {
			db_execute_prepared("DELETE FROM settings_user WHERE user_id = ?", [$gid]);
		}
		echo "[lab] 已清空 guest 的用户设置\n";
		echo "[+] clean 模式就绪（对照组）\n";
		break;

	default:
		fwrite(STDERR, "用法: php lab-state.php {exploit|clean|status}\n");
		exit(1);
}

db_close();
