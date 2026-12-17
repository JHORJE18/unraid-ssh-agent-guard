#!/usr/bin/php
<?php
/**
 * SSH Agent Guard - CLI Key Sync Helper
 *
 * Used by the .plg install, boot, and remove hooks:
 *   php sync-keys.php --sync
 *   php sync-keys.php --remove
 */

declare(strict_types=1);

require_once __DIR__ . '/../include/Config.php';
require_once __DIR__ . '/../include/KeySync.php';

use SshAgentGuard\Config;
use SshAgentGuard\KeySync;

$mode = $argv[1] ?? '--sync';

if ($mode === '--remove') {
    KeySync::removeManagedBlock();
    fwrite(STDOUT, "SSH Agent Guard: managed authorized_keys block removed.\n");
    exit(0);
}

$config = Config::load();
if (!is_file(Config::getPath())) {
    Config::save($config);
}
$updated = KeySync::sync($config);
fwrite(STDOUT, "SSH Agent Guard: synced keys to " . implode(', ', $updated) . "\n");
exit(0);
