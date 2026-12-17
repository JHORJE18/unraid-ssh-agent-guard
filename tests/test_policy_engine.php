<?php
/**
 * Unit & regression tests for SSH Agent Guard PolicyEngine.
 * Run with: php tests/test_policy_engine.php
 */

declare(strict_types=1);

require_once __DIR__ . '/../src/usr/local/emhttp/plugins/ssh-agent-guard/include/Config.php';
require_once __DIR__ . '/../src/usr/local/emhttp/plugins/ssh-agent-guard/include/PolicyEngine.php';

use SshAgentGuard\Config;
use SshAgentGuard\PolicyEngine;

$failures = 0;

function assertTrue(bool $cond, string $label): void
{
    global $failures;
    if ($cond) {
        echo "[PASS] {$label}\n";
    } else {
        echo "[FAIL] {$label}\n";
        $failures++;
    }
}

$cfg = Config::getDefault();
$cfg['agents'] = [
    [
        'id' => 'ro-agent',
        'name' => 'ReadOnly',
        'enabled' => true,
        'pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test',
        'from_ip' => '192.168.1.50',
        'profile' => 'readonly',
    ],
    [
        'id' => 'paused-agent',
        'name' => 'Paused',
        'enabled' => false,
        'pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey2 test',
        'from_ip' => '',
        'profile' => 'readonly',
    ],
    [
        'id' => 'elev-agent',
        'name' => 'Elevatable',
        'enabled' => true,
        'pubkey' => 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey3 test',
        'from_ip' => '',
        'profile' => 'elevated_on_demand',
    ],
];
$cfg['presets']['docker_control'] = true;

$now = 1700000000;

// 1. Read-only allowed
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker ps', $now)['allowed'] === true, 'Allow docker ps');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker logs --tail 50 plex', $now)['allowed'] === true, 'Allow docker logs --tail 50');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker stats --no-stream', $now)['allowed'] === true, 'Allow docker stats --no-stream');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'df -h', $now)['allowed'] === true, 'Allow df -h');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'smartctl -H /dev/sda', $now)['allowed'] === true, 'Allow smartctl -H /dev/sda');

// 2. Shell injection blocked
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker ps; rm -rf /', $now)['allowed'] === false, 'Block semicolon');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker ps && id', $now)['allowed'] === false, 'Block &&');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker ps | grep plex', $now)['allowed'] === false, 'Block pipe');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'echo $(whoami)', $now)['allowed'] === false, 'Block command substitution');

// 3. Hanging / dangerous docker & sys flags blocked
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker logs -f plex', $now)['allowed'] === false, 'Block docker logs -f');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker logs -ft plex', $now)['allowed'] === false, 'Block docker logs -ft');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker stats', $now)['allowed'] === false, 'Block docker stats without --no-stream');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker inspect plex', $now)['allowed'] === false, 'Block docker inspect by default');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'date -f /boot/config/shadow', $now)['allowed'] === false, 'Block date -f');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'free -s 1', $now)['allowed'] === false, 'Block free -s');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'smartctl -H /boot/config/shadow', $now)['allowed'] === false, 'Block smartctl non-device path');

// 4. Opt-in docker_inspect & docker compose -f path validation
$insp = $cfg;
$insp['presets']['docker_inspect'] = true;
assertTrue(PolicyEngine::evaluate($insp, 'ro-agent', 'docker inspect plex', $now)['allowed'] === true, 'Allow docker inspect when enabled');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker compose -f /mnt/user/appdata/plex/compose.yml ps', $now)['allowed'] === true, 'Allow docker compose -f in appdata');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker compose -f /boot/config/shadow ps', $now)['allowed'] === false, 'Block docker compose -f outside allowed paths');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'docker compose --env-file=/mnt/user/appdata/plex/.env ps', $now)['allowed'] === false, 'Block docker compose --env-file=.env');

// 5. File command flag & path traversal bypasses
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'cat /mnt/user/appdata/plex/config.xml', $now)['allowed'] === true, 'Allow appdata file');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'cat /mnt/user/appdata/../boot/config/shadow', $now)['allowed'] === false, 'Block path traversal');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'cat /mnt/user/appdata/stack/.env', $now)['allowed'] === false, 'Block .env glob');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'cat /boot/config/shadow', $now)['allowed'] === false, 'Block /boot/config/shadow');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'tail -f /var/log/syslog', $now)['allowed'] === false, 'Block tail -f');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'tail -n 50 /var/log/syslog', $now)['allowed'] === true, 'Allow tail -n 50');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep -n foo /boot/config/shadow', $now)['allowed'] === false, 'Block grep -n foo /boot/config/shadow');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep -e foo /boot/config/shadow', $now)['allowed'] === false, 'Block grep -e foo /boot/config/shadow');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep -f /boot/config/shadow /mnt/user/appdata/x.txt', $now)['allowed'] === false, 'Block grep -f');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep --file=/boot/config/shadow foo /mnt/user/appdata/x.txt', $now)['allowed'] === false, 'Block grep --file=');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep -R foo /mnt/user/appdata', $now)['allowed'] === false, 'Block grep -R symlink traversal');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'grep -rn foo /mnt/user/appdata', $now)['allowed'] === true, 'Allow grep -rn in appdata');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'find -L /mnt/user/appdata -name "*.yml"', $now)['allowed'] === false, 'Block find -L');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'find /mnt/user/appdata -exec id ;', $now)['allowed'] === false, 'Block find -exec');
assertTrue(PolicyEngine::evaluate($cfg, 'ro-agent', 'find /mnt/user/appdata -name "*.yml"', $now)['allowed'] === true, 'Allow safe find in appdata');

// 6. Paused & unknown agents & kill switch
assertTrue(PolicyEngine::evaluate($cfg, 'paused-agent', 'docker ps', $now)['allowed'] === false, 'Block paused agent');
assertTrue(PolicyEngine::evaluate($cfg, 'missing-agent', 'docker ps', $now)['allowed'] === false, 'Block unknown agent');
$killed = $cfg;
$killed['enabled'] = false;
assertTrue(PolicyEngine::evaluate($killed, 'ro-agent', 'docker ps', $now)['allowed'] === false, 'Block when global kill switch is OFF');

// 7. Temporary elevation TTL
assertTrue(PolicyEngine::evaluate($cfg, 'elev-agent', 'docker restart plex', $now)['allowed'] === false, 'Deny docker restart without elevation');
$elev = $cfg;
$elev['elevated_until'] = $now + 600;
assertTrue(PolicyEngine::evaluate($elev, 'elev-agent', 'docker restart plex', $now)['allowed'] === true, 'Allow docker restart while elevated');
assertTrue(PolicyEngine::evaluate($elev, 'elev-agent', 'docker restart plex', $now + 700)['allowed'] === false, 'Deny docker restart after TTL expires');

// 8. Custom rules & --flag=path checking
$custom = $cfg;
$custom['custom_rules'][] = [
    'id' => 'r1',
    'name' => 'Allow custom script',
    'enabled' => true,
    'match_type' => 'prefix',
    'pattern' => '/usr/local/bin/my-status',
    'require_elevation' => false,
    'check_paths' => true,
];
assertTrue(PolicyEngine::evaluate($custom, 'ro-agent', '/usr/local/bin/my-status', $now)['allowed'] === true, 'Allow prefix custom rule');
assertTrue(PolicyEngine::evaluate($custom, 'ro-agent', '/usr/local/bin/my-status --file=/boot/config/shadow', $now)['allowed'] === false, 'Block --file=/boot/... in custom rule');

if ($failures > 0) {
    fwrite(STDERR, "{$failures} test(s) failed.\n");
    exit(1);
}
echo "All tests passed!\n";
exit(0);
