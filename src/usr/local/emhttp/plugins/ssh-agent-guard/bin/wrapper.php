#!/usr/bin/php
<?php
/**
 * SSH Agent Guard - Forced-Command SSH Wrapper
 *
 * Executed directly by OpenSSH via `command="/usr/bin/php .../wrapper.php <agent_id>"`.
 * Never invokes /bin/sh; validates against PolicyEngine, executes argv via proc_open(),
 * and enforces a configurable execution timeout.
 */

declare(strict_types=1);

require_once __DIR__ . '/../include/Config.php';
require_once __DIR__ . '/../include/PolicyEngine.php';
require_once __DIR__ . '/../include/AuditLog.php';

use SshAgentGuard\AuditLog;
use SshAgentGuard\Config;
use SshAgentGuard\PolicyEngine;

$agentId = $argv[1] ?? '';
$rawCommand = getenv('SSH_ORIGINAL_COMMAND');
$rawCommand = ($rawCommand === false) ? '' : $rawCommand;

$sshClient = getenv('SSH_CLIENT');
$clientIp = 'unknown';
if ($sshClient !== false && trim($sshClient) !== '') {
    $parts = preg_split('/\s+/', trim($sshClient));
    $clientIp = $parts[0] ?? 'unknown';
}

$config = Config::load();
$result = PolicyEngine::evaluate($config, $agentId, $rawCommand);

AuditLog::append([
    'agent' => $agentId,
    'ip' => $clientIp,
    'cmd' => $rawCommand,
    'allowed' => $result['allowed'],
    'rule' => $result['rule'],
    'reason' => $result['reason'],
]);

if (!$result['allowed']) {
    fwrite(STDERR, "[SSH Agent Guard] DENIED ({$result['rule']}): {$result['reason']}\n");
    exit(1);
}

$execArgv = $result['argv'];
$descriptors = [
    0 => STDIN,
    1 => STDOUT,
    2 => STDERR,
];

$env = getenv();
if (empty($env['PATH'])) {
    $env['PATH'] = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';
}

$process = @proc_open($execArgv, $descriptors, $pipes, null, $env);
if (!is_resource($process)) {
    fwrite(STDERR, "[SSH Agent Guard] ERROR: Failed to execute command '{$execArgv[0]}'.\n");
    exit(127);
}

$timeout = Config::clampTimeout($config['command_timeout'] ?? Config::DEFAULT_TIMEOUT);
$start = microtime(true);
$exitCode = 1;

while (true) {
    $status = proc_get_status($process);
    if (!$status['running']) {
        $exitCode = (int)$status['exitcode'];
        break;
    }

    if ((microtime(true) - $start) >= $timeout) {
        @proc_terminate($process, 15);
        $waitStart = microtime(true);
        while ((microtime(true) - $waitStart) < 2.0) {
            $st = proc_get_status($process);
            if (!$st['running']) {
                break;
            }
            usleep(100000);
        }
        $st = proc_get_status($process);
        if ($st['running']) {
            @proc_terminate($process, 9);
        }
        @proc_close($process);

        AuditLog::append([
            'agent' => $agentId,
            'ip' => $clientIp,
            'cmd' => $rawCommand,
            'allowed' => false,
            'rule' => 'timeout',
            'reason' => "Command terminated after exceeding {$timeout}s timeout.",
        ]);
        fwrite(STDERR, "\n[SSH Agent Guard] TIMEOUT: Command exceeded {$timeout}s limit.\n");
        exit(124);
    }

    usleep(100000);
}

@proc_close($process);
exit($exitCode >= 0 ? $exitCode : 1);
