<?php
/**
 * SSH Agent Guard - Policy Evaluation Engine
 *
 * Pure, stateless evaluator shared by the live SSH forced-command wrapper
 * and the WebUI Dry-Run Simulator.
 *
 * Security properties:
 * - Rejects shell metacharacters and control characters before tokenization.
 * - Tokenizes arguments without invoking /bin/sh.
 * - Enforces strict per-command flag allowlists (prevents -f/--file/symlink/follow bypasses).
 * - Resolves paths with realpath() and blocks '..' traversal and denied globs/prefixes.
 */

declare(strict_types=1);

namespace SshAgentGuard;

class PolicyEngine
{
    public const PROFILES = ['readonly', 'docker_operator', 'elevated_on_demand', 'custom'];

    public static function getPresetsCatalog(): array
    {
        return [
            'sys_readonly' => [
                'label' => 'System Read-Only',
                'description' => 'Basic system health & resource inspection (df, free, uptime, uname, lsblk, date, whoami, id) with safe flags only.',
                'elevated' => false,
                'commands' => ['df', 'free', 'uptime', 'uname', 'lsblk', 'date', 'whoami', 'id'],
            ],
            'docker_readonly' => [
                'label' => 'Docker Read-Only',
                'description' => 'Inspect containers, logs (non-following), stats (--no-stream), images, networks, volumes, and compose status.',
                'elevated' => false,
                'commands' => [
                    'docker ps', 'docker logs', 'docker stats --no-stream',
                    'docker images', 'docker network ls', 'docker volume ls',
                    'docker compose ps', 'docker compose logs',
                ],
            ],
            'docker_inspect' => [
                'label' => 'Docker Inspect & Compose Config',
                'description' => 'Deep container/compose inspection. Warning: output may include container environment variables & secrets.',
                'elevated' => false,
                'commands' => ['docker inspect', 'docker compose config'],
            ],
            'docker_control' => [
                'label' => 'Docker Control',
                'description' => 'Start, stop, restart containers and run docker compose up/down/pull/restart.',
                'elevated' => true,
                'commands' => [
                    'docker start', 'docker stop', 'docker restart',
                    'docker compose up', 'docker compose down', 'docker compose pull', 'docker compose restart',
                ],
            ],
            'files_readonly' => [
                'label' => 'Scoped File Read-Only',
                'description' => 'Read files & directories (ls, cat, head, tail, grep, stat, find) strictly within Allowed Paths (symlinks/follow/exec blocked).',
                'elevated' => false,
                'commands' => ['ls', 'cat', 'head', 'tail', 'grep', 'stat', 'find'],
            ],
            'unraid_status' => [
                'label' => 'Unraid Hardware & Array Status',
                'description' => 'Check temperatures, SMART health (-H/-A/-i on /dev/sd*|nvme*|hd*), and array status (mdcmd status).',
                'elevated' => false,
                'commands' => ['sensors', 'smartctl', 'mdcmd status'],
            ],
        ];
    }

    public static function evaluate(array $config, string $agentId, string $rawCommand, ?int $now = null): array
    {
        $now = $now ?? time();
        $isElevated = ($config['elevated_until'] ?? 0) > $now;

        if (empty($config['enabled'])) {
            return self::deny('Global Kill Switch is active (all agent access paused).', 'global_kill_switch', $isElevated);
        }

        $agent = Config::findAgent($config, $agentId);
        if ($agent === null) {
            return self::deny("Unknown agent ID '{$agentId}'.", 'unknown_agent', $isElevated);
        }
        if (empty($agent['enabled'])) {
            return self::deny("Agent '{$agentId}' is currently paused.", 'agent_disabled', $isElevated);
        }

        $cmd = trim($rawCommand);
        if ($cmd === '') {
            return self::deny('Empty command is not allowed (interactive shells are disabled).', 'empty_command', $isElevated);
        }

        if (preg_match('/[\x00-\x1F\x7F;&|`$()<>\n\r\\\\]/', $cmd)) {
            return self::deny('Shell metacharacters or control characters are forbidden.', 'shell_metachar_blocked', $isElevated);
        }

        $argv = self::tokenize($cmd);
        if ($argv === false || count($argv) === 0) {
            return self::deny('Malformed command or unbalanced quotes.', 'parse_error', $isElevated);
        }

        $profile = in_array($agent['profile'] ?? '', self::PROFILES, true) ? $agent['profile'] : 'readonly';
        $presets = $config['presets'] ?? [];
        $allowedPaths = $config['allowed_paths'] ?? [];
        $deniedPaths = $config['denied_paths'] ?? [];

        // 1. Custom Rules
        foreach ($config['custom_rules'] ?? [] as $rule) {
            if (empty($rule['enabled'])) {
                continue;
            }
            if (!self::matchesCustomRule($cmd, $rule)) {
                continue;
            }
            if (!empty($rule['require_elevation']) && !$isElevated && $profile !== 'docker_operator') {
                return self::deny(
                    "Custom rule '{$rule['name']}' requires active Temporary Elevation.",
                    'custom_rule_needs_elevation:' . ($rule['id'] ?? $rule['name']),
                    $isElevated
                );
            }
            if (!empty($rule['check_paths'])) {
                $pathCheck = self::validateCommandPaths($argv, 1, $allowedPaths, $deniedPaths);
                if (!$pathCheck['allowed']) {
                    return self::deny($pathCheck['reason'], 'custom_rule_path_denied', $isElevated);
                }
            }
            return self::allow(
                $argv,
                "Matched custom rule '{$rule['name']}'.",
                'custom:' . ($rule['id'] ?? $rule['name']),
                $isElevated
            );
        }

        // 2. Built-in Presets
        $canControlDocker = ($profile === 'docker_operator')
            || ($profile === 'elevated_on_demand' && $isElevated)
            || ($profile === 'custom' && $isElevated);

        // Preset: sys_readonly
        if (in_array($argv[0], ['df', 'free', 'uptime', 'uname', 'lsblk', 'date', 'whoami', 'id'], true)) {
            if (empty($presets['sys_readonly'])) {
                return self::deny("Preset 'sys_readonly' is disabled.", 'preset_disabled:sys_readonly', $isElevated);
            }
            $sysCheck = self::validateSysCommand($argv, $allowedPaths, $deniedPaths);
            if (!$sysCheck['allowed']) {
                return self::deny($sysCheck['reason'], 'preset:sys_readonly_denied', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'sys_readonly'.", 'preset:sys_readonly', $isElevated);
        }

        // Preset: unraid_status
        if (in_array($argv[0], ['sensors', 'mdcmd', 'smartctl'], true)) {
            if (empty($presets['unraid_status'])) {
                return self::deny("Preset 'unraid_status' is disabled.", 'preset_disabled:unraid_status', $isElevated);
            }
            $unraidCheck = self::validateUnraidCommand($argv);
            if (!$unraidCheck['allowed']) {
                return self::deny($unraidCheck['reason'], 'preset:unraid_status_denied', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'unraid_status'.", 'preset:unraid_status', $isElevated);
        }

        // Preset: docker_*
        if ($argv[0] === 'docker' && count($argv) >= 2) {
            return self::evaluateDocker($argv, $presets, $canControlDocker, $allowedPaths, $deniedPaths, $isElevated);
        }

        // Preset: files_readonly
        if (in_array($argv[0], ['ls', 'cat', 'head', 'tail', 'grep', 'stat', 'find'], true)) {
            if (empty($presets['files_readonly'])) {
                return self::deny("Preset 'files_readonly' is disabled.", 'preset_disabled:files_readonly', $isElevated);
            }
            $fileCheck = self::validateFileCommand($argv, $allowedPaths, $deniedPaths);
            if (!$fileCheck['allowed']) {
                return self::deny($fileCheck['reason'], 'path_or_flag_denied', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'files_readonly' (all flags & paths verified).", 'preset:files_readonly', $isElevated);
        }

        return self::deny("Command '{$argv[0]}' is not in the allowlist.", 'not_in_allowlist', $isElevated);
    }

    private static function validateSysCommand(array $argv, array $allowedPaths, array $deniedPaths): array
    {
        $cmd = $argv[0];
        $args = array_slice($argv, 1);

        switch ($cmd) {
            case 'whoami':
                return count($args) === 0
                    ? ['allowed' => true, 'reason' => 'OK']
                    : ['allowed' => false, 'reason' => 'whoami takes no arguments.'];

            case 'uptime':
                foreach ($args as $a) {
                    if (!in_array($a, ['-p', '-s', '--pretty', '--since'], true)) {
                        return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for uptime."];
                    }
                }
                return ['allowed' => true, 'reason' => 'OK'];

            case 'date':
                foreach ($args as $a) {
                    if ($a === '-u' || $a === '--utc' || $a === '-I' || $a === '--iso-8601' || (strlen($a) > 0 && $a[0] === '+')) {
                        continue;
                    }
                    return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for date (blocks -f/-s)."];
                }
                return ['allowed' => true, 'reason' => 'OK'];

            case 'free':
                foreach ($args as $a) {
                    if (!in_array($a, ['-h', '-b', '-k', '-m', '-g', '-t', '-w', '--human', '--total', '--mega', '--giga'], true)) {
                        return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for free (blocks -s)."];
                    }
                }
                return ['allowed' => true, 'reason' => 'OK'];

            case 'uname':
                $long = ['--all', '--kernel-name', '--nodename', '--kernel-release', '--kernel-version', '--machine', '--processor', '--hardware-platform', '--operating-system'];
                foreach ($args as $a) {
                    if (in_array($a, $long, true)) {
                        continue;
                    }
                    if (preg_match('/^-[asnrvmpio]+$/', $a)) {
                        continue;
                    }
                    return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for uname."];
                }
                return ['allowed' => true, 'reason' => 'OK'];

            case 'id':
                foreach ($args as $a) {
                    if (preg_match('/^-[ugGnr]+$/', $a)) {
                        continue;
                    }
                    return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for id."];
                }
                return ['allowed' => true, 'reason' => 'OK'];

            case 'lsblk':
                $skipCol = false;
                foreach ($args as $a) {
                    if ($skipCol) {
                        if (!preg_match('/^[A-Za-z0-9_,]+$/', $a)) {
                            return ['allowed' => false, 'reason' => "Invalid lsblk column list '{$a}'."];
                        }
                        $skipCol = false;
                        continue;
                    }
                    if ($a === '-o' || $a === '--output') {
                        $skipCol = true;
                        continue;
                    }
                    if (preg_match('/^--output=[A-Za-z0-9_,]+$/', $a)) {
                        continue;
                    }
                    if (in_array($a, ['--json', '--fs', '--nodeps', '--paths', '--bytes', '--noheadings'], true)) {
                        continue;
                    }
                    if (preg_match('/^-[afJbdnpS]+$/', $a)) {
                        continue;
                    }
                    return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for lsblk."];
                }
                return $skipCol
                    ? ['allowed' => false, 'reason' => 'lsblk -o requires a column list.']
                    : ['allowed' => true, 'reason' => 'OK'];

            case 'df':
                foreach ($args as $a) {
                    if ($a[0] === '-') {
                        if (in_array($a, ['--human-readable', '--si', '--print-type', '--inodes', '--portability'], true)
                            || preg_match('/^--output=[A-Za-z0-9_,]+$/', $a)
                            || preg_match('/^-[hHTiP]+$/', $a)) {
                            continue;
                        }
                        return ['allowed' => false, 'reason' => "Flag '{$a}' is not permitted for df."];
                    }
                    $res = self::isPathAllowed($a, $allowedPaths, $deniedPaths);
                    if (!$res['allowed']) {
                        return $res;
                    }
                }
                return ['allowed' => true, 'reason' => 'OK'];
        }

        return ['allowed' => false, 'reason' => 'Unknown system command.'];
    }

    private static function validateUnraidCommand(array $argv): array
    {
        if ($argv[0] === 'sensors') {
            foreach (array_slice($argv, 1) as $a) {
                if (!preg_match('/^-[jfuA]+$/', $a)) {
                    return ['allowed' => false, 'reason' => "Flag/argument '{$a}' is not permitted for sensors."];
                }
            }
            return ['allowed' => true, 'reason' => 'OK'];
        }

        if ($argv[0] === 'mdcmd') {
            return (count($argv) === 2 && $argv[1] === 'status')
                ? ['allowed' => true, 'reason' => 'OK']
                : ['allowed' => false, 'reason' => 'Only "mdcmd status" is permitted.'];
        }

        if ($argv[0] === 'smartctl') {
            $safeFlags = ['-H', '-A', '-i', '-a', '-j', '--health', '--attributes', '--info', '--all', '--json'];
            $skipType = false;
            $hasDevice = false;

            foreach (array_slice($argv, 1) as $arg) {
                if ($skipType) {
                    if (!preg_match('/^[a-z0-9,+]+$/i', $arg)) {
                        return ['allowed' => false, 'reason' => "Invalid smartctl -d type '{$arg}'."];
                    }
                    $skipType = false;
                    continue;
                }
                if ($arg === '-d') {
                    $skipType = true;
                    continue;
                }
                if (strlen($arg) > 0 && $arg[0] === '-') {
                    if (!in_array($arg, $safeFlags, true)) {
                        return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for smartctl."];
                    }
                    continue;
                }
                if (!preg_match('#^/dev/(sd[a-z]+|hd[a-z]+|nvme[0-9]+n[0-9]+)$#', $arg)) {
                    return ['allowed' => false, 'reason' => "smartctl device '{$arg}' must match /dev/sdX, /dev/hdX, or /dev/nvmeXnY."];
                }
                $hasDevice = true;
            }
            if ($skipType || !$hasDevice) {
                return ['allowed' => false, 'reason' => 'smartctl requires a valid /dev/* disk device.'];
            }
            return ['allowed' => true, 'reason' => 'OK'];
        }

        return ['allowed' => false, 'reason' => 'Unknown unraid_status command.'];
    }

    private static function evaluateDocker(
        array $argv,
        array $presets,
        bool $canControlDocker,
        array $allowedPaths,
        array $deniedPaths,
        bool $isElevated
    ): array {
        $sub = $argv[1];

        if ($sub === 'compose') {
            return self::evaluateDockerCompose($argv, $presets, $canControlDocker, $allowedPaths, $deniedPaths, $isElevated);
        }

        $sub2 = $argv[2] ?? '';
        $isRead = in_array($sub, ['ps', 'images'], true)
            || ($sub === 'network' && $sub2 === 'ls')
            || ($sub === 'volume' && $sub2 === 'ls');

        if ($sub === 'logs') {
            if (empty($presets['docker_readonly'])) {
                return self::deny("Preset 'docker_readonly' is disabled.", 'preset_disabled:docker_readonly', $isElevated);
            }
            foreach (array_slice($argv, 2) as $arg) {
                if ($arg === '--follow' || $arg === '-f' || (strlen($arg) > 1 && $arg[0] === '-' && $arg[1] !== '-' && strpos($arg, 'f') !== false)) {
                    return self::deny('Following logs (-f/--follow) is blocked to prevent hanging SSH sessions.', 'docker_logs_follow_blocked', $isElevated);
                }
            }
            return self::allow($argv, "Allowed by preset 'docker_readonly'.", 'preset:docker_readonly', $isElevated);
        }

        if ($sub === 'stats') {
            if (empty($presets['docker_readonly'])) {
                return self::deny("Preset 'docker_readonly' is disabled.", 'preset_disabled:docker_readonly', $isElevated);
            }
            if (!in_array('--no-stream', array_slice($argv, 2), true)) {
                return self::deny('docker stats requires --no-stream to prevent hanging SSH sessions.', 'docker_stats_stream_blocked', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'docker_readonly'.", 'preset:docker_readonly', $isElevated);
        }

        if ($isRead) {
            if (empty($presets['docker_readonly'])) {
                return self::deny("Preset 'docker_readonly' is disabled.", 'preset_disabled:docker_readonly', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'docker_readonly'.", 'preset:docker_readonly', $isElevated);
        }

        if ($sub === 'inspect') {
            if (empty($presets['docker_inspect'])) {
                return self::deny("Preset 'docker_inspect' is disabled (may expose container env secrets).", 'preset_disabled:docker_inspect', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'docker_inspect'.", 'preset:docker_inspect', $isElevated);
        }

        if (in_array($sub, ['start', 'stop', 'restart'], true)) {
            if (empty($presets['docker_control'])) {
                return self::deny("Preset 'docker_control' is disabled.", 'preset_disabled:docker_control', $isElevated);
            }
            if (!$canControlDocker) {
                return self::deny(
                    "Docker control requires 'docker_operator' profile or active Temporary Elevation.",
                    'elevation_required:docker_control',
                    $isElevated
                );
            }
            return self::allow($argv, "Allowed by preset 'docker_control'.", 'preset:docker_control', $isElevated);
        }

        return self::deny("Docker subcommand '{$sub}' is not in the allowlist.", 'not_in_allowlist', $isElevated);
    }

    private static function evaluateDockerCompose(
        array $argv,
        array $presets,
        bool $canControlDocker,
        array $allowedPaths,
        array $deniedPaths,
        bool $isElevated
    ): array {
        $idx = 2;
        $len = count($argv);
        $pathFlags = ['-f', '--file', '--project-directory', '--env-file'];
        $valueFlags = ['-p', '--project-name'];

        while ($idx < $len && strlen($argv[$idx]) > 0 && $argv[$idx][0] === '-') {
            $flag = $argv[$idx];
            $val = null;
            $baseFlag = $flag;

            if (strpos($flag, '=') !== false) {
                [$baseFlag, $val] = explode('=', $flag, 2);
            }

            if (in_array($baseFlag, $pathFlags, true)) {
                if ($val === null) {
                    if ($idx + 1 >= $len) {
                        return self::deny("docker compose flag '{$baseFlag}' requires a path.", 'docker_compose_invalid_args', $isElevated);
                    }
                    $val = $argv[++$idx];
                }
                $res = self::isPathAllowed($val, $allowedPaths, $deniedPaths);
                if (!$res['allowed']) {
                    return self::deny($res['reason'], 'docker_compose_path_denied', $isElevated);
                }
            } elseif (in_array($baseFlag, $valueFlags, true)) {
                if ($val === null) {
                    if ($idx + 1 >= $len) {
                        return self::deny("docker compose flag '{$baseFlag}' requires a value.", 'docker_compose_invalid_args', $isElevated);
                    }
                    $idx++;
                }
            } else {
                return self::deny("docker compose global flag '{$flag}' is not permitted.", 'docker_compose_flag_denied', $isElevated);
            }
            $idx++;
        }

        if ($idx >= $len) {
            return self::deny('docker compose requires a subcommand.', 'docker_compose_missing_sub', $isElevated);
        }

        $sub = $argv[$idx];
        $subArgs = array_slice($argv, $idx + 1);

        if ($sub === 'ps') {
            if (empty($presets['docker_readonly'])) {
                return self::deny("Preset 'docker_readonly' is disabled.", 'preset_disabled:docker_readonly', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'docker_readonly'.", 'preset:docker_readonly', $isElevated);
        }

        if ($sub === 'logs') {
            if (empty($presets['docker_readonly'])) {
                return self::deny("Preset 'docker_readonly' is disabled.", 'preset_disabled:docker_readonly', $isElevated);
            }
            foreach ($subArgs as $arg) {
                if ($arg === '--follow' || $arg === '-f' || (strlen($arg) > 1 && $arg[0] === '-' && $arg[1] !== '-' && strpos($arg, 'f') !== false)) {
                    return self::deny('Following logs (-f/--follow) is blocked to prevent hanging SSH sessions.', 'docker_logs_follow_blocked', $isElevated);
                }
            }
            return self::allow($argv, "Allowed by preset 'docker_readonly'.", 'preset:docker_readonly', $isElevated);
        }

        if ($sub === 'config') {
            if (empty($presets['docker_inspect'])) {
                return self::deny("Preset 'docker_inspect' is disabled (docker compose config may expose env secrets).", 'preset_disabled:docker_inspect', $isElevated);
            }
            return self::allow($argv, "Allowed by preset 'docker_inspect'.", 'preset:docker_inspect', $isElevated);
        }

        if (in_array($sub, ['up', 'down', 'pull', 'restart'], true)) {
            if (empty($presets['docker_control'])) {
                return self::deny("Preset 'docker_control' is disabled.", 'preset_disabled:docker_control', $isElevated);
            }
            if (!$canControlDocker) {
                return self::deny(
                    "Docker control requires 'docker_operator' profile or active Temporary Elevation.",
                    'elevation_required:docker_control',
                    $isElevated
                );
            }
            return self::allow($argv, "Allowed by preset 'docker_control'.", 'preset:docker_control', $isElevated);
        }

        return self::deny("docker compose subcommand '{$sub}' is not permitted.", 'not_in_allowlist', $isElevated);
    }

    private static function validateFileCommand(array $argv, array $allowedPaths, array $deniedPaths): array
    {
        $cmd = $argv[0];
        $args = array_slice($argv, 1);

        if ($cmd === 'find') {
            return self::validateFindCommand($args, $allowedPaths, $deniedPaths);
        }

        $pathArgs = [];
        $endOfFlags = false;
        $grepHasExplicitPattern = false;
        $i = 0;
        $len = count($args);

        while ($i < $len) {
            $arg = $args[$i];
            if ($endOfFlags) {
                $pathArgs[] = $arg;
                $i++;
                continue;
            }
            if ($arg === '--') {
                $endOfFlags = true;
                $i++;
                continue;
            }

            if (strlen($arg) > 0 && $arg[0] === '-' && $arg !== '-') {
                $flagCheck = self::consumeSafeFileFlag($cmd, $args, $i, $grepHasExplicitPattern);
                if (!$flagCheck['allowed']) {
                    return $flagCheck;
                }
                $i = $flagCheck['next_i'];
                continue;
            }

            if ($cmd === 'grep' && !$grepHasExplicitPattern) {
                $grepHasExplicitPattern = true;
                $i++;
                continue;
            }

            $pathArgs[] = $arg;
            $i++;
        }

        if (count($pathArgs) === 0) {
            return ['allowed' => false, 'reason' => 'File commands must specify at least one explicit absolute path within Allowed Paths.'];
        }

        foreach ($pathArgs as $p) {
            $res = self::isPathAllowed($p, $allowedPaths, $deniedPaths);
            if (!$res['allowed']) {
                return $res;
            }
        }

        return ['allowed' => true, 'reason' => 'OK'];
    }

    private static function consumeSafeFileFlag(string $cmd, array $args, int $i, bool &$grepHasExplicitPattern): array
    {
        $arg = $args[$i];
        $len = count($args);

        switch ($cmd) {
            case 'ls':
                $long = ['--all', '--almost-all', '--human-readable', '--reverse', '--full-time', '--color=never'];
                if (in_array($arg, $long, true) || preg_match('/^-[aAlhtrS1dF]+$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for ls."];

            case 'cat':
                $long = ['--number', '--number-nonblank', '--squeeze-blank', '--show-ends', '--show-tabs'];
                if (in_array($arg, $long, true) || preg_match('/^-[nbsAET]+$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for cat."];

            case 'head':
            case 'tail':
                if (in_array($arg, ['-q', '-v', '--quiet', '--silent', '--verbose'], true)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (preg_match('/^-[nc][0-9]+$/', $arg) || preg_match('/^-[0-9]+$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (preg_match('/^--(lines|bytes)=([+-]?[0-9]+[bBkKmMgG]?)$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (in_array($arg, ['-n', '-c', '--lines', '--bytes'], true)) {
                    if ($i + 1 >= $len || !preg_match('/^[+-]?[0-9]+[bBkKmMgG]?$/', $args[$i + 1])) {
                        return ['allowed' => false, 'reason' => "Flag '{$arg}' requires a numeric value."];
                    }
                    return ['allowed' => true, 'next_i' => $i + 2];
                }
                return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for {$cmd} (follow flags are blocked)."];

            case 'stat':
                if (in_array($arg, ['-t', '--terse'], true)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (preg_match('/^--(format|printf)=/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (in_array($arg, ['-c', '--format', '--printf'], true)) {
                    if ($i + 1 >= $len) {
                        return ['allowed' => false, 'reason' => "Flag '{$arg}' requires a format string."];
                    }
                    return ['allowed' => true, 'next_i' => $i + 2];
                }
                return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for stat."];

            case 'grep':
                $longBool = [
                    '--ignore-case', '--invert-match', '--line-number', '--count',
                    '--files-with-matches', '--files-without-match', '--only-matching',
                    '--word-regexp', '--line-regexp', '--extended-regexp', '--fixed-strings',
                    '--perl-regexp', '--recursive', '--no-messages', '--quiet', '--silent', '--with-filename', '--no-filename',
                ];
                if (in_array($arg, $longBool, true) || preg_match('/^-[ivnclLhHowxEFPrsq]+$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (preg_match('/^--regexp=/', $arg)) {
                    $grepHasExplicitPattern = true;
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if ($arg === '-e' || $arg === '--regexp') {
                    if ($i + 1 >= $len) {
                        return ['allowed' => false, 'reason' => "Flag '{$arg}' requires a pattern."];
                    }
                    $grepHasExplicitPattern = true;
                    return ['allowed' => true, 'next_i' => $i + 2];
                }
                if (preg_match('/^--(max-count|after-context|before-context|context)=[0-9]+$/', $arg)) {
                    return ['allowed' => true, 'next_i' => $i + 1];
                }
                if (in_array($arg, ['-m', '--max-count', '-A', '-B', '-C', '--after-context', '--before-context', '--context'], true)) {
                    if ($i + 1 >= $len || !ctype_digit($args[$i + 1])) {
                        return ['allowed' => false, 'reason' => "Flag '{$arg}' requires an integer value."];
                    }
                    return ['allowed' => true, 'next_i' => $i + 2];
                }
                return ['allowed' => false, 'reason' => "Flag '{$arg}' is not permitted for grep (blocks -f/--file/-R)."];
        }

        return ['allowed' => false, 'reason' => "Unknown file command '{$cmd}'."];
    }

    private static function validateFindCommand(array $args, array $allowedPaths, array $deniedPaths): array
    {
        $paths = [];
        $i = 0;
        $len = count($args);

        while ($i < $len) {
            $a = $args[$i];
            if ($a === '!' || $a === '(' || (strlen($a) > 0 && $a[0] === '-')) {
                break;
            }
            $paths[] = $a;
            $i++;
        }

        if (count($paths) === 0) {
            return ['allowed' => false, 'reason' => 'find requires at least one explicit path before predicates.'];
        }

        foreach ($paths as $p) {
            $res = self::isPathAllowed($p, $allowedPaths, $deniedPaths);
            if (!$res['allowed']) {
                return $res;
            }
        }

        $boolPreds = ['-empty', '-not', '!', '-and', '-a', '-or', '-o', '-print', '-print0', '-ls'];
        $valPreds = ['-name', '-iname', '-path', '-ipath', '-type', '-maxdepth', '-mindepth', '-size', '-mtime', '-mmin'];

        while ($i < $len) {
            $a = $args[$i];
            if (in_array($a, $boolPreds, true)) {
                $i++;
                continue;
            }
            if (in_array($a, $valPreds, true)) {
                if ($i + 1 >= $len) {
                    return ['allowed' => false, 'reason' => "find predicate '{$a}' requires a value."];
                }
                $i += 2;
                continue;
            }
            return ['allowed' => false, 'reason' => "find flag/predicate '{$a}' is blocked (prevents -L/-exec/-delete)."];
        }

        return ['allowed' => true, 'reason' => 'OK'];
    }

    private static function validateCommandPaths(array $argv, int $startIdx, array $allowedPaths, array $deniedPaths): array
    {
        for ($i = $startIdx, $len = count($argv); $i < $len; $i++) {
            $arg = $argv[$i];
            if ($arg === '') {
                continue;
            }
            if ($arg[0] === '-') {
                if (strpos($arg, '=') !== false) {
                    [, $val] = explode('=', $arg, 2);
                    if (strpos($val, '/') !== false) {
                        $res = self::isPathAllowed($val, $allowedPaths, $deniedPaths);
                        if (!$res['allowed']) {
                            return $res;
                        }
                    }
                }
                continue;
            }
            if (strpos($arg, '/') !== false) {
                $res = self::isPathAllowed($arg, $allowedPaths, $deniedPaths);
                if (!$res['allowed']) {
                    return $res;
                }
            }
        }
        return ['allowed' => true, 'reason' => 'OK'];
    }

    public static function isPathAllowed(string $path, array $allowedPaths, array $deniedPaths): array
    {
        if ($path === '' || $path[0] !== '/') {
            return ['allowed' => false, 'reason' => "Path '{$path}' must be an absolute path."];
        }
        if (preg_match('#(^|/)\.\.(/|$)#', $path)) {
            return ['allowed' => false, 'reason' => "Path traversal ('..') is forbidden in '{$path}'."];
        }

        $resolved = @realpath($path);
        if ($resolved === false) {
            $parent = @realpath(dirname($path));
            if ($parent !== false) {
                $resolved = rtrim($parent, '/') . '/' . basename($path);
            } else {
                $resolved = rtrim(preg_replace('#/+#', '/', $path), '/');
                if ($resolved === '') {
                    $resolved = '/';
                }
            }
        }

        $base = basename($resolved);

        foreach ($deniedPaths as $denied) {
            $denied = trim((string)$denied);
            if ($denied === '') {
                continue;
            }
            if (strpos($denied, '*') !== false || strpos($denied, '?') !== false) {
                if (fnmatch($denied, $base) || fnmatch($denied, $resolved)) {
                    return ['allowed' => false, 'reason' => "Path '{$resolved}' matches denied pattern '{$denied}'."];
                }
            } else {
                $normDenied = rtrim($denied, '/');
                if ($resolved === $normDenied || strpos($resolved, $normDenied . '/') === 0) {
                    return ['allowed' => false, 'reason' => "Path '{$resolved}' is inside denied path '{$normDenied}'."];
                }
            }
        }

        foreach ($allowedPaths as $allowed) {
            $normAllowed = rtrim(trim((string)$allowed), '/');
            if ($normAllowed === '') {
                continue;
            }
            if ($resolved === $normAllowed || strpos($resolved, $normAllowed . '/') === 0) {
                return ['allowed' => true, 'reason' => 'OK'];
            }
        }

        return ['allowed' => false, 'reason' => "Path '{$resolved}' is outside Allowed Paths."];
    }

    private static function matchesCustomRule(string $cmd, array $rule): bool
    {
        $type = $rule['match_type'] ?? 'prefix';
        $pattern = trim((string)($rule['pattern'] ?? ''));
        if ($pattern === '') {
            return false;
        }

        switch ($type) {
            case 'exact':
                return $cmd === $pattern;
            case 'prefix':
                return $cmd === $pattern || strpos($cmd, $pattern . ' ') === 0;
            case 'regex':
                $delim = '~';
                $escaped = str_replace($delim, '\\' . $delim, $pattern);
                return @preg_match($delim . $escaped . $delim, $cmd) === 1;
            default:
                return false;
        }
    }

    public static function tokenize(string $cmd)
    {
        $tokens = [];
        $current = '';
        $inToken = false;
        $quote = null;
        $len = strlen($cmd);

        for ($i = 0; $i < $len; $i++) {
            $ch = $cmd[$i];
            if ($quote !== null) {
                if ($ch === $quote) {
                    $quote = null;
                } else {
                    $current .= $ch;
                }
            } else {
                if ($ch === "'" || $ch === '"') {
                    $quote = $ch;
                    $inToken = true;
                } elseif (ctype_space($ch)) {
                    if ($inToken) {
                        $tokens[] = $current;
                        $current = '';
                        $inToken = false;
                    }
                } else {
                    $current .= $ch;
                    $inToken = true;
                }
            }
        }

        if ($quote !== null) {
            return false;
        }
        if ($inToken) {
            $tokens[] = $current;
        }

        return $tokens;
    }

    private static function allow(array $argv, string $reason, string $rule, bool $elevated): array
    {
        return [
            'allowed' => true,
            'reason' => $reason,
            'rule' => $rule,
            'argv' => $argv,
            'elevated' => $elevated,
        ];
    }

    private static function deny(string $reason, string $rule, bool $elevated): array
    {
        return [
            'allowed' => false,
            'reason' => $reason,
            'rule' => $rule,
            'argv' => [],
            'elevated' => $elevated,
        ];
    }
}
