<?php
/**
 * SSH Agent Guard - Configuration Manager
 *
 * Manages persistent JSON configuration on Unraid (/boot/config/plugins/ssh-agent-guard/config.json)
 * with atomic writes and strict input validation.
 */

declare(strict_types=1);

namespace SshAgentGuard;

class Config
{
    public const PLUGIN_NAME = 'ssh-agent-guard';
    public const VERSION = '1.2.1';
    public const DEFAULT_CONFIG_PATH = '/boot/config/plugins/ssh-agent-guard/config.json';
    public const DYNAMIX_CFG_PATH = '/boot/config/plugins/dynamix/dynamix.cfg';
    public const DEFAULT_TIMEOUT = 30;
    public const MIN_TIMEOUT = 5;
    public const MAX_TIMEOUT = 300;

    public static function getPath(): string
    {
        $env = getenv('SAG_CONFIG_PATH');
        return ($env !== false && $env !== '') ? $env : self::DEFAULT_CONFIG_PATH;
    }

    public static function getDefault(): array
    {
        return [
            'version' => self::VERSION,
            'enabled' => true,
            'language' => 'auto',
            'elevated_until' => 0,
            'command_timeout' => self::DEFAULT_TIMEOUT,
            'presets' => [
                'sys_readonly' => true,
                'docker_readonly' => true,
                'docker_inspect' => false,
                'docker_control' => false,
                'files_readonly' => true,
                'unraid_status' => true,
            ],
            'allowed_paths' => [
                '/mnt/user/appdata',
                '/var/log',
            ],
            'denied_paths' => [
                '/boot/config/shadow',
                '/boot/config/passwd',
                '/boot/config/ssh',
                '*.env',
                '*.key',
                '*.pem',
            ],
            'agents' => [],
            'custom_rules' => [],
        ];
    }

    public static function detectUnraidLanguage(): string
    {
        $paths = [
            getenv('SAG_DYNAMIX_CFG') ?: self::DYNAMIX_CFG_PATH,
            '/var/local/emhttp/var.ini',
        ];
        foreach ($paths as $file) {
            if (!is_string($file) || $file === '' || !is_file($file)) {
                continue;
            }
            $raw = @file_get_contents($file);
            if ($raw !== false && preg_match('/^\s*locale\s*=\s*"?([a-zA-Z_-]+)"?/mi', $raw, $m)) {
                $loc = strtolower(trim($m[1]));
                if ($loc === 'es' || strpos($loc, 'es_') === 0 || strpos($loc, 'es-') === 0) {
                    return 'es';
                }
                return 'en';
            }
        }
        return 'en';
    }

    public static function clampTimeout($value): int
    {
        $t = (int)$value;
        if ($t < self::MIN_TIMEOUT) {
            return self::MIN_TIMEOUT;
        }
        if ($t > self::MAX_TIMEOUT) {
            return self::MAX_TIMEOUT;
        }
        return $t;
    }

    public static function load(?string $path = null): array
    {
        $file = $path ?? self::getPath();
        $defaults = self::getDefault();

        if (!is_file($file)) {
            return $defaults;
        }

        $raw = @file_get_contents($file);
        if ($raw === false || trim($raw) === '') {
            return $defaults;
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return $defaults;
        }

        return self::mergeDefaults($defaults, $decoded);
    }

    public static function save(array $config, ?string $path = null): bool
    {
        $file = $path ?? self::getPath();
        $dir = dirname($file);

        if (!is_dir($dir) && !@mkdir($dir, 0755, true)) {
            return false;
        }

        $normalized = self::mergeDefaults(self::getDefault(), $config);
        $normalized['version'] = self::VERSION;

        $json = json_encode($normalized, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
        if ($json === false) {
            return false;
        }

        $tmp = $file . '.tmp.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
            return false;
        }

        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            return false;
        }

        @chmod($file, 0600);
        return true;
    }

    public static function validateImportedConfig(array $data): array
    {
        $merged = self::mergeDefaults(self::getDefault(), $data);
        $seenIds = [];

        foreach ($merged['agents'] as $idx => $agent) {
            $id = strtolower(trim((string)($agent['id'] ?? '')));
            if (!self::isValidAgentId($id)) {
                throw new \InvalidArgumentException("Invalid agent ID at index {$idx}.");
            }
            if (isset($seenIds[$id])) {
                throw new \InvalidArgumentException("Duplicate agent ID '{$id}'.");
            }
            $seenIds[$id] = true;

            $pubkey = trim((string)($agent['pubkey'] ?? ''));
            if (!self::isValidPublicKey($pubkey)) {
                throw new \InvalidArgumentException("Invalid SSH public key for agent '{$id}'.");
            }

            $fromIp = trim((string)($agent['from_ip'] ?? ''));
            if (!self::isValidFromIp($fromIp)) {
                throw new \InvalidArgumentException("Invalid IP/CIDR restriction for agent '{$id}'.");
            }

            $merged['agents'][$idx]['id'] = $id;
            $merged['agents'][$idx]['pubkey'] = $pubkey;
            $merged['agents'][$idx]['from_ip'] = $fromIp;
            $merged['agents'][$idx]['name'] = trim((string)($agent['name'] ?? $id));
            $merged['agents'][$idx]['enabled'] = isset($agent['enabled']) ? (bool)$agent['enabled'] : true;
            $merged['agents'][$idx]['profile'] = in_array($agent['profile'] ?? '', PolicyEngine::PROFILES, true)
                ? $agent['profile']
                : 'readonly';
        }

        foreach ($merged['custom_rules'] as $idx => $rule) {
            $pattern = trim((string)($rule['pattern'] ?? ''));
            if ($pattern === '') {
                throw new \InvalidArgumentException("Empty pattern in custom rule at index {$idx}.");
            }
            $matchType = (string)($rule['match_type'] ?? 'prefix');
            if (!in_array($matchType, ['exact', 'prefix', 'regex'], true)) {
                throw new \InvalidArgumentException("Invalid match_type '{$matchType}' in custom rule.");
            }
            if ($matchType === 'regex' && !self::isValidRegex($pattern)) {
                throw new \InvalidArgumentException("Invalid regex pattern '{$pattern}' in custom rule.");
            }
        }

        return $merged;
    }

    public static function isValidRegex(string $pattern): bool
    {
        if ($pattern === '') {
            return false;
        }
        $delim = '~';
        $escaped = str_replace($delim, '\\' . $delim, $pattern);
        return @preg_match($delim . $escaped . $delim, '') !== false;
    }

    private static function mergeDefaults(array $defaults, array $data): array
    {
        $merged = $defaults;
        $merged['enabled'] = isset($data['enabled']) ? (bool)$data['enabled'] : $defaults['enabled'];
        $merged['language'] = in_array($data['language'] ?? '', ['auto', 'en', 'es'], true) ? $data['language'] : $defaults['language'];
        $merged['elevated_until'] = isset($data['elevated_until']) ? max(0, (int)$data['elevated_until']) : 0;
        $merged['command_timeout'] = isset($data['command_timeout'])
            ? self::clampTimeout($data['command_timeout'])
            : $defaults['command_timeout'];

        if (isset($data['presets']) && is_array($data['presets'])) {
            foreach ($defaults['presets'] as $k => $v) {
                $merged['presets'][$k] = isset($data['presets'][$k]) ? (bool)$data['presets'][$k] : $v;
            }
        }

        if (isset($data['allowed_paths']) && is_array($data['allowed_paths'])) {
            $merged['allowed_paths'] = self::sanitizePathList($data['allowed_paths']);
        }
        if (isset($data['denied_paths']) && is_array($data['denied_paths'])) {
            $merged['denied_paths'] = self::sanitizePathList($data['denied_paths']);
        }
        if (isset($data['agents']) && is_array($data['agents'])) {
            $merged['agents'] = array_values(array_filter($data['agents'], 'is_array'));
        }
        if (isset($data['custom_rules']) && is_array($data['custom_rules'])) {
            $merged['custom_rules'] = array_values(array_filter($data['custom_rules'], 'is_array'));
        }

        return $merged;
    }

    public static function sanitizePathList(array $paths): array
    {
        $clean = [];
        foreach ($paths as $p) {
            if (!is_string($p)) {
                continue;
            }
            $p = trim($p);
            if ($p === '' || strpos($p, "\0") !== false) {
                continue;
            }
            if (strlen($p) > 1 && substr($p, -1) === '/') {
                $p = rtrim($p, '/');
            }
            if (!in_array($p, $clean, true)) {
                $clean[] = $p;
            }
        }
        return $clean;
    }

    public static function isValidAgentId(string $id): bool
    {
        return (bool)preg_match('/^[a-z0-9][a-z0-9_-]{1,31}$/', $id);
    }

    public static function isValidPublicKey(string $pubkey): bool
    {
        $pubkey = trim($pubkey);
        if ($pubkey === '' || strpos($pubkey, "\n") !== false || strpos($pubkey, "\r") !== false) {
            return false;
        }
        return (bool)preg_match(
            '/^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+\/=]+(\s+[^\r\n]*)?$/',
            $pubkey
        );
    }

    public static function isValidFromIp(string $fromIp): bool
    {
        $fromIp = trim($fromIp);
        if ($fromIp === '') {
            return true;
        }
        $parts = explode(',', $fromIp);
        foreach ($parts as $part) {
            $part = trim($part);
            if ($part === '') {
                return false;
            }
            if (strpos($part, '/') !== false) {
                [$ip, $mask] = explode('/', $part, 2);
                if (!ctype_digit($mask)) {
                    return false;
                }
                $m = (int)$mask;
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                    if ($m < 0 || $m > 32) {
                        return false;
                    }
                } elseif (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
                    if ($m < 0 || $m > 128) {
                        return false;
                    }
                } else {
                    return false;
                }
            } else {
                if (!filter_var($part, FILTER_VALIDATE_IP)) {
                    return false;
                }
            }
        }
        return true;
    }

    public static function findAgent(array $config, string $agentId): ?array
    {
        foreach ($config['agents'] ?? [] as $agent) {
            if (($agent['id'] ?? '') === $agentId) {
                return $agent;
            }
        }
        return null;
    }
}
