<?php
/**
 * SSH Agent Guard - SSH Key & Hardening Manager
 *
 * Safely manages a delimited block inside Unraid's authorized_keys files
 * without ever touching the user's personal SSH keys.
 */

declare(strict_types=1);

namespace SshAgentGuard;

class KeySync
{
    public const MARKER_BEGIN = '# BEGIN SSH-AGENT-GUARD (managed by plugin - do not edit)';
    public const MARKER_END = '# END SSH-AGENT-GUARD';
    public const WRAPPER_BIN = '/usr/local/emhttp/plugins/ssh-agent-guard/bin/wrapper.php';
    public const BOOT_AUTH_KEYS = '/boot/config/ssh/root/authorized_keys';
    public const LIVE_AUTH_KEYS = '/root/.ssh/authorized_keys';
    public const SSHD_CONFIG = '/boot/config/ssh/sshd_config';

    public static function sync(array $config): array
    {
        $block = self::buildManagedBlock($config);
        $updated = [];

        foreach ([self::BOOT_AUTH_KEYS, self::LIVE_AUTH_KEYS] as $target) {
            $dir = dirname($target);
            if (!is_dir($dir)) {
                @mkdir($dir, 0700, true);
            }
            $existing = is_file($target) ? (string)@file_get_contents($target) : '';
            $next = self::replaceManagedBlock($existing, $block);

            if (@file_put_contents($target, $next, LOCK_EX) !== false) {
                if ($target === self::LIVE_AUTH_KEYS) {
                    @chmod($dir, 0700);
                    @chmod($target, 0600);
                }
                $updated[] = $target;
            }
        }

        return $updated;
    }

    public static function removeManagedBlock(): void
    {
        foreach ([self::BOOT_AUTH_KEYS, self::LIVE_AUTH_KEYS] as $target) {
            if (!is_file($target)) {
                continue;
            }
            $existing = (string)@file_get_contents($target);
            $next = self::replaceManagedBlock($existing, '');
            @file_put_contents($target, $next, LOCK_EX);
            if ($target === self::LIVE_AUTH_KEYS) {
                @chmod($target, 0600);
            }
        }
    }

    public static function buildManagedBlock(array $config): string
    {
        if (empty($config['enabled'])) {
            return self::MARKER_BEGIN . "\n# Global Kill Switch is active\n" . self::MARKER_END . "\n";
        }

        $lines = [self::MARKER_BEGIN];
        foreach ($config['agents'] ?? [] as $agent) {
            $id = $agent['id'] ?? '';
            $pubkey = trim((string)($agent['pubkey'] ?? ''));
            if (empty($agent['enabled']) || !Config::isValidAgentId($id) || !Config::isValidPublicKey($pubkey)) {
                continue;
            }

            $options = ['restrict'];
            $fromIp = trim((string)($agent['from_ip'] ?? ''));
            if ($fromIp !== '' && Config::isValidFromIp($fromIp)) {
                $options[] = 'from="' . $fromIp . '"';
            }
            $options[] = 'command="/usr/bin/php ' . self::WRAPPER_BIN . ' ' . $id . '"';

            $lines[] = implode(',', $options) . ' ' . $pubkey;
        }
        $lines[] = self::MARKER_END;

        return implode("\n", $lines) . "\n";
    }

    public static function replaceManagedBlock(string $content, string $block): string
    {
        $pattern = '/^' . preg_quote(self::MARKER_BEGIN, '/') . '.*?^' . preg_quote(self::MARKER_END, '/') . '\r?\n?/ms';
        $stripped = preg_replace($pattern, '', $content);
        $stripped = rtrim((string)$stripped);

        if ($block === '') {
            return $stripped === '' ? '' : $stripped . "\n";
        }

        return ($stripped === '' ? '' : $stripped . "\n\n") . $block;
    }

    public static function getSshStatus(): array
    {
        $sshdRunning = trim((string)@shell_exec('pgrep -x sshd 2>/dev/null')) !== '';
        $sshdCfg = is_file(self::SSHD_CONFIG) ? (string)@file_get_contents(self::SSHD_CONFIG) : '';

        $passwordAuthDisabled = (bool)preg_match('/^\s*PasswordAuthentication\s+no\b/im', $sshdCfg);
        $permitRootProhibit = (bool)preg_match('/^\s*PermitRootLogin\s+(prohibit-password|without-password|no)\b/im', $sshdCfg);
        $pubkeyExplicitNo = (bool)preg_match('/^\s*PubkeyAuthentication\s+no\b/im', $sshdCfg);

        $liveKeys = is_file(self::LIVE_AUTH_KEYS) ? (string)@file_get_contents(self::LIVE_AUTH_KEYS) : '';
        $hasManagedBlock = strpos($liveKeys, self::MARKER_BEGIN) !== false;

        return [
            'sshd_running' => $sshdRunning,
            'password_auth_disabled' => $passwordAuthDisabled,
            'permit_root_prohibit_password' => $permitRootProhibit,
            'pubkey_auth_enabled' => !$pubkeyExplicitNo,
            'keys_synced' => $hasManagedBlock,
            'sshd_config_exists' => is_file(self::SSHD_CONFIG),
            'has_sshd_backup' => is_file(self::SSHD_CONFIG . '.bak'),
        ];
    }

    public static function hardenSshdConfig(): array
    {
        if (!is_file(self::SSHD_CONFIG)) {
            return ['ok' => false, 'message' => self::SSHD_CONFIG . ' not found. Enable SSH in Unraid Settings > Management Access first.'];
        }

        $content = (string)@file_get_contents(self::SSHD_CONFIG);
        $bakFile = self::SSHD_CONFIG . '.bak';
        if (!is_file($bakFile)) {
            @file_put_contents($bakFile, $content);
        }

        $settings = [
            'PasswordAuthentication' => 'no',
            'KbdInteractiveAuthentication' => 'no',
            'ChallengeResponseAuthentication' => 'no',
            'PermitRootLogin' => 'prohibit-password',
            'PubkeyAuthentication' => 'yes',
        ];

        foreach ($settings as $key => $val) {
            $regex = '/^\s*#?\s*' . preg_quote($key, '/') . '\b.*$/im';
            if (preg_match($regex, $content)) {
                $content = (string)preg_replace($regex, "{$key} {$val}", $content, 1);
            } else {
                $content = rtrim($content) . "\n{$key} {$val}\n";
            }
        }

        if (@file_put_contents(self::SSHD_CONFIG, $content, LOCK_EX) === false) {
            return ['ok' => false, 'message' => 'Failed to write ' . self::SSHD_CONFIG];
        }

        if (is_file('/etc/ssh/sshd_config')) {
            @copy(self::SSHD_CONFIG, '/etc/ssh/sshd_config');
        }
        if (is_executable('/etc/rc.d/rc.sshd')) {
            @shell_exec('/etc/rc.d/rc.sshd restart >/dev/null 2>&1');
        }

        return ['ok' => true, 'message' => 'SSHD hardened (PasswordAuthentication disabled, key-only root login enforced).'];
    }

    public static function restoreSshdBackup(): array
    {
        $bakFile = self::SSHD_CONFIG . '.bak';
        if (!is_file($bakFile)) {
            return ['ok' => false, 'message' => 'No backup file (' . $bakFile . ') found.'];
        }

        $backup = (string)@file_get_contents($bakFile);
        if ($backup === '' || @file_put_contents(self::SSHD_CONFIG, $backup, LOCK_EX) === false) {
            return ['ok' => false, 'message' => 'Failed to restore ' . self::SSHD_CONFIG];
        }

        if (is_file('/etc/ssh/sshd_config')) {
            @copy(self::SSHD_CONFIG, '/etc/ssh/sshd_config');
        }
        if (is_executable('/etc/rc.d/rc.sshd')) {
            @shell_exec('/etc/rc.d/rc.sshd restart >/dev/null 2>&1');
        }

        return ['ok' => true, 'message' => 'Restored original sshd_config from backup and restarted sshd.'];
    }

    public static function generateKeyPair(string $comment = 'ssh-agent-guard'): array
    {
        $safeComment = preg_replace('/[^a-zA-Z0-9._@-]/', '_', $comment) ?: 'ssh-agent-guard';
        $tmpBase = '/tmp/sag_key_' . bin2hex(random_bytes(6));

        $cmd = sprintf(
            'ssh-keygen -t ed25519 -N "" -C %s -f %s 2>&1',
            escapeshellarg($safeComment),
            escapeshellarg($tmpBase)
        );
        @exec($cmd, $out, $code);

        $pubFile = $tmpBase . '.pub';
        if ($code !== 0 || !is_file($tmpBase) || !is_file($pubFile)) {
            @unlink($tmpBase);
            @unlink($pubFile);
            return ['ok' => false, 'message' => 'ssh-keygen failed: ' . implode("\n", $out)];
        }

        $priv = (string)@file_get_contents($tmpBase);
        $pub = trim((string)@file_get_contents($pubFile));

        @unlink($tmpBase);
        @unlink($pubFile);

        return [
            'ok' => true,
            'public' => $pub,
            'private' => $priv,
        ];
    }
}
