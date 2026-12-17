<?php
/**
 * SSH Agent Guard - Audit Logger
 *
 * Writes JSONL audit events to /var/log/ssh-agent-guard.log with automatic
 * size rotation to protect Unraid's RAM-based root filesystem.
 */

declare(strict_types=1);

namespace SshAgentGuard;

class AuditLog
{
    public const DEFAULT_LOG_PATH = '/var/log/ssh-agent-guard.log';
    public const MAX_BYTES = 2097152; // 2 MB
    public const KEEP_LINES = 1000;

    public static function getPath(): string
    {
        $env = getenv('SAG_LOG_PATH');
        return ($env !== false && $env !== '') ? $env : self::DEFAULT_LOG_PATH;
    }

    public static function append(array $entry, ?string $path = null): void
    {
        $file = $path ?? self::getPath();
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }

        $record = [
            'ts' => $entry['ts'] ?? gmdate('c'),
            'agent' => (string)($entry['agent'] ?? 'unknown'),
            'ip' => (string)($entry['ip'] ?? 'unknown'),
            'cmd' => (string)($entry['cmd'] ?? ''),
            'allowed' => (bool)($entry['allowed'] ?? false),
            'rule' => (string)($entry['rule'] ?? ''),
            'reason' => (string)($entry['reason'] ?? ''),
        ];

        $line = json_encode($record, JSON_UNESCAPED_SLASHES) . "\n";
        @file_put_contents($file, $line, FILE_APPEND | LOCK_EX);

        if (@filesize($file) > self::MAX_BYTES) {
            self::rotate($file);
        }
    }

    public static function read(array $filters = [], int $limit = 200, ?string $path = null): array
    {
        $file = $path ?? self::getPath();
        if (!is_file($file)) {
            return [];
        }

        $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }

        $statusFilter = $filters['status'] ?? 'all';
        $agentFilter = trim((string)($filters['agent'] ?? ''));
        $search = strtolower(trim((string)($filters['search'] ?? '')));

        $results = [];
        for ($i = count($lines) - 1; $i >= 0; $i--) {
            $item = json_decode($lines[$i], true);
            if (!is_array($item)) {
                continue;
            }
            if ($statusFilter === 'allow' && empty($item['allowed'])) {
                continue;
            }
            if ($statusFilter === 'deny' && !empty($item['allowed'])) {
                continue;
            }
            if ($agentFilter !== '' && ($item['agent'] ?? '') !== $agentFilter) {
                continue;
            }
            if ($search !== '') {
                $haystack = strtolower(($item['cmd'] ?? '') . ' ' . ($item['reason'] ?? '') . ' ' . ($item['rule'] ?? ''));
                if (strpos($haystack, $search) === false) {
                    continue;
                }
            }
            $results[] = $item;
            if (count($results) >= $limit) {
                break;
            }
        }

        return $results;
    }

    public static function clear(?string $path = null): bool
    {
        $file = $path ?? self::getPath();
        if (!is_file($file)) {
            return true;
        }
        return @file_put_contents($file, '', LOCK_EX) !== false;
    }

    private static function rotate(string $file): void
    {
        $lines = @file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines) || count($lines) <= self::KEEP_LINES) {
            return;
        }
        $slice = array_slice($lines, -self::KEEP_LINES);
        @file_put_contents($file, implode("\n", $slice) . "\n", LOCK_EX);
    }
}
