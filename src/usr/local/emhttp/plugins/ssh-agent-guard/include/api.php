<?php
/**
 * SSH Agent Guard - WebUI JSON API
 *
 * Handles GET and POST actions from the Unraid Dynamix WebUI with
 * form-encoded CSRF compatibility and defense-in-depth validation.
 */

declare(strict_types=1);

require_once __DIR__ . '/Config.php';
require_once __DIR__ . '/PolicyEngine.php';
require_once __DIR__ . '/AuditLog.php';
require_once __DIR__ . '/KeySync.php';

use SshAgentGuard\AuditLog;
use SshAgentGuard\Config;
use SshAgentGuard\KeySync;
use SshAgentGuard\PolicyEngine;

header('Content-Type: application/json; charset=utf-8');

function respond(bool $ok, array $data = [], int $status = 200): void
{
    http_response_code($status);
    echo json_encode(array_merge(['ok' => $ok], $data), JSON_UNESCAPED_SLASHES);
    exit;
}

function verifyUnraidCsrf(): void
{
    $varIni = '/var/local/emhttp/var.ini';
    if (!is_file($varIni)) {
        return;
    }
    $parsed = @parse_ini_file($varIni);
    $expected = is_array($parsed) ? (string)($parsed['csrf_token'] ?? '') : '';
    if ($expected === '') {
        return;
    }
    $provided = (string)($_POST['csrf_token'] ?? $_REQUEST['csrf_token'] ?? '');
    if (!hash_equals($expected, $provided)) {
        respond(false, ['error' => 'Invalid or missing CSRF token.'], 403);
    }
}

try {
    $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
    $action = (string)($_REQUEST['action'] ?? '');

    if ($method === 'GET') {
        if ($action === 'state') {
            $config = Config::load();
            respond(true, [
                'config' => $config,
                'unraid_language' => Config::detectUnraidLanguage(),
                'presets_catalog' => PolicyEngine::getPresetsCatalog(),
                'ssh_status' => KeySync::getSshStatus(),
                'client_ip' => $_SERVER['REMOTE_ADDR'] ?? '',
                'server_host' => $_SERVER['SERVER_ADDR'] ?? ($_SERVER['HTTP_HOST'] ?? 'UNRAID_IP'),
                'now' => time(),
            ]);
        }

        if ($action === 'audit_log') {
            $limit = max(1, min(5000, (int)($_GET['limit'] ?? 200)));
            $logs = AuditLog::read([
                'status' => $_GET['status'] ?? 'all',
                'agent' => $_GET['agent'] ?? '',
                'search' => $_GET['search'] ?? '',
            ], $limit);
            respond(true, ['logs' => $logs]);
        }

        if ($action === 'export_config') {
            respond(true, ['config' => Config::load()]);
        }

        if ($action === 'skills') {
            $skillsDir = dirname(__DIR__) . '/skills';
            $skills = [];
            if (is_dir($skillsDir)) {
                $dirs = glob($skillsDir . '/*', GLOB_ONLYDIR) ?: [];
                sort($dirs);
                foreach ($dirs as $dir) {
                    $file = $dir . '/SKILL.md';
                    if (!is_file($file)) {
                        continue;
                    }
                    $content = (string)@file_get_contents($file);
                    $id = basename($dir);
                    $name = $id;
                    $desc = '';
                    if (preg_match('/^---\s*\n(.*?)\n---/s', $content, $m)) {
                        if (preg_match('/^name:\s*(.+)$/m', $m[1], $mn)) {
                            $name = trim($mn[1]);
                        }
                        if (preg_match('/^description:\s*>-\s*\n((?:\s+.+\n?)+)/m', $m[1], $md)) {
                            $desc = trim((string)preg_replace('/\s+/', ' ', $md[1]));
                        } elseif (preg_match('/^description:\s*(.+)$/m', $m[1], $md2)) {
                            $desc = trim($md2[1]);
                        }
                    }
                    $skills[] = [
                        'id' => $id,
                        'name' => $name,
                        'description' => $desc,
                        'content' => $content,
                    ];
                }
            }
            respond(true, ['skills' => $skills]);
        }

        respond(false, ['error' => 'Unknown GET action'], 400);
    }

    if ($method !== 'POST') {
        respond(false, ['error' => 'Method not allowed'], 405);
    }

    verifyUnraidCsrf();

    $payload = null;
    if (isset($_POST['payload']) && is_string($_POST['payload'])) {
        $payload = json_decode($_POST['payload'], true);
    }
    if (!is_array($payload)) {
        $rawBody = file_get_contents('php://input');
        $decoded = json_decode($rawBody ?: '{}', true);
        $payload = is_array($decoded) ? $decoded : $_POST;
    }

    $config = Config::load();

    switch ($action) {
        case 'toggle_global':
            $config['enabled'] = !empty($payload['enabled']);
            Config::save($config);
            KeySync::sync($config);
            respond(true, ['config' => $config]);

        case 'set_elevation':
            $minutes = max(1, min(240, (int)($payload['minutes'] ?? 15)));
            $config['elevated_until'] = time() + ($minutes * 60);
            Config::save($config);
            respond(true, ['config' => $config, 'now' => time()]);

        case 'clear_elevation':
            $config['elevated_until'] = 0;
            Config::save($config);
            respond(true, ['config' => $config, 'now' => time()]);

        case 'save_settings':
            $config['command_timeout'] = Config::clampTimeout($payload['command_timeout'] ?? Config::DEFAULT_TIMEOUT);
            if (in_array($payload['language'] ?? '', ['auto', 'en', 'es'], true)) {
                $config['language'] = $payload['language'];
            }
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'set_language':
            $lang = in_array($payload['language'] ?? '', ['auto', 'en', 'es'], true) ? $payload['language'] : 'auto';
            $config['language'] = $lang;
            Config::save($config);
            respond(true, ['config' => $config, 'unraid_language' => Config::detectUnraidLanguage()]);

        case 'import_config':
            $importedRaw = $payload['config'] ?? null;
            if (is_string($importedRaw)) {
                $importedRaw = json_decode($importedRaw, true);
            }
            if (!is_array($importedRaw)) {
                respond(false, ['error' => 'Invalid JSON configuration payload.'], 400);
            }
            $validated = Config::validateImportedConfig($importedRaw);
            Config::save($validated);
            KeySync::sync($validated);
            respond(true, ['config' => $validated, 'ssh_status' => KeySync::getSshStatus()]);

        case 'generate_keypair':
            $comment = trim((string)($payload['comment'] ?? 'ssh-agent-guard'));
            $res = KeySync::generateKeyPair($comment);
            if (!$res['ok']) {
                respond(false, ['error' => $res['message']], 500);
            }
            respond(true, ['public' => $res['public'], 'private' => $res['private']]);

        case 'save_agent':
            $id = strtolower(trim((string)($payload['id'] ?? '')));
            $name = trim((string)($payload['name'] ?? $id));
            $pubkey = trim((string)($payload['pubkey'] ?? ''));
            $fromIp = trim((string)($payload['from_ip'] ?? ''));
            $profile = (string)($payload['profile'] ?? 'readonly');
            $notes = trim((string)($payload['notes'] ?? ''));
            $enabled = isset($payload['enabled']) ? (bool)$payload['enabled'] : true;

            if (!Config::isValidAgentId($id)) {
                respond(false, ['error' => 'Agent ID must be 2-32 chars (lowercase letters, numbers, - or _).'], 400);
            }
            if (!Config::isValidPublicKey($pubkey)) {
                respond(false, ['error' => 'Invalid SSH public key format (expected ssh-ed25519, ssh-rsa, or ecdsa-sha2-*).'], 400);
            }
            if (!Config::isValidFromIp($fromIp)) {
                respond(false, ['error' => 'Invalid IP or CIDR restriction list.'], 400);
            }
            if (!in_array($profile, PolicyEngine::PROFILES, true)) {
                $profile = 'readonly';
            }

            $updated = false;
            foreach ($config['agents'] as &$a) {
                if (($a['id'] ?? '') === $id) {
                    $a['name'] = $name;
                    $a['pubkey'] = $pubkey;
                    $a['from_ip'] = $fromIp;
                    $a['profile'] = $profile;
                    $a['notes'] = $notes;
                    $a['enabled'] = $enabled;
                    $updated = true;
                    break;
                }
            }
            unset($a);

            if (!$updated) {
                $config['agents'][] = [
                    'id' => $id,
                    'name' => $name,
                    'enabled' => $enabled,
                    'pubkey' => $pubkey,
                    'from_ip' => $fromIp,
                    'profile' => $profile,
                    'notes' => $notes,
                    'created_at' => gmdate('c'),
                ];
            }

            Config::save($config);
            KeySync::sync($config);
            respond(true, ['config' => $config]);

        case 'toggle_agent':
            $id = (string)($payload['id'] ?? '');
            foreach ($config['agents'] as &$a) {
                if (($a['id'] ?? '') === $id) {
                    $a['enabled'] = !empty($payload['enabled']);
                }
            }
            unset($a);
            Config::save($config);
            KeySync::sync($config);
            respond(true, ['config' => $config]);

        case 'delete_agent':
            $id = (string)($payload['id'] ?? '');
            $config['agents'] = array_values(array_filter(
                $config['agents'],
                static fn(array $a): bool => ($a['id'] ?? '') !== $id
            ));
            Config::save($config);
            KeySync::sync($config);
            respond(true, ['config' => $config]);

        case 'save_presets':
            $presets = $payload['presets'] ?? [];
            if (!is_array($presets)) {
                respond(false, ['error' => 'Invalid presets payload'], 400);
            }
            foreach ($config['presets'] as $k => $v) {
                if (array_key_exists($k, $presets)) {
                    $config['presets'][$k] = (bool)$presets[$k];
                }
            }
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'save_paths':
            $allowed = is_array($payload['allowed_paths'] ?? null) ? $payload['allowed_paths'] : [];
            $denied = is_array($payload['denied_paths'] ?? null) ? $payload['denied_paths'] : [];
            $config['allowed_paths'] = Config::sanitizePathList($allowed);
            $config['denied_paths'] = Config::sanitizePathList($denied);
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'save_rule':
            $ruleId = trim((string)($payload['id'] ?? ''));
            if ($ruleId === '') {
                $ruleId = 'rule_' . bin2hex(random_bytes(4));
            }
            $pattern = trim((string)($payload['pattern'] ?? ''));
            $name = trim((string)($payload['name'] ?? $pattern));
            $matchType = in_array($payload['match_type'] ?? '', ['exact', 'prefix', 'regex'], true)
                ? $payload['match_type']
                : 'prefix';

            if ($pattern === '') {
                respond(false, ['error' => 'Rule pattern cannot be empty.'], 400);
            }
            if ($matchType === 'regex' && !Config::isValidRegex($pattern)) {
                respond(false, ['error' => 'Invalid PCRE regex pattern.'], 400);
            }

            $newRule = [
                'id' => $ruleId,
                'name' => $name,
                'enabled' => isset($payload['enabled']) ? (bool)$payload['enabled'] : true,
                'match_type' => $matchType,
                'pattern' => $pattern,
                'require_elevation' => !empty($payload['require_elevation']),
                'check_paths' => !empty($payload['check_paths']),
                'description' => trim((string)($payload['description'] ?? '')),
            ];

            $replaced = false;
            foreach ($config['custom_rules'] as &$r) {
                if (($r['id'] ?? '') === $ruleId) {
                    $r = $newRule;
                    $replaced = true;
                    break;
                }
            }
            unset($r);
            if (!$replaced) {
                $config['custom_rules'][] = $newRule;
            }

            Config::save($config);
            respond(true, ['config' => $config]);

        case 'toggle_rule':
            $ruleId = (string)($payload['id'] ?? '');
            foreach ($config['custom_rules'] as &$r) {
                if (($r['id'] ?? '') === $ruleId) {
                    $r['enabled'] = !empty($payload['enabled']);
                }
            }
            unset($r);
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'delete_rule':
            $ruleId = (string)($payload['id'] ?? '');
            $config['custom_rules'] = array_values(array_filter(
                $config['custom_rules'],
                static fn(array $r): bool => ($r['id'] ?? '') !== $ruleId
            ));
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'allow_from_log':
            $cmd = trim((string)($payload['cmd'] ?? ''));
            if ($cmd === '') {
                respond(false, ['error' => 'Command cannot be empty.'], 400);
            }
            $config['custom_rules'][] = [
                'id' => 'rule_' . bin2hex(random_bytes(4)),
                'name' => 'Allowed from log: ' . substr($cmd, 0, 32),
                'enabled' => true,
                'match_type' => 'exact',
                'pattern' => $cmd,
                'require_elevation' => false,
                'check_paths' => true,
                'description' => 'Added with 1-click from Audit Log',
            ];
            Config::save($config);
            respond(true, ['config' => $config]);

        case 'simulate':
            $agentId = (string)($payload['agent_id'] ?? '');
            $cmd = (string)($payload['command'] ?? '');
            $res = PolicyEngine::evaluate($config, $agentId, $cmd);
            respond(true, ['result' => $res]);

        case 'harden_ssh':
            $res = KeySync::hardenSshdConfig();
            respond($res['ok'], ['message' => $res['message'], 'ssh_status' => KeySync::getSshStatus()]);

        case 'restore_ssh_backup':
            $res = KeySync::restoreSshdBackup();
            respond($res['ok'], ['message' => $res['message'], 'ssh_status' => KeySync::getSshStatus()]);

        case 'sync_keys':
            $updated = KeySync::sync($config);
            respond(true, ['updated' => $updated, 'ssh_status' => KeySync::getSshStatus()]);

        case 'clear_audit_log':
            AuditLog::clear();
            respond(true, []);

        default:
            respond(false, ['error' => 'Unknown POST action'], 400);
    }
} catch (\Throwable $e) {
    respond(false, ['error' => $e->getMessage()], 400);
}
