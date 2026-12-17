# Security Policy & Threat Model

## Defense-in-Depth Architecture

SSH Agent Guard is designed under the assumption that an AI agent or automated client holding an agent SSH key **must not** be trusted with arbitrary `root` access:

1. **OpenSSH `restrict` + `from=` + `command=`**:
   - Port forwarding, X11 forwarding, agent forwarding, and PTY allocation are disabled at the OpenSSH layer (`restrict`).
   - Source IP/CIDR filtering (`from="..."`) limits where the key can be used.
   - `command="/usr/bin/php .../wrapper.php <agent_id>"` forces every connection through the policy wrapper.
2. **Zero Shell Invocation & Per-Command Flag Allowlists**:
   - `PolicyEngine::evaluate()` rejects shell metacharacters (`;`, `&`, `|`, `` ` ``, `$`, `(`, `)`, `<`, `>`, `\`) and control characters before tokenization.
   - Every built-in command enforces a strict flag allowlist (blocking `-f`/`--follow` on logs/`tail`, `grep -f`/`-R`, `find -L`/`-exec`, `date -f`, `free -s`, non-device `smartctl` targets).
   - `wrapper.php` executes allowed commands via `proc_open($argv, ...)` directly (never `/bin/sh -c`) and enforces a configurable execution timeout (default 30s).
3. **Path Traversal & Secret Protection**:
   - File commands (`ls`, `cat`, `head`, `tail`, `grep`, `stat`, `find`) reject `..` segments and resolve paths with `realpath()`.
   - `denied_paths` (`/boot/config/shadow`, `/boot/config/passwd`, `/boot/config/ssh`, `*.env`, `*.key`, `*.pem`) are evaluated **before** `allowed_paths`.
   - Dangerous `find` flags (`-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`) are explicitly blocked.
4. **Hardening Recommendations**:
   - Never forward port 22 on your router to Unraid. Use LAN or a VPN (Tailscale / WireGuard).
   - Keep `PasswordAuthentication no` and `PermitRootLogin prohibit-password` enabled.
   - Use the `readonly` or `elevated_on_demand` profile for AI agents rather than `docker_operator`.

## Reporting a Vulnerability

Please open a private security advisory or issue in this repository with reproduction steps.
