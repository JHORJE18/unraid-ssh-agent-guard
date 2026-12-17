# SSH Agent Guard for Unraid

[🇪🇸 Leer en Español](README.es.md)

**SSH Agent Guard** is an open-source Unraid plugin (6.12+ / 7.x) that lets you safely grant **least-privilege, allowlist-enforced SSH access** to AI coding agents, scripts, or monitoring tools — managed entirely from the Unraid WebUI.

Instead of giving an agent unrestricted `root` shell access, every agent key is locked down with OpenSSH `restrict,from="...",command="..."` and routed through a shell-free PHP policy wrapper.

---

## Key Features

- **Bilingual WebUI (EN / ES)**: Built-in English and Spanish language switcher in the header (persisted in `config.json`).
- **5-Step Guided Setup Wizard** directly inside Unraid (**Settings → SSH Agent Guard**).
- **Master Kill Switch**: Pause or resume all agent SSH access in one click without disabling Unraid's SSH service or touching your personal keys.
- **Temporary Elevation (TTL)**: Grant elevated permissions (e.g., `docker restart`, `docker compose up/down`) for 15, 30, or 60 minutes — automatically reverting to Read-Only when the timer expires.
- **Agent & Key Manager (CRUD)**:
  - Add, edit, pause, or delete multiple agent keys.
  - Built-in **Ed25519 keypair generator** (private key is downloaded once and never stored on Unraid).
  - Source IP / CIDR restriction (`from="192.168.1.50"` or Tailscale `100.64.0.0/10`).
  - One-click `~/.ssh/config` snippet generator.
  - **Non-destructive**: only manages keys inside `# BEGIN SSH-AGENT-GUARD` ... `# END SSH-AGENT-GUARD` markers.
- **Permission Presets, Custom Rules & Path Scoping**:
  - Toggle built-in presets (`System Read-Only`, `Docker Read-Only`, `Docker Inspect & Compose Config` [opt-in], `Docker Control`, `Scoped File Read-Only`, `Unraid Status`).
  - Strict per-command flag allowlists (blocks `tail -f`, `docker logs -f`, `grep -f`/`-R`, `find -L`/`-exec`, `date -f`, `free -s`) and configurable command execution timeout (default 30s).
  - Strict `Allowed Paths` and `Denied Paths` (blocks `..` traversal, `/boot/config/ssh`, `*.env`, `*.key`, `*.pem`).
  - Custom rules supporting `exact`, `prefix`, and `regex` matching.
  - **Live Dry-Run Simulator** to test any command before running it.
- **Audit Log + 1-Click Allow**:
  - Every `ALLOW` and `DENY` event is logged to `/var/log/ssh-agent-guard.log` (auto-rotated at 2 MB).
  - Filterable UI table with a **1-click "Allow Exact"** button on denied commands.

---

## Architecture

```text
Workstation / AI Agent
   │  ssh -i id_ed25519_agent root@unraid "docker logs plex"
   ▼
OpenSSH Daemon (sshd, PasswordAuthentication=no)
   │  Matches # BEGIN SSH-AGENT-GUARD block:
   │  restrict,from="192.168.1.50",command="/usr/bin/php .../wrapper.php <agent_id>"
   ▼
wrapper.php (PHP CLI)
   ├─► PolicyEngine::evaluate()
   │     ├─ Rejects shell metacharacters (; & | ` $ ( ) < > \)
   │     ├─ Tokenizes args without /bin/sh
   │     ├─ Checks Kill Switch, Agent status, TTL, Presets, Custom Rules
   │     └─ Resolves file arguments with realpath() against Allowed/Denied paths
   ├─► AuditLog::append() (/var/log/ssh-agent-guard.log)
   └─► proc_open($argv)  <-- Direct execution, NO shell invoked
```

---

## Installation on Unraid

### Option A: Install from your GitHub Repository (Recommended)
1. Fork or push this repository to your GitHub account.
2. Edit `ssh-agent-guard.plg` and replace `YOUR_GITHUB_USER` with your GitHub username.
3. Run `python3 scripts/build-package.py` to rebuild `archive/ssh-agent-guard-1.1.0-noarch-1.txz` and update the `<SHA256>` in `ssh-agent-guard.plg` (if you modified any files).
4. Commit and push to `main`.
5. In Unraid WebUI, go to **Plugins → Install Plugin**, paste your raw `.plg` URL:
   ```text
   https://raw.githubusercontent.com/JHORJE18/unraid-ssh-agent-guard/main/ssh-agent-guard.plg
   ```
   and click **Install**.

### Option B: First-Time Setup in Unraid
1. Open **Settings → SSH Agent Guard**.
2. Follow the **1. Setup Wizard** tab:
   - Enable SSH in **Settings → Management Access** (keep port 22 closed on your router — LAN/VPN only!).
   - Click **Harden sshd_config** to disable password authentication.
   - Click **+ Create / Generate Agent Key** to create your first agent and download its private key.
   - Copy the `~/.ssh/config` snippet to your workstation and test `ssh unraid-agent "docker ps"`.

---

## Development & Packaging

```bash
# Build the .txz Slackware/Unraid package and update SHA256 in ssh-agent-guard.plg
python3 scripts/build-package.py

# Verify the package matches the .plg SHA256
python3 scripts/build-package.py --verify

# Run unit tests (requires PHP CLI)
php tests/test_policy_engine.php
```

---

## License

[MIT](LICENSE)
