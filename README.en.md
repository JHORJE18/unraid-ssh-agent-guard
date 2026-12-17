<p align="center">
  <img src="assets/icon.png" alt="SSH Agent Guard Icon" width="128" height="128">
</p>

# SSH Agent Guard for Unraid

[🇪🇸 Leer en Español](README.md)

**SSH Agent Guard** is an open-source Unraid plugin (6.12+ / 7.x) that lets you safely grant **least-privilege, allowlist-enforced SSH access** to AI coding agents, scripts, or monitoring tools — managed entirely from the Unraid WebUI.

Instead of giving an agent unrestricted `root` shell access, every agent key is locked down with OpenSSH `restrict,from="...",command="..."` and routed through a shell-free PHP policy wrapper.

---

## Key Features

- **Auto-Detected Unraid Language (EN / ES):** Automatically detects Unraid's configured locale (`/boot/config/plugins/dynamix/dynamix.cfg`) and provides a persistent **EN / ES** switcher in the header.
- **5-Step Guided Setup Wizard** directly inside Unraid (**Settings → SSH Agent Guard**).
- **Master Kill Switch**: Pause or resume all agent SSH access in one click without disabling Unraid's SSH service or touching your personal keys.
- **Temporary Elevation (TTL)**: Grant elevated permissions (e.g., `docker restart`, `docker compose up/down`) for 15, 30, or 60 minutes — automatically reverting to Read-Only when the timer expires.
- **Agent & Key Manager (CRUD)**:
  - Add, edit, pause, or delete multiple agent keys.
  - Built-in **Ed25519 keypair generator** (private key is downloaded/copied once and never stored on Unraid).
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
  - Every `ALLOW`, `DENY`, and `timeout` event is logged to `/var/log/ssh-agent-guard.log` (auto-rotated at 2 MB).
  - Filterable UI table with a **1-click "Allow Exact"** button on denied commands.
- **Bundled AI Agent Skills (`skills/`)**:
  - Includes 3 `SKILL.md` files (`ssh-agent-guard-setup`, `ssh-agent-guard-usage`, `ssh-agent-guard-troubleshoot`) directly in the repo and accessible from the **6. AI Agent Skills** WebUI tab.

---

## Installation on Unraid

1. In Unraid WebUI, go to **Plugins → Install Plugin**.
2. Paste this URL and click **Install**:
   ```text
   https://raw.githubusercontent.com/JHORJE18/unraid-ssh-agent-guard/main/ssh-agent-guard.plg
   ```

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
