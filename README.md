<p align="center">
  <img src="assets/icon.png" alt="SSH Agent Guard Icon" width="128" height="128">
</p>

# SSH Agent Guard para Unraid

[🇬🇧 Read in English](README.en.md)

**SSH Agent Guard** es un plugin open-source para **Unraid (6.12+ / 7.x)** que permite dar acceso SSH **con privilegios mínimos y lista blanca** a agentes de IA, scripts o herramientas de monitorización — gestionado al 100% desde la WebUI de Unraid.

En lugar de dar acceso `root` sin restricciones, cada clave de agente queda bloqueada con OpenSSH (`restrict,from="...",command="..."`) y pasa por un filtro PHP sin invocación de shell.

---

## Características principales

- **Detección automática de idioma (ES / EN):** detecta automáticamente el idioma configurado en Unraid (`/boot/config/plugins/dynamix/dynamix.cfg`) y permite cambiar entre **ES / EN** al instante desde la cabecera.
- **Asistente paso a paso (5 pasos)** dentro de Unraid (**Settings → SSH Agent Guard**).
- **Kill Switch maestro:** pausa o reactiva el acceso de todos los agentes en 1 clic sin apagar el servicio SSH ni tocar tus claves personales.
- **Permisos temporales (TTL):** activa permisos elevados (por ejemplo, `docker restart`, `docker compose up/down`) durante 15, 30 o 60 minutos; al expirar vuelve automáticamente a Solo Lectura.
- **Gestor de Agentes y Claves (CRUD):**
  - Añade, edita, pausa o elimina múltiples agentes.
  - **Generador de claves Ed25519 integrado** (descargas o copias la clave privada una sola vez; nunca se guarda en Unraid).
  - Restricción por IP / CIDR de origen (`from="192.168.1.50"` o rango Tailscale `100.64.0.0/10`).
  - Botón para copiar el snippet de `~/.ssh/config`.
  - **No destructivo:** solo gestiona el bloque `# BEGIN SSH-AGENT-GUARD` ... `# END SSH-AGENT-GUARD` en `authorized_keys`.
- **Presets, Reglas Personalizadas y Control de Rutas:**
  - Presets activables (`System Read-Only`, `Docker Read-Only`, `Docker Inspect & Compose Config` [opcional], `Docker Control`, `Scoped File Read-Only`, `Unraid Status`), con timeout de ejecución configurable (30s por defecto) y bloqueo estricto de flags peligrosos (`tail -f`, `docker logs -f`, `grep -f`/`-R`, `find -L`/`-exec`).
  - Listas `Allowed Paths` y `Denied Paths` (bloquea `..`, `/boot/config/ssh`, `*.env`, `*.key`, `*.pem`).
  - Reglas personalizadas (`exact`, `prefix`, `regex`).
  - **Simulador en vivo (Dry-Run)** para probar comandos antes de ejecutarlos.
- **Log de Auditoría + Permitir en 1 clic:**
  - Registra cada intento (`ALLOW` / `DENY` / `timeout`) en `/var/log/ssh-agent-guard.log` (con rotación automática a 2 MB).
  - Botón **"Permitir Exacto"** junto a cualquier comando bloqueado para aprobarlo al instante bajo demanda y exportación a **Excel (`.xlsx`)**.
- **Skills integradas para Agentes de IA (`skills/`):**
  - Incluye 3 skills en formato `SKILL.md` (`ssh-agent-guard-setup`, `ssh-agent-guard-usage`, `ssh-agent-guard-troubleshoot`) disponibles en el repo y desde la pestaña **6. Skills Agente IA** de la WebUI.

---

## Arquitectura

```text
Workstation / Agente IA
   │  ssh -i id_ed25519_agent root@unraid "docker logs plex"
   ▼
OpenSSH Daemon (sshd, PasswordAuthentication=no)
   │  Coincide con el bloque # BEGIN SSH-AGENT-GUARD:
   │  restrict,from="192.168.1.50",command="/usr/bin/php .../wrapper.php <agent_id>"
   ▼
wrapper.php (PHP CLI)
   ├─► PolicyEngine::evaluate()
   │     ├─ Rechaza metacaracteres de shell (; & | ` $ ( ) < > \)
   │     ├─ Tokeniza argumentos sin /bin/sh
   │     ├─ Comprueba Kill Switch, estado del agente, TTL, Presets y Reglas
   │     └─ Resuelve rutas con realpath() contra Allowed/Denied Paths
   ├─► AuditLog::append() (/var/log/ssh-agent-guard.log)
   └─► proc_open($argv)  <-- Ejecución directa con timeout, SIN shell
```

---

## Instalación en Unraid

1. En la WebUI de Unraid ve a **Plugins → Install Plugin**.
2. Pega esta URL y pulsa **Install**:
   ```text
   https://raw.githubusercontent.com/JHORJE18/unraid-ssh-agent-guard/main/ssh-agent-guard.plg
   ```

---

## Puesta en marcha rápida

1. Ve a **Settings → SSH Agent Guard → 1. Asistente**.
2. Asegúrate de tener SSH activo en **Settings → Management Access** (**sin** abrir el puerto 22 en tu router; solo LAN o VPN).
3. Pulsa **Endurecer sshd_config** para desactivar el login por contraseña (se guarda copia en `sshd_config.bak`).
4. Pulsa **+ Crear / Generar Clave de Agente**, descarga la clave privada en tu PC (`~/.ssh/`) y copia el snippet de `~/.ssh/config`.
5. Prueba desde tu PC:
   ```bash
   ssh unraid-agent "docker ps"                # Permitido
   ssh unraid-agent "cat /boot/config/shadow"  # Bloqueado
   ```

---

## Desarrollo y Empaquetado

```bash
# Regenerar archive/ssh-agent-guard-1.3.1-noarch-1.txz y actualizar SHA256 en ssh-agent-guard.plg
python3 scripts/build-package.py

# Verificar que el paquete coincide con el SHA256 del .plg
python3 scripts/build-package.py --verify

# Ejecutar tests unitarios (requiere PHP CLI)
php tests/test_policy_engine.php
```

---

## Licencia

[MIT](LICENSE)
