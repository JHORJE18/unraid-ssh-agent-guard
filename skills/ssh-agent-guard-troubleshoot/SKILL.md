---
name: ssh-agent-guard-troubleshoot
description: >-
  Guía de diagnóstico y mantenimiento de SSH Agent Guard en Unraid: resolver
  Permission denied, revisar logs de syslog y auditoría, editar config.json,
  modificar permisos/reglas/rutas y re-sincronizar claves SSH.
---

# Diagnóstico y Administración de SSH Agent Guard

Usa esta skill cuando **falle la conexión SSH**, un comando esperado sea **bloqueado** o necesites **modificar ajustes, rutas, reglas o claves** del plugin en Unraid.

---

## 1. Archivos clave en Unraid

| Archivo | Función |
| :--- | :--- |
| `/boot/config/plugins/ssh-agent-guard/config.json` | Fuente de verdad persistente (Kill Switch, idioma, TTL, `command_timeout`, presets, rutas, agentes y reglas). |
| `/boot/config/ssh/root/authorized_keys` | Claves persistentes en USB; el plugin solo gestiona el bloque `# BEGIN SSH-AGENT-GUARD` … `# END SSH-AGENT-GUARD`. |
| `/root/.ssh/authorized_keys` | Copia/enlace vivo que lee `sshd`. |
| `/boot/config/ssh/sshd_config` | Configuración persistente de OpenSSH (`sshd_config.bak` guarda el original previo al hardening). |
| `/var/log/ssh-agent-guard.log` | Log JSONL de auditoría (`ALLOW`, `DENY`, `timeout`), auto-rotado a 2 MB. |
| `/usr/local/emhttp/plugins/ssh-agent-guard/bin/sync-keys.php` | Script CLI para sincronizar (`--sync`) o retirar (`--remove`) el bloque de claves. |

---

## 2. Diagnóstico paso a paso de fallos de conexión

### Caso A: `Could not resolve hostname unraid-<id>`
- Falta el bloque `Host unraid-<id>` en `~/.ssh/config` del cliente.

### Caso B: `Connection refused` o timeout de red en puerto 22
- SSH está desactivado en Unraid (**Settings → Management Access → Use SSH: Yes**) o el firewall/VPN bloquea el puerto 22.

### Caso C: `Host key verification failed`
- Es la primera conexión con `BatchMode=yes`. Conectar una vez con `-o StrictHostKeyChecking=accept-new` o aceptar la huella manualmente.

### Caso D: `Permission denied (publickey, ...)`
Comprobar en orden:
1. **En el cliente:** verificar qué clave pública corresponde a la privada local:
   ```bash
   ssh-keygen -y -f ~/.ssh/id_ed25519_<id>
   ```
   y probar con `ssh -v` para ver qué clave ofrece el cliente.
2. **En la terminal web (`>_`) de Unraid:** revisar `/var/log/syslog` y `authorized_keys`:
   ```bash
   grep sshd /var/log/syslog | tail -n 15
   grep -n "SSH-AGENT-GUARD" -A 3 /boot/config/ssh/root/authorized_keys /root/.ssh/authorized_keys
   ```
3. **Errores típicos en `syslog`:**
   - `Authentication tried for root with correct key but not from a permitted host (host=X, ip=X, required=Y)` → El cliente sale por otra interfaz/IP (`X`). Editar el agente en **3. Agentes y Claves** y añadir `X` (ej. `192.168.0.96,192.168.0.18` o `192.168.0.0/24`).
   - El bloque `# BEGIN SSH-AGENT-GUARD` no aparece o está vacío → Comprobar que el **Kill Switch** esté activo y pulsar **Re-sincronizar authorized_keys** en **2. Panel** (o ejecutar `php /usr/local/emhttp/plugins/ssh-agent-guard/bin/sync-keys.php --sync`).

---

## 3. Cómo cambiar ajustes y configuración

### Desde la WebUI (Recomendado)
- **Pausar/reactivar todo al instante:** **2. Panel → Kill Switch Maestro**.
- **Cambiar idioma (ES/EN):** selector `ES / EN` en la cabecera (se guarda en `config.json`; en `'auto'` usa el `locale` de `/boot/config/plugins/dynamix/dynamix.cfg`).
- **Activar permisos Docker temporales:** **2. Panel → Elevar 15/30/60 min** (o **Revocar Ahora**).
- **Cambiar timeout de comandos:** **2. Panel → Ajustes de Ejecución** (`5–300` s).
- **Permitir nuevas carpetas o comandos:** **4. Permisos y Simulador** → añadir rutas en *Rutas Permitidas* (ej. `/mnt/user/docker`), o crear una regla personalizada (`prefix`, `exact`, `regex`) y probarla en el **Simulador Dry-Run**.
- **Backup / migración:** **2. Panel → Exportar / Importar `config.json`**.

### Desde la terminal web (`>_`) de Unraid (emergencia)
- Tras editar `/boot/config/plugins/ssh-agent-guard/config.json`, aplicar cambios de agentes/claves ejecutando:
  ```bash
  /usr/bin/php /usr/local/emhttp/plugins/ssh-agent-guard/bin/sync-keys.php --sync
  ```
- Si tras endurecer `sshd_config` necesitas restaurar la configuración original:
  - En WebUI: **Restaurar sshd_config.bak**.
  - Por terminal: `cp /boot/config/ssh/sshd_config.bak /boot/config/ssh/sshd_config && /etc/rc.d/rc.sshd restart`.
