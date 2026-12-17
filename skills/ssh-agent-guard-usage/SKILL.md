---
name: ssh-agent-guard-usage
description: >-
  Manual operativo para agentes de IA que usan SSH Agent Guard en Unraid:
  cómo funciona el wrapper sin shell, comandos y flags permitidos por preset,
  reglas de rutas, elevación temporal TTL y manejo de errores DENIED/TIMEOUT.
---

# Uso de SSH Agent Guard para Agentes de IA

Usa esta skill cuando necesites **ejecutar comandos por SSH en Unraid** a través del alias protegido (`ssh unraid-<id> "..."`), entender qué comandos están permitidos o ajustar permisos desde el flujo normal de trabajo.

---

## 1. Cómo funciona internamente (Reglas para el Agente)

Cada conexión SSH con la clave del agente es interceptada por OpenSSH (`restrict,from="...",command="/usr/bin/php .../wrapper.php <agent_id>"`):

1. **Sin shell (`/bin/sh`)**: el wrapper tokeniza argumentos en PHP y ejecuta directamente con `proc_open($argv)`.
2. **Prohibidos metacaracteres**: cualquier comando con `;`, `&`, `|`, `` ` ``, `$`, `(`, `)`, `<`, `>`, `\` o saltos de línea será rechazado inmediatamente (`shell_metachar_blocked`).
   - *Incorrecto:* `ssh unraid-antigravity "docker ps | grep plex"`
   - *Correcto:* `ssh unraid-antigravity "docker ps --filter name=plex"` (o filtrar en local tras recibir la salida).
3. **Timeout automático**: si un comando tarda más que `command_timeout` (30s por defecto), el wrapper lo termina (`exit 124`). Por eso los comandos bloqueantes (`docker logs -f`, `docker stats` sin `--no-stream`, `tail -f`, `free -s`) están prohibidos.

---

## 2. Qué puedes ejecutar según cada Preset

| Preset | Comandos permitidos | Restricciones clave |
| :--- | :--- | :--- |
| `sys_readonly` | `df`, `free`, `uptime`, `uname`, `lsblk`, `date`, `whoami`, `id` | Bloquea `date -f/-s`, `free -s`; rutas en `df` deben estar en `Allowed Paths`. |
| `docker_readonly` | `docker ps`, `docker logs`, `docker stats --no-stream`, `docker images`, `docker network ls`, `docker volume ls`, `docker compose ps`, `docker compose logs` | Bloquea `-f`/`--follow`; exige `--no-stream` en `stats`; en `docker compose -f <ruta>` valida la ruta contra `Allowed Paths`. |
| `docker_inspect` *(opcional, OFF por defecto)* | `docker inspect`, `docker compose config` | Puede exponer variables de entorno/secretos de contenedores; solo funciona si el usuario lo activó. |
| `docker_control` *(elevado)* | `docker start`, `docker stop`, `docker restart`, `docker compose up/down/pull/restart` | Solo permitido si el perfil del agente es `docker_operator` **o** si el usuario activó la **Elevación Temporal (TTL)** para perfiles `elevated_on_demand`. |
| `files_readonly` | `ls`, `cat`, `head`, `tail`, `grep`, `stat`, `find` | Exige ruta absoluta dentro de `Allowed Paths` (`/mnt/user/appdata`, `/var/log`). Bloquea `..`, symlinks (`-L`, `grep -R`), `grep -f`, `tail -f`, `find -exec/-delete`, `*.env`, `*.key`, `*.pem`, `/boot/config/ssh`. |
| `unraid_status` | `sensors`, `mdcmd status`, `smartctl` | `smartctl` solo acepta flags de lectura (`-H`, `-A`, `-i`, `-a`, `-j`) y dispositivos `/dev/sdX`, `/dev/hdX`, `/dev/nvmeXnY`. |

---

## 3. Cómo actuar ante un `DENIED` o `TIMEOUT`

1. **Nunca intentes evadir** el wrapper ni encadenar comandos.
2. Si necesitas reiniciar un contenedor o levantar un compose y recibes `elevation_required:docker_control`:
   - Pide al usuario que pulse **"Elevar 15 min"** en **Settings → SSH Agent Guard → 2. Panel**.
3. Si necesitas un comando legítimo concreto que fue denegado (`not_in_allowlist` o `path_or_flag_denied`):
   - El usuario puede aprobarlo en 1 clic desde **5. Log de Auditoría → Permitir Exacto**, o añadir la carpeta/regla en **4. Permisos y Simulador**.
4. Si una consulta es muy grande y da `TIMEOUT` (exit `124`):
   - Usa flags de acotación como `docker logs --tail 100 <contenedor>` o `tail -n 100 <archivo>`, o pide al usuario subir `command_timeout` en **2. Panel**.
