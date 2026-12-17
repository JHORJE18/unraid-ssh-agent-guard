# SSH Agent Guard para Unraid

[🇬🇧 Read in English](README.md)

**SSH Agent Guard** es un plugin open-source para Unraid (6.12+ / 7.x) que permite dar acceso SSH **con privilegios mínimos y lista blanca** a agentes de IA, scripts o herramientas de monitorización — gestionado al 100% desde la WebUI de Unraid.

En lugar de dar acceso `root` sin restricciones, cada clave de agente queda bloqueada con OpenSSH (`restrict,from="...",command="..."`) y pasa por un filtro PHP sin invocación de shell.

---

## Características principales

- **WebUI bilingüe (ES / EN)**: selector de idioma español/inglés integrado en la cabecera (guardado en `config.json`).
- **Asistente paso a paso (5 pasos)** dentro de Unraid (**Settings → SSH Agent Guard**).
- **Kill Switch maestro**: pausa o reactiva el acceso de todos los agentes en 1 clic sin apagar el servicio SSH ni tocar tus claves personales.
- **Permisos temporales (TTL)**: activa permisos elevados (por ejemplo, `docker restart`, `docker compose up/down`) durante 15, 30 o 60 minutos; al expirar vuelve automáticamente a Solo Lectura.
- **Gestor de Agentes y Claves (CRUD)**:
  - Añade, edita, pausa o elimina múltiples agentes.
  - **Generador de claves Ed25519 integrado** (descargas la clave privada una sola vez; nunca se guarda en Unraid).
  - Restricción por IP / CIDR de origen (`from="192.168.1.50"` o rango Tailscale `100.64.0.0/10`).
  - Botón para copiar el snippet de `~/.ssh/config`.
  - **No destructivo**: solo gestiona el bloque `# BEGIN SSH-AGENT-GUARD` ... `# END SSH-AGENT-GUARD` en `authorized_keys`.
- **Presets, Reglas Personalizadas y Control de Rutas**:
  - Presets activables (`System Read-Only`, `Docker Read-Only`, `Docker Inspect & Compose Config` [opcional], `Docker Control`, `Scoped File Read-Only`, `Unraid Status`), con timeout de ejecución configurable (30s por defecto) y bloqueo estricto de flags peligrosos (`tail -f`, `docker logs -f`, `grep -f`/`-R`, `find -L`/`-exec`).
  - Listas `Allowed Paths` y `Denied Paths` (bloquea `..`, `/boot/config/ssh`, `*.env`, `*.key`, `*.pem`).
  - Reglas personalizadas (`exact`, `prefix`, `regex`).
  - **Simulador en vivo (Dry-Run)** para probar comandos antes de ejecutarlos.
- **Log de Auditoría + Permitir en 1 clic**:
  - Registra cada intento (`ALLOW` / `DENY`) en `/var/log/ssh-agent-guard.log` (con rotación automática a 2 MB).
  - Botón **"Allow Exact"** junto a cualquier comando bloqueado para aprobarlo al instante bajo demanda.

---

## Instalación en Unraid

1. Sube este repositorio a tu cuenta de GitHub.
2. Edita `ssh-agent-guard.plg` y sustituye `YOUR_GITHUB_USER` por tu usuario de GitHub.
3. Si modificas algún archivo, regenera el paquete y su SHA256:
   ```bash
   python3 scripts/build-package.py
   ```
4. Haz `git push` a la rama `main`.
5. En la WebUI de Unraid ve a **Plugins → Install Plugin**, pega la URL raw de tu `.plg`:
   ```text
   https://raw.githubusercontent.com/JHORJE18/unraid-ssh-agent-guard/main/ssh-agent-guard.plg
   ```
   y pulsa **Install**.

---

## Puesta en marcha rápida

1. Ve a **Settings → SSH Agent Guard → 1. Setup Wizard**.
2. Asegúrate de tener SSH activo en **Settings → Management Access** (**sin** abrir el puerto 22 en tu router; solo LAN o VPN).
3. Pulsa **Harden sshd_config** para desactivar el login por contraseña.
4. Pulsa **+ Create / Generate Agent Key**, descarga la clave privada en tu PC (`~/.ssh/`) y copia el snippet de configuración.
5. Prueba desde tu PC:
   ```bash
   ssh unraid-agent "docker ps"     # Permitido
   ssh unraid-agent "cat /boot/config/shadow"  # Bloqueado
   ```

---

## Licencia

[MIT](LICENSE)
