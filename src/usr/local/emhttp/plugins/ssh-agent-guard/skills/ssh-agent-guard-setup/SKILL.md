---
name: ssh-agent-guard-setup
description: >-
  Guía paso a paso para configurar el plugin SSH Agent Guard en Unraid y conectar
  un agente de IA (Antigravity, Claude Code, Hermes, OpenClaw, scripts) de forma
  segura: endurecimiento SSH, generación de clave Ed25519, ~/.ssh/config y pruebas.
---

# Configurar SSH Agent Guard para un Agente de IA

Usa esta skill cuando el usuario quiera **instalar o configurar SSH Agent Guard en Unraid** o **dar de alta un nuevo agente de IA** para conectarse por SSH sin darle acceso `root` sin restricciones.

---

## 1. Requisitos previos en Unraid

1. **Instalar el plugin** en Unraid (**Plugins → Install Plugin**):
   ```text
   https://raw.githubusercontent.com/JHORJE18/unraid-ssh-agent-guard/main/ssh-agent-guard.plg
   ```
2. **Activar SSH en LAN/VPN** (**Settings → Management Access**):
   - **Use SSH:** `Yes`
   - **Nunca** abrir el puerto 22 en el router hacia Internet. Usar únicamente red local (LAN) o VPN (Tailscale/WireGuard).
3. **Endurecer `sshd_config`** desde **Settings → SSH Agent Guard → 1. Asistente (o 2. Panel)**:
   - Pulsar **Endurecer sshd_config** (desactiva `PasswordAuthentication` y activa `PermitRootLogin prohibit-password`, guardando respaldo en `/boot/config/ssh/sshd_config.bak`).

---

## 2. Crear y configurar la clave del agente

1. Ir a **Settings → SSH Agent Guard → 3. Agentes y Claves → + Añadir Agente**.
2. Definir:
   - **ID del Agente:** slug en minúsculas, ej. `antigravity` o `hermes`.
   - **Perfil recomendado:** `readonly` (Solo Lectura) o `elevated_on_demand` (desbloquea control Docker solo bajo demanda con TTL).
   - **IP / CIDR Permitida:** la IP fija del cliente (ej. `192.168.0.96`).
     - *Tip multi-interfaz:* si el PC tiene Ethernet y Wi-Fi en la misma LAN, listar ambas separadas por coma (`192.168.0.96,192.168.0.18`) o el rango CIDR (`192.168.0.0/24`).
3. Pulsar **Generar Nuevo Par de Claves Ed25519**, descargar la **Clave Privada** (no se guarda en Unraid) y pulsar **Guardar Agente**.

---

## 3. Configurar el cliente SSH del agente

### En Windows (`%USERPROFILE%\.ssh\`)
Guardar la clave privada como `C:\Users\<USUARIO>\.ssh\id_ed25519_<id>` (si el navegador añadió `.txt`, renombrar sin extensión) y añadir en `C:\Users\<USUARIO>\.ssh\config`:

```text
Host unraid-<id>
    HostName <IP_UNRAID>
    User root
    IdentityFile ~/.ssh/id_ed25519_<id>
    IdentitiesOnly yes
```

### En Linux / macOS (`~/.ssh/`)
```bash
chmod 700 ~/.ssh
chmod 600 ~/.ssh/id_ed25519_<id>
cat << 'EOF' >> ~/.ssh/config
Host unraid-<id>
    HostName <IP_UNRAID>
    User root
    IdentityFile ~/.ssh/id_ed25519_<id>
    IdentitiesOnly yes
EOF
```

---

## 4. Verificación obligatoria (Allow + Deny)

Ejecutar siempre **dos pruebas** tras la configuración:

1. **Aceptar host key y probar comando permitido:**
   ```bash
   ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=5 unraid-<id> "docker ps"
   ```
   Debe devolver la lista de contenedores (`exit 0`).

2. **Probar comando bloqueado:**
   ```bash
   ssh -o BatchMode=yes -o ConnectTimeout=5 unraid-<id> "cat /boot/config/shadow"
   ```
   Debe fallar (`exit 1`) con:
   `[SSH Agent Guard] DENIED (path_or_flag_denied): Path '/boot/config/shadow' is inside denied path '/boot/config/shadow'.`

3. Confirmar ambos eventos en **Settings → SSH Agent Guard → 5. Log de Auditoría**.
