(() => {
  'use strict';

  const appEl = document.getElementById('sag-app');
  const CSRF = appEl ? appEl.dataset.csrf : '';
  const API_URL = '/plugins/ssh-agent-guard/include/api.php';

  const I18N = {
    en: {
      subtitle: 'Least-privilege, allowlist-enforced SSH gateway for AI agents & automation on Unraid',
      tab_wizard: '1. Setup Wizard',
      tab_dashboard: '2. Dashboard',
      tab_agents: '3. Agents & Keys',
      tab_permissions: '4. Permissions & Simulator',
      tab_audit: '5. Audit Log',
      tab_skills: '6. AI Agent Skills',
      wiz_title: 'Guided Setup Wizard',
      wiz_intro: 'Follow these 5 steps to safely expose SSH on your LAN for AI agents without risking your Unraid array or flash drive.',
      wiz_s1_title: 'Enable & Harden SSH',
      wiz_s1_desc: 'Ensure SSH is enabled in Settings → Management Access (keep port 22 closed on your router!) and disable password logins so only SSH keys work.',
      wiz_s2_title: 'Create Your First Agent Key',
      wiz_s2_desc: 'Generate a dedicated Ed25519 keypair for your AI agent or paste an existing public key, locked to your workstation IP.',
      wiz_s3_title: 'Review Default Presets & Scoped Paths',
      wiz_s3_desc: 'By default, agents are Read-Only (Docker & System inspection + reading /mnt/user/appdata and /var/log). Secrets like *.env and /boot/config/ssh are always blocked.',
      wiz_s4_title: 'Configure Your Client (~/.ssh/config)',
      wiz_s4_desc: 'Save the downloaded private key to ~/.ssh/ on your PC (chmod 600 on Linux/macOS) and add the snippet from the Agents & Keys tab.',
      wiz_s5_title: 'Verify Policy & Test Live',
      wiz_s5_desc: 'Run these commands from your workstation to verify both allow and deny rules, then check the live audit feed below:',
      btn_harden_passwords: 'Harden sshd_config (Disable Passwords)',
      btn_harden: 'Harden sshd_config',
      btn_restore_ssh: 'Restore sshd_config.bak',
      btn_create_agent_key: '+ Create / Generate Agent Key',
      btn_customize_presets: 'Customize Presets & Paths',
      btn_view_snippets: 'View Agent Snippets',
      btn_open_sim: 'Open Simulator',
      btn_check_last_logs: 'Check Last 5 Audit Events',
      btn_open_skills: 'AI Agent Skills',
      skills_title: 'Bundled AI Agent Skills (SKILL.md)',
      skills_desc: 'Install these skills in your AI agent (Antigravity, Claude Code, Codex, Cursor, Hermes) so it knows how to configure, operate, and troubleshoot SSH Agent Guard safely.',
      btn_copy_install_cmd: 'Copy Install Command',
      btn_copy_skill: 'Copy SKILL.md',
      btn_download_skill: 'Download SKILL.md',
      skill_preview: 'Preview SKILL.md',
      dash_kill_title: 'Master Kill Switch',
      dash_kill_desc: 'Immediately pause or resume all agent SSH access without disabling Unraid\'s SSH daemon or removing your personal keys.',
      dash_elev_title: 'Temporary Elevation (TTL)',
      dash_elev_desc: 'Grant temporary permission for elevated presets (e.g., docker restart, docker compose up) to Elevated on Demand agents. Automatically reverts to Read-Only when expired.',
      btn_elev_15: 'Elevate 15 min',
      btn_elev_30: 'Elevate 30 min',
      btn_elev_60: 'Elevate 60 min',
      btn_revoke_now: 'Revoke Now',
      dash_health_title: 'SSH Daemon & Security Health',
      btn_sync_keys: 'Re-sync authorized_keys',
      dash_timeout_title: 'Execution Settings',
      dash_timeout_desc: 'Maximum execution time per SSH command before automatic termination (5–300 seconds).',
      btn_save_timeout: 'Save Timeout',
      dash_backup_title: 'Configuration Backup & Restore',
      dash_backup_desc: 'Export your agents, rules, and path policies as JSON, or import an existing backup.',
      btn_export: 'Export config.json',
      btn_import: 'Import config.json',
      agents_title: 'Configured Agents & SSH Keys',
      agents_desc: 'Only keys inside the # BEGIN SSH-AGENT-GUARD block are managed; your personal keys are untouched.',
      btn_add_agent: '+ Add Agent',
      th_status: 'Status', th_id_name: 'ID / Name', th_profile: 'Profile', th_ip: 'Allowed IP / CIDR', th_notes: 'Notes', th_actions: 'Actions',
      perm_presets_title: 'Permission Presets',
      perm_presets_desc: 'Toggle built-in command groups. Each preset enforces strict flag and path safety.',
      btn_save_presets: 'Save Presets',
      perm_allowed_title: 'Allowed Paths (one per line)',
      perm_allowed_desc: 'File commands (ls, cat, head, tail, grep, stat, find) and docker compose -f are strictly confined to these directories.',
      perm_denied_title: 'Denied Paths & Patterns (one per line)',
      perm_denied_desc: 'Always blocked even if inside an Allowed Path (supports prefixes and globs like *.env).',
      btn_save_paths: 'Save Path Policies',
      rules_title: 'Custom Command Rules',
      rules_desc: 'Add exact, prefix, or regex rules for scripts or commands not covered by presets.',
      btn_add_rule: '+ Add Custom Rule',
      th_active: 'Active', th_name: 'Name', th_match: 'Match', th_pattern: 'Pattern', th_flags: 'Flags',
      sim_title: 'Live Dry-Run Policy Simulator',
      sim_desc: 'Test any command against the current policy without executing it.',
      sim_placeholder: 'e.g. docker logs plex  OR  cat /boot/config/shadow',
      btn_test_cmd: 'Test Command',
      audit_title: 'SSH Audit Log',
      audit_desc: 'Every command attempt (allowed or blocked) is logged to /var/log/ssh-agent-guard.log.',
      btn_refresh: 'Refresh',
      btn_export_excel: 'Export Excel (.xlsx)',
      btn_clear_log: 'Clear Log',
      opt_all_events: 'All Events',
      opt_allowed_only: 'Allowed Only',
      opt_denied_only: 'Denied Only',
      log_search_ph: 'Filter by command, rule, or reason...',
      lbl_auto_refresh: 'Auto-refresh (5s)',
      th_time: 'Time (UTC)', th_result: 'Result', th_agent: 'Agent', th_ip_short: 'IP', th_command: 'Command', th_rule_reason: 'Rule / Reason', th_action: 'Action',
      lbl_agent_id: 'Agent ID (slug, e.g. antigravity)',
      lbl_display_name: 'Display Name',
      lbl_profile: 'Permission Profile',
      prof_readonly: 'Read-Only (Safest)',
      prof_elev: 'Elevated on Demand (Unlocks during TTL)',
      prof_docker: 'Docker Operator (Always allows Docker control)',
      prof_custom: 'Custom (Presets + Custom Rules)',
      lbl_from_ip: 'Allowed Source IP / CIDR (recommended)',
      lbl_agent_enabled: 'Agent Enabled',
      btn_gen_keypair: 'Generate New Ed25519 Keypair',
      lbl_privkey_warn: 'Private Key (save this now — it will NOT be stored on Unraid!):',
      btn_download_privkey: 'Download Private Key',
      btn_copy_privkey: 'Copy Private Key',
      lbl_privkey_hint: 'On Linux/macOS run chmod 600 ~/.ssh/id_ed25519_<id>. On Windows place in %USERPROFILE%\\.ssh\\.',
      lbl_pubkey: 'SSH Public Key',
      lbl_notes: 'Notes',
      btn_cancel: 'Cancel',
      btn_save_agent: 'Save Agent',
      lbl_rule_name: 'Rule Name',
      lbl_match_type: 'Match Type',
      opt_prefix: 'Prefix (command starts with...)',
      opt_exact: 'Exact match',
      opt_regex: 'Regex (PCRE)',
      lbl_pattern: 'Pattern',
      lbl_description: 'Description',
      lbl_rule_enabled: 'Rule Enabled',
      lbl_req_elev: 'Require active Temporary Elevation (TTL)',
      lbl_check_paths: 'Validate path arguments against Allowed/Denied Paths',
      btn_save_rule: 'Save Rule',
      // Dynamic strings
      guard_active: 'GUARD ACTIVE',
      guard_paused: 'PAUSED (KILL SWITCH)',
      elevated_badge: 'ELEVATED',
      kill_enabled_lbl: 'Enabled (Agents may connect within allowlist)',
      kill_paused_lbl: 'Paused (All agent connections blocked)',
      elev_inactive: 'Inactive (Read-Only mode enforced for on-demand agents)',
      elev_active: 'Active — expires in',
      no_agents: 'No agents configured yet. Click "+ Add Agent" or use the Setup Wizard.',
      no_rules: 'No custom rules defined.',
      no_logs: 'No audit events recorded yet.',
      add_agent_first: '-- Add an agent first --',
      all_agents: 'All Agents',
      wiz_test_empty: 'Add an agent in Step 2 to generate test commands.',
      modal_add_agent: 'Add Agent',
      modal_edit_agent: 'Edit Agent',
      modal_add_rule: 'Add Custom Rule',
      modal_edit_rule: 'Edit Custom Rule',
      active: 'Active', paused: 'Paused', pause: 'Pause', enable: 'Enable', edit: 'Edit', del: 'Delete',
      copy_snippet: 'Copy ~/.ssh/config',
      allow_exact: 'Allow Exact',
      allowed: 'ALLOWED', denied: 'DENIED',
      elevated_tag: 'Elevated',
      commands_lbl: 'Commands:',
      yes: 'Yes', no: 'No',
      confirm_harden: 'Disable SSH password login and enforce key-only root login in sshd_config?\n\nA backup (sshd_config.bak) will be saved and Unraid WebUI Terminal (>_) always remains available.',
      confirm_restore_ssh: 'Restore /boot/config/ssh/sshd_config from sshd_config.bak and restart sshd?',
      confirm_del_agent: 'Delete agent',
      confirm_del_rule: 'Delete this rule?',
      confirm_clear_log: 'Clear all audit log entries?',
      confirm_import: 'Overwrite current SSH Agent Guard configuration with imported JSON?',
      confirm_allow_log: 'Add exact allow rule for:',
      preset_labels: {}
    },
    es: {
      subtitle: 'Pasarela SSH con privilegios mínimos y lista blanca para agentes de IA y automatización en Unraid',
      tab_wizard: '1. Asistente',
      tab_dashboard: '2. Panel',
      tab_agents: '3. Agentes y Claves',
      tab_permissions: '4. Permisos y Simulador',
      tab_audit: '5. Log de Auditoría',
      tab_skills: '6. Skills Agente IA',
      wiz_title: 'Asistente de Configuración Guiado',
      wiz_intro: 'Sigue estos 5 pasos para activar SSH de forma segura en tu LAN para agentes de IA sin poner en riesgo el array ni el USB.',
      wiz_s1_title: 'Activar y Endurecer SSH',
      wiz_s1_desc: 'Asegúrate de activar SSH en Settings → Management Access (¡nunca abras el puerto 22 en el router!) y desactiva el login por contraseña.',
      wiz_s2_title: 'Crear tu Primera Clave de Agente',
      wiz_s2_desc: 'Genera un par de claves Ed25519 exclusivo para tu agente o pega una clave pública existente, restringida a la IP de tu PC.',
      wiz_s3_title: 'Revisar Presets y Rutas Permitidas',
      wiz_s3_desc: 'Por defecto los agentes son Solo Lectura (Docker, sistema y lectura en /mnt/user/appdata y /var/log). Secretos como *.env y /boot/config/ssh siempre están bloqueados.',
      wiz_s4_title: 'Configurar tu Cliente (~/.ssh/config)',
      wiz_s4_desc: 'Guarda la clave privada descargada en ~/.ssh/ de tu PC (chmod 600 en Linux/macOS) y añade el snippet de la pestaña Agentes y Claves.',
      wiz_s5_title: 'Verificar Políticas y Probar en Vivo',
      wiz_s5_desc: 'Ejecuta estos comandos desde tu PC para comprobar qué se permite y qué se bloquea, y revisa los eventos abajo:',
      btn_harden_passwords: 'Endurecer sshd_config (Desactivar Contraseñas)',
      btn_harden: 'Endurecer sshd_config',
      btn_restore_ssh: 'Restaurar sshd_config.bak',
      btn_create_agent_key: '+ Crear / Generar Clave de Agente',
      btn_customize_presets: 'Personalizar Presets y Rutas',
      btn_view_snippets: 'Ver Snippets de Agente',
      btn_open_sim: 'Abrir Simulador',
      btn_check_last_logs: 'Ver Últimos 5 Eventos',
      btn_open_skills: 'Skills para Agente IA',
      skills_title: 'Skills Integradas para Agentes de IA (SKILL.md)',
      skills_desc: 'Instala estas skills en tu agente de IA (Antigravity, Claude Code, Codex, Cursor, Hermes) para que sepa configurar, usar y diagnosticar SSH Agent Guard de forma segura.',
      btn_copy_install_cmd: 'Copiar Comando de Instalación',
      btn_copy_skill: 'Copiar SKILL.md',
      btn_download_skill: 'Descargar SKILL.md',
      skill_preview: 'Ver contenido de SKILL.md',
      dash_kill_title: 'Kill Switch Maestro',
      dash_kill_desc: 'Pausa o reactiva al instante el acceso SSH de todos los agentes sin apagar el servicio SSH ni tocar tus claves personales.',
      dash_elev_title: 'Elevación Temporal (TTL)',
      dash_elev_desc: 'Concede permisos elevados temporales (ej. docker restart, docker compose up) a agentes "Bajo Demanda". Vuelve a Solo Lectura al expirar.',
      btn_elev_15: 'Elevar 15 min',
      btn_elev_30: 'Elevar 30 min',
      btn_elev_60: 'Elevar 60 min',
      btn_revoke_now: 'Revocar Ahora',
      dash_health_title: 'Estado de SSH y Seguridad',
      btn_sync_keys: 'Re-sincronizar authorized_keys',
      dash_timeout_title: 'Ajustes de Ejecución',
      dash_timeout_desc: 'Tiempo máximo de ejecución por comando SSH antes de terminarlo automáticamente (5–300 segundos).',
      btn_save_timeout: 'Guardar Timeout',
      dash_backup_title: 'Copia y Restauración de Config',
      dash_backup_desc: 'Exporta tus agentes, reglas y rutas en JSON, o importa una copia de seguridad existente.',
      btn_export: 'Exportar config.json',
      btn_import: 'Importar config.json',
      agents_title: 'Agentes y Claves SSH Configuradas',
      agents_desc: 'Solo se gestionan las claves dentro del bloque # BEGIN SSH-AGENT-GUARD; tus claves personales no se tocan.',
      btn_add_agent: '+ Añadir Agente',
      th_status: 'Estado', th_id_name: 'ID / Nombre', th_profile: 'Perfil', th_ip: 'IP / CIDR Permitida', th_notes: 'Notas', th_actions: 'Acciones',
      perm_presets_title: 'Presets de Permisos',
      perm_presets_desc: 'Activa o desactiva grupos de comandos. Cada preset aplica listas blancas estrictas de flags y rutas.',
      btn_save_presets: 'Guardar Presets',
      perm_allowed_title: 'Rutas Permitidas (una por línea)',
      perm_allowed_desc: 'Comandos de archivos (ls, cat, head, tail, grep, stat, find) y docker compose -f quedan confinados a estas carpetas.',
      perm_denied_title: 'Rutas y Patrones Denegados (uno por línea)',
      perm_denied_desc: 'Siempre bloqueados aunque estén dentro de una Ruta Permitida (admite prefijos y patrones como *.env).',
      btn_save_paths: 'Guardar Políticas de Rutas',
      rules_title: 'Reglas Personalizadas',
      rules_desc: 'Añade reglas exactas, por prefijo o regex para scripts o comandos no cubiertos por los presets.',
      btn_add_rule: '+ Añadir Regla',
      th_active: 'Activa', th_name: 'Nombre', th_match: 'Tipo', th_pattern: 'Patrón', th_flags: 'Opciones',
      sim_title: 'Simulador de Políticas en Vivo (Dry-Run)',
      sim_desc: 'Prueba cualquier comando contra la política actual sin ejecutarlo.',
      sim_placeholder: 'ej. docker logs plex  O  cat /boot/config/shadow',
      btn_test_cmd: 'Probar Comando',
      audit_title: 'Registro de Auditoría SSH',
      audit_desc: 'Cada intento de comando (permitido o bloqueado) se guarda en /var/log/ssh-agent-guard.log.',
      btn_refresh: 'Actualizar',
      btn_export_excel: 'Exportar Excel (.xlsx)',
      btn_clear_log: 'Limpiar Log',
      opt_all_events: 'Todos los Eventos',
      opt_allowed_only: 'Solo Permitidos',
      opt_denied_only: 'Solo Denegados',
      log_search_ph: 'Filtrar por comando, regla o motivo...',
      lbl_auto_refresh: 'Auto-actualizar (5s)',
      th_time: 'Fecha (UTC)', th_result: 'Resultado', th_agent: 'Agente', th_ip_short: 'IP', th_command: 'Comando', th_rule_reason: 'Regla / Motivo', th_action: 'Acción',
      lbl_agent_id: 'ID del Agente (slug, ej. antigravity)',
      lbl_display_name: 'Nombre Visible',
      lbl_profile: 'Perfil de Permisos',
      prof_readonly: 'Solo Lectura (Más seguro)',
      prof_elev: 'Elevado Bajo Demanda (Se desbloquea con TTL)',
      prof_docker: 'Operador Docker (Control de Docker siempre activo)',
      prof_custom: 'Personalizado (Presets + Reglas)',
      lbl_from_ip: 'IP / CIDR de Origen Permitida (recomendado)',
      lbl_agent_enabled: 'Agente Activado',
      btn_gen_keypair: 'Generar Nuevo Par de Claves Ed25519',
      lbl_privkey_warn: 'Clave Privada (guárdala ahora — ¡NO se almacenará en Unraid!):',
      btn_download_privkey: 'Descargar Clave Privada',
      btn_copy_privkey: 'Copiar Clave Privada',
      lbl_privkey_hint: 'En Linux/macOS ejecuta chmod 600 ~/.ssh/id_ed25519_<id>. En Windows guárdala en %USERPROFILE%\\.ssh\\.',
      lbl_pubkey: 'Clave Pública SSH',
      lbl_notes: 'Notas',
      btn_cancel: 'Cancelar',
      btn_save_agent: 'Guardar Agente',
      lbl_rule_name: 'Nombre de la Regla',
      lbl_match_type: 'Tipo de Coincidencia',
      opt_prefix: 'Prefijo (el comando empieza por...)',
      opt_exact: 'Coincidencia exacta',
      opt_regex: 'Regex (PCRE)',
      lbl_pattern: 'Patrón',
      lbl_description: 'Descripción',
      lbl_rule_enabled: 'Regla Activada',
      lbl_req_elev: 'Requiere Elevación Temporal (TTL) activa',
      lbl_check_paths: 'Validar rutas contra Rutas Permitidas/Denegadas',
      btn_save_rule: 'Guardar Regla',
      guard_active: 'PROTECCIÓN ACTIVA',
      guard_paused: 'PAUSADO (KILL SWITCH)',
      elevated_badge: 'ELEVADO',
      kill_enabled_lbl: 'Activado (Los agentes pueden conectar según lista blanca)',
      kill_paused_lbl: 'Pausado (Todas las conexiones de agentes bloqueadas)',
      elev_inactive: 'Inactivo (Modo Solo Lectura activo para agentes bajo demanda)',
      elev_active: 'Activo — expira en',
      no_agents: 'Aún no hay agentes configurados. Pulsa "+ Añadir Agente" o usa el Asistente.',
      no_rules: 'No hay reglas personalizadas.',
      no_logs: 'Aún no hay eventos registrados.',
      add_agent_first: '-- Añade un agente primero --',
      all_agents: 'Todos los Agentes',
      wiz_test_empty: 'Añade un agente en el Paso 2 para generar los comandos de prueba.',
      modal_add_agent: 'Añadir Agente',
      modal_edit_agent: 'Editar Agente',
      modal_add_rule: 'Añadir Regla Personalizada',
      modal_edit_rule: 'Editar Regla Personalizada',
      active: 'Activo', paused: 'Pausado', pause: 'Pausar', enable: 'Activar', edit: 'Editar', del: 'Eliminar',
      copy_snippet: 'Copiar ~/.ssh/config',
      allow_exact: 'Permitir Exacto',
      allowed: 'PERMITIDO', denied: 'DENEGADO',
      elevated_tag: 'Elevado',
      commands_lbl: 'Comandos:',
      yes: 'Sí', no: 'No',
      confirm_harden: '¿Desactivar el login SSH por contraseña y exigir solo clave en sshd_config?\n\nSe guardará copia en sshd_config.bak y la terminal web de Unraid (>_) siempre seguirá accesible.',
      confirm_restore_ssh: '¿Restaurar /boot/config/ssh/sshd_config desde sshd_config.bak y reiniciar sshd?',
      confirm_del_agent: '¿Eliminar agente',
      confirm_del_rule: '¿Eliminar esta regla?',
      confirm_clear_log: '¿Vaciar todo el registro de auditoría?',
      confirm_import: '¿Sobrescribir la configuración actual con el JSON importado?',
      confirm_allow_log: '¿Añadir regla exacta para permitir:',
      preset_labels: {
        sys_readonly: { label: 'Sistema (Solo Lectura)', desc: 'Inspección básica de salud y recursos (df, free, uptime, uname, lsblk, date, whoami, id) con flags seguros.' },
        docker_readonly: { label: 'Docker (Solo Lectura)', desc: 'Ver contenedores, logs (sin -f), stats (--no-stream), imágenes, redes, volúmenes y estado de compose.' },
        docker_inspect: { label: 'Docker Inspect y Compose Config', desc: 'Inspección profunda. Aviso: la salida puede mostrar variables de entorno y secretos del contenedor.' },
        docker_control: { label: 'Control de Docker', desc: 'Iniciar, parar, reiniciar contenedores y ejecutar docker compose up/down/pull/restart.' },
        files_readonly: { label: 'Lectura de Archivos Acotada', desc: 'Leer archivos y carpetas (ls, cat, head, tail, grep, stat, find) estrictamente dentro de Rutas Permitidas.' },
        unraid_status: { label: 'Estado Hardware y Array Unraid', desc: 'Consultar temperaturas, salud SMART (-H/-A/-i en /dev/sd*|nvme*|hd*) y estado del array (mdcmd status).' }
      }
    }
  };

  let currentLang = 'en';
  let state = {
    config: null,
    presets_catalog: {},
    ssh_status: {},
    client_ip: '',
    server_host: 'UNRAID_IP',
    now: 0
  };
  let elevTimer = null;
  let logTimer = null;

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function applyStaticI18n() {
    document.querySelectorAll('[data-i18n]').forEach(el => {
      const key = el.dataset.i18n;
      el.textContent = t(key);
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach(el => {
      el.placeholder = t(el.dataset.i18nPlaceholder);
    });
    const langSel = document.getElementById('sag-lang-select');
    if (langSel) langSel.value = currentLang;
  }

  function toast(msg, isError = false) {
    const el = document.getElementById('sag-toast');
    el.textContent = msg;
    el.className = isError ? 'sag-toast error' : 'sag-toast';
    el.style.display = 'block';
    setTimeout(() => { el.style.display = 'none'; }, 4500);
  }

  async function apiGet(action, params = {}) {
    const qs = new URLSearchParams({ action, ...params });
    const res = await fetch(`${API_URL}?${qs.toString()}`, { credentials: 'same-origin' });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || data.message || 'Request failed');
    return data;
  }

  async function apiPost(action, body = {}) {
    const form = new URLSearchParams();
    form.set('csrf_token', CSRF);
    form.set('action', action);
    form.set('payload', JSON.stringify(body));

    const res = await fetch(`${API_URL}?action=${encodeURIComponent(action)}`, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: form.toString()
    });
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || data.message || 'Request failed');
    return data;
  }

  function switchTab(tabName) {
    document.querySelectorAll('.sag-tab').forEach(b => b.classList.toggle('active', b.dataset.tab === tabName));
    document.querySelectorAll('.sag-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${tabName}`));
    if (tabName === 'audit') loadAuditLog();
    if (tabName === 'skills') loadSkills();
  }

  function esc(str) {
    return String(str ?? '').replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
  }

  function renderAll() {
    applyStaticI18n();
    renderHeader();
    renderDashboard();
    renderWizardStatus();
    renderAgents();
    renderPermissions();
  }

  function renderHeader() {
    const cfg = state.config;
    const badge = document.getElementById('sag-global-badge');
    if (cfg.enabled) {
      badge.textContent = t('guard_active');
      badge.className = 'sag-badge sag-badge-ok';
    } else {
      badge.textContent = t('guard_paused');
      badge.className = 'sag-badge sag-badge-danger';
    }

    const elevBadge = document.getElementById('sag-elev-badge');
    const remaining = (cfg.elevated_until || 0) - Math.floor(Date.now() / 1000);
    if (remaining > 0) {
      elevBadge.style.display = 'inline-block';
      elevBadge.className = 'sag-badge sag-badge-warn';
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      elevBadge.textContent = `${t('elevated_badge')} (${mins}m ${secs}s)`;
    } else {
      elevBadge.style.display = 'none';
    }
  }

  function renderWizardStatus() {
    const s = state.ssh_status || {};
    const el = document.getElementById('wiz-ssh-status');
    el.innerHTML = [
      `SSHD: <strong>${s.sshd_running ? t('yes') : t('no')}</strong>`,
      `Password Auth Off: <strong>${s.password_auth_disabled ? t('yes') : t('no')}</strong>`,
      `Keys Synced: <strong>${s.keys_synced ? t('yes') : t('no')}</strong>`
    ].join(' &nbsp;|&nbsp; ');

    document.getElementById('wiz-btn-restore-ssh').style.display = s.has_sshd_backup ? 'inline-block' : 'none';

    const agents = state.config.agents || [];
    const testBox = document.getElementById('wiz-test-commands');
    if (agents.length > 0) {
      const id = agents[0].id;
      testBox.textContent =
        `# ${t('allowed')}:\nssh unraid-${id} "docker ps"\n\n` +
        `# ${t('denied')}:\nssh unraid-${id} "cat /boot/config/shadow"`;
    } else {
      testBox.textContent = t('wiz_test_empty');
    }
  }

  function renderDashboard() {
    const cfg = state.config;
    const ks = document.getElementById('dash-kill-switch');
    ks.checked = !!cfg.enabled;
    document.getElementById('dash-kill-label').textContent = cfg.enabled
      ? t('kill_enabled_lbl')
      : t('kill_paused_lbl');

    const elevStatus = document.getElementById('dash-elev-status');
    const revokeBtn = document.getElementById('dash-btn-revoke-elev');
    const remaining = (cfg.elevated_until || 0) - Math.floor(Date.now() / 1000);
    if (remaining > 0) {
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      elevStatus.textContent = `${t('elev_active')} ${mins}m ${secs}s`;
      revokeBtn.style.display = 'inline-block';
    } else {
      elevStatus.textContent = t('elev_inactive');
      revokeBtn.style.display = 'none';
    }

    const s = state.ssh_status || {};
    const health = document.getElementById('dash-ssh-health');
    health.innerHTML = `
      <div class="sag-health-item">SSHD: <strong>${s.sshd_running ? t('yes') : t('no')}</strong></div>
      <div class="sag-health-item">Password Auth Off: <strong>${s.password_auth_disabled ? t('yes') : t('no')}</strong></div>
      <div class="sag-health-item">Root Key-Only: <strong>${s.permit_root_prohibit_password ? t('yes') : t('no')}</strong></div>
      <div class="sag-health-item">Authorized Keys Synced: <strong>${s.keys_synced ? t('yes') : t('no')}</strong></div>
    `;

    document.getElementById('dash-btn-restore-ssh').style.display = s.has_sshd_backup ? 'inline-block' : 'none';
    document.getElementById('dash-timeout').value = cfg.command_timeout || 30;
  }

  function renderAgents() {
    const tbody = document.querySelector('#agents-table tbody');
    const agents = state.config.agents || [];
    if (agents.length === 0) {
      tbody.innerHTML = `<tr><td colspan="6">${esc(t('no_agents'))}</td></tr>`;
    } else {
      tbody.innerHTML = agents.map(a => `
        <tr>
          <td><span class="sag-badge ${a.enabled ? 'sag-badge-ok' : 'sag-badge-neutral'}">${a.enabled ? t('active') : t('paused')}</span></td>
          <td><strong>${esc(a.id)}</strong><br><small>${esc(a.name)}</small></td>
          <td><code>${esc(a.profile)}</code></td>
          <td><code>${esc(a.from_ip || 'Any IP')}</code></td>
          <td>${esc(a.notes || '')}</td>
          <td>
            <div class="sag-btn-group">
              <button class="sag-btn sag-btn-sm" data-act="toggle-agent" data-id="${esc(a.id)}" data-next="${!a.enabled}">${a.enabled ? t('pause') : t('enable')}</button>
              <button class="sag-btn sag-btn-sm" data-act="edit-agent" data-id="${esc(a.id)}">${t('edit')}</button>
              <button class="sag-btn sag-btn-sm" data-act="copy-snippet" data-id="${esc(a.id)}">${t('copy_snippet')}</button>
              <button class="sag-btn sag-btn-sm sag-btn-danger" data-act="del-agent" data-id="${esc(a.id)}">${t('del')}</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    const simSel = document.getElementById('sim-agent');
    simSel.innerHTML = agents.length
      ? agents.map(a => `<option value="${esc(a.id)}">${esc(a.id)} (${esc(a.profile)})</option>`).join('')
      : `<option value="">${esc(t('add_agent_first'))}</option>`;

    const logAgentSel = document.getElementById('log-filter-agent');
    const prevVal = logAgentSel.value;
    logAgentSel.innerHTML = `<option value="">${esc(t('all_agents'))}</option>` +
      agents.map(a => `<option value="${esc(a.id)}">${esc(a.id)}</option>`).join('');
    logAgentSel.value = prevVal;
  }

  function renderPermissions() {
    const cfg = state.config;
    const cat = state.presets_catalog || {};
    const list = document.getElementById('presets-list');
    const trPresets = (I18N[currentLang] && I18N[currentLang].preset_labels) || {};

    list.innerHTML = Object.entries(cat).map(([key, info]) => {
      const checked = cfg.presets && cfg.presets[key] ? 'checked' : '';
      const lbl = (trPresets[key] && trPresets[key].label) || info.label;
      const desc = (trPresets[key] && trPresets[key].desc) || info.description;
      return `
        <div class="sag-preset-item">
          <label class="sag-checkbox-inline">
            <input type="checkbox" class="sag-preset-cb" data-preset="${esc(key)}" ${checked}>
            <strong>${esc(lbl)}</strong>
            ${info.elevated ? `<span class="sag-badge sag-badge-warn">${esc(t('elevated_tag'))}</span>` : ''}
          </label>
          <div style="font-size:12px;opacity:0.85;margin-top:3px;">${esc(desc)}</div>
          <div class="sag-preset-cmds">${esc(t('commands_lbl'))} ${info.commands.map(c => `<code>${esc(c)}</code>`).join(', ')}</div>
        </div>
      `;
    }).join('');

    document.getElementById('paths-allowed').value = (cfg.allowed_paths || []).join('\n');
    document.getElementById('paths-denied').value = (cfg.denied_paths || []).join('\n');

    const rulesBody = document.querySelector('#rules-table tbody');
    const rules = cfg.custom_rules || [];
    if (rules.length === 0) {
      rulesBody.innerHTML = `<tr><td colspan="6">${esc(t('no_rules'))}</td></tr>`;
    } else {
      rulesBody.innerHTML = rules.map(r => `
        <tr>
          <td><input type="checkbox" data-act="toggle-rule" data-id="${esc(r.id)}" ${r.enabled ? 'checked' : ''}></td>
          <td><strong>${esc(r.name)}</strong><br><small>${esc(r.description || '')}</small></td>
          <td><code>${esc(r.match_type)}</code></td>
          <td><code>${esc(r.pattern)}</code></td>
          <td>${r.require_elevation ? '<span class="sag-badge sag-badge-warn">TTL</span> ' : ''}${r.check_paths ? '<span class="sag-badge sag-badge-neutral">Paths</span>' : ''}</td>
          <td>
            <div class="sag-btn-group">
              <button class="sag-btn sag-btn-sm" data-act="edit-rule" data-id="${esc(r.id)}">${t('edit')}</button>
              <button class="sag-btn sag-btn-sm sag-btn-danger" data-act="del-rule" data-id="${esc(r.id)}">${t('del')}</button>
            </div>
          </td>
        </tr>
      `).join('');
    }
  }

  async function loadAuditLog() {
    try {
      const status = document.getElementById('log-filter-status').value;
      const agent = document.getElementById('log-filter-agent').value;
      const search = document.getElementById('log-filter-search').value;
      const data = await apiGet('audit_log', { status, agent, search });
      const tbody = document.querySelector('#audit-table tbody');
      if (!data.logs.length) {
        tbody.innerHTML = `<tr><td colspan="7">${esc(t('no_logs'))}</td></tr>`;
        return;
      }
      tbody.innerHTML = data.logs.map(row => `
        <tr>
          <td><small>${esc(row.ts)}</small></td>
          <td><span class="sag-badge ${row.allowed ? 'sag-badge-ok' : 'sag-badge-danger'}">${row.allowed ? t('allowed') : t('denied')}</span></td>
          <td><code>${esc(row.agent)}</code></td>
          <td><code>${esc(row.ip)}</code></td>
          <td><code>${esc(row.cmd)}</code></td>
          <td><small><strong>${esc(row.rule)}</strong>: ${esc(row.reason)}</small></td>
          <td>${!row.allowed && row.cmd ? `<button class="sag-btn sag-btn-sm" data-act="allow-log" data-cmd="${esc(row.cmd)}">${t('allow_exact')}</button>` : ''}</td>
        </tr>
      `).join('');
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function loadState() {
    try {
      const data = await apiGet('state');
      state = data;
      const cfgLang = state.config && state.config.language;
      if (cfgLang && cfgLang !== 'auto' && I18N[cfgLang]) {
        currentLang = cfgLang;
      } else if (state.unraid_language && I18N[state.unraid_language]) {
        currentLang = state.unraid_language;
      } else if (navigator.language && navigator.language.toLowerCase().startsWith('es')) {
        currentLang = 'es';
      }
      renderAll();
      if (!elevTimer) {
        elevTimer = setInterval(() => {
          if (state.config) {
            renderHeader();
            renderDashboard();
          }
        }, 1000);
      }
    } catch (err) {
      toast('Failed to load plugin state: ' + err.message, true);
    }
  }

  function openAgentModal(agent = null) {
    document.getElementById('modal-agent-title').textContent = agent ? `${t('modal_edit_agent')}: ${agent.id}` : t('modal_add_agent');
    document.getElementById('agent-edit-mode').value = agent ? 'edit' : 'new';
    const idInput = document.getElementById('agent-id');
    idInput.value = agent ? agent.id : '';
    idInput.readOnly = !!agent;
    document.getElementById('agent-name').value = agent ? agent.name : '';
    document.getElementById('agent-profile').value = agent ? agent.profile : 'readonly';
    document.getElementById('agent-from-ip').value = agent ? (agent.from_ip || '') : (state.client_ip || '');
    document.getElementById('agent-enabled').checked = agent ? !!agent.enabled : true;
    document.getElementById('agent-pubkey').value = agent ? agent.pubkey : '';
    document.getElementById('agent-notes').value = agent ? (agent.notes || '') : '';
    document.getElementById('generated-privkey-box').style.display = 'none';
    document.getElementById('modal-agent').style.display = 'flex';
  }

  function openRuleModal(rule = null) {
    document.getElementById('modal-rule-title').textContent = rule ? t('modal_edit_rule') : t('modal_add_rule');
    document.getElementById('rule-id').value = rule ? rule.id : '';
    document.getElementById('rule-name').value = rule ? rule.name : '';
    document.getElementById('rule-match-type').value = rule ? rule.match_type : 'prefix';
    document.getElementById('rule-pattern').value = rule ? rule.pattern : '';
    document.getElementById('rule-description').value = rule ? (rule.description || '') : '';
    document.getElementById('rule-enabled').checked = rule ? !!rule.enabled : true;
    document.getElementById('rule-req-elev').checked = rule ? !!rule.require_elevation : false;
    document.getElementById('rule-check-paths').checked = rule ? !!rule.check_paths : true;
    document.getElementById('modal-rule').style.display = 'flex';
  }

  // Language switcher
  document.getElementById('sag-lang-select').addEventListener('change', async e => {
    const lang = e.target.value;
    currentLang = I18N[lang] ? lang : 'en';
    renderAll();
    try {
      const data = await apiPost('set_language', { language: currentLang });
      state.config = data.config;
    } catch (err) { toast(err.message, true); }
  });

  // Event Wiring
  document.querySelectorAll('.sag-tab').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll('[data-goto-tab]').forEach(btn => {
    btn.addEventListener('click', () => switchTab(btn.dataset.gotoTab));
  });
  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      document.getElementById(btn.dataset.closeModal).style.display = 'none';
    });
  });

  document.getElementById('dash-kill-switch').addEventListener('change', async e => {
    try {
      const data = await apiPost('toggle_global', { enabled: e.target.checked });
      state.config = data.config;
      renderAll();
      toast(e.target.checked ? t('guard_active') : t('guard_paused'));
    } catch (err) { toast(err.message, true); }
  });

  document.querySelectorAll('[data-elevate]').forEach(btn => {
    btn.addEventListener('click', async () => {
      try {
        const data = await apiPost('set_elevation', { minutes: Number(btn.dataset.elevate) });
        state.config = data.config;
        renderAll();
        toast(`${t('elevated_badge')}: ${btn.dataset.elevate} min`);
      } catch (err) { toast(err.message, true); }
    });
  });

  document.getElementById('dash-btn-revoke-elev').addEventListener('click', async () => {
    try {
      const data = await apiPost('clear_elevation');
      state.config = data.config;
      renderAll();
      toast(t('elev_inactive'));
    } catch (err) { toast(err.message, true); }
  });

  async function doHarden() {
    if (!confirm(t('confirm_harden'))) return;
    try {
      const data = await apiPost('harden_ssh');
      state.ssh_status = data.ssh_status;
      renderAll();
      toast(data.message || 'SSHD hardened.');
    } catch (err) { toast(err.message, true); }
  }
  document.getElementById('dash-btn-harden').addEventListener('click', doHarden);
  document.getElementById('wiz-btn-harden').addEventListener('click', doHarden);

  async function doRestoreSsh() {
    if (!confirm(t('confirm_restore_ssh'))) return;
    try {
      const data = await apiPost('restore_ssh_backup');
      state.ssh_status = data.ssh_status;
      renderAll();
      toast(data.message || 'SSHD backup restored.');
    } catch (err) { toast(err.message, true); }
  }
  document.getElementById('dash-btn-restore-ssh').addEventListener('click', doRestoreSsh);
  document.getElementById('wiz-btn-restore-ssh').addEventListener('click', doRestoreSsh);

  document.getElementById('dash-btn-sync').addEventListener('click', async () => {
    try {
      const data = await apiPost('sync_keys');
      state.ssh_status = data.ssh_status;
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('dash-btn-save-settings').addEventListener('click', async () => {
    try {
      const command_timeout = Number(document.getElementById('dash-timeout').value);
      const data = await apiPost('save_settings', { command_timeout });
      state.config = data.config;
      renderAll();
      toast(`Timeout: ${data.config.command_timeout}s`);
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('dash-btn-export').addEventListener('click', async () => {
    try {
      const data = await apiGet('export_config');
      const blob = new Blob([JSON.stringify(data.config, null, 2) + '\n'], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'ssh-agent-guard-config.json';
      a.click();
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('dash-file-import').addEventListener('change', async e => {
    const file = e.target.files[0];
    e.target.value = '';
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = JSON.parse(text);
      if (!confirm(t('confirm_import'))) return;
      const data = await apiPost('import_config', { config: parsed });
      state.config = data.config;
      state.ssh_status = data.ssh_status;
      if (state.config.language && I18N[state.config.language]) currentLang = state.config.language;
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('wiz-btn-check-logs').addEventListener('click', async () => {
    const box = document.getElementById('wiz-recent-logs');
    try {
      const data = await apiGet('audit_log', { limit: 5 });
      box.style.display = 'block';
      if (!data.logs.length) {
        box.textContent = t('no_logs');
        return;
      }
      box.innerHTML = data.logs.map(r =>
        `<div><span class="sag-badge ${r.allowed ? 'sag-badge-ok' : 'sag-badge-danger'}">${r.allowed ? t('allowed') : t('denied')}</span> <code>${esc(r.agent)}</code>: <code>${esc(r.cmd)}</code> <small>(${esc(r.rule)})</small></div>`
      ).join('');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-add-agent').addEventListener('click', () => openAgentModal(null));
  document.getElementById('wiz-btn-open-agent').addEventListener('click', () => {
    switchTab('agents');
    openAgentModal(null);
  });

  document.getElementById('btn-gen-keypair').addEventListener('click', async () => {
    try {
      const id = document.getElementById('agent-id').value.trim() || 'ssh-agent-guard';
      const data = await apiPost('generate_keypair', { comment: id });
      document.getElementById('agent-pubkey').value = data.public;
      document.getElementById('agent-privkey').value = data.private;
      document.getElementById('generated-privkey-box').style.display = 'block';
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-download-privkey').addEventListener('click', () => {
    const id = document.getElementById('agent-id').value.trim() || 'unraid_agent';
    const priv = document.getElementById('agent-privkey').value;
    const blob = new Blob([priv], { type: 'application/octet-stream' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `id_ed25519_${id}`;
    a.click();
  });

  document.getElementById('btn-copy-privkey').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('agent-privkey').value);
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-save-agent').addEventListener('click', async () => {
    try {
      const payload = {
        id: document.getElementById('agent-id').value.trim(),
        name: document.getElementById('agent-name').value.trim(),
        profile: document.getElementById('agent-profile').value,
        from_ip: document.getElementById('agent-from-ip').value.trim(),
        enabled: document.getElementById('agent-enabled').checked,
        pubkey: document.getElementById('agent-pubkey').value.trim(),
        notes: document.getElementById('agent-notes').value.trim()
      };
      const data = await apiPost('save_agent', payload);
      state.config = data.config;
      document.getElementById('modal-agent').style.display = 'none';
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('agents-table').addEventListener('click', async e => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const id = btn.dataset.id;
    const act = btn.dataset.act;
    try {
      if (act === 'toggle-agent') {
        const data = await apiPost('toggle_agent', { id, enabled: btn.dataset.next === 'true' });
        state.config = data.config;
        renderAll();
      } else if (act === 'edit-agent') {
        const agent = (state.config.agents || []).find(a => a.id === id);
        if (agent) openAgentModal(agent);
      } else if (act === 'del-agent') {
        if (!confirm(`${t('confirm_del_agent')} '${id}'?`)) return;
        const data = await apiPost('delete_agent', { id });
        state.config = data.config;
        renderAll();
        toast('OK');
      } else if (act === 'copy-snippet') {
        const host = state.server_host.split(':')[0];
        const snippet = `Host unraid-${id}\n    HostName ${host}\n    User root\n    IdentityFile ~/.ssh/id_ed25519_${id}\n    IdentitiesOnly yes\n`;
        await navigator.clipboard.writeText(snippet);
        toast('OK');
      }
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-save-presets').addEventListener('click', async () => {
    const presets = {};
    document.querySelectorAll('.sag-preset-cb').forEach(cb => {
      presets[cb.dataset.preset] = cb.checked;
    });
    try {
      const data = await apiPost('save_presets', { presets });
      state.config = data.config;
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-save-paths').addEventListener('click', async () => {
    const allowed_paths = document.getElementById('paths-allowed').value.split('\n').map(s => s.trim()).filter(Boolean);
    const denied_paths = document.getElementById('paths-denied').value.split('\n').map(s => s.trim()).filter(Boolean);
    try {
      const data = await apiPost('save_paths', { allowed_paths, denied_paths });
      state.config = data.config;
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-add-rule').addEventListener('click', () => openRuleModal(null));
  document.getElementById('btn-save-rule').addEventListener('click', async () => {
    try {
      const payload = {
        id: document.getElementById('rule-id').value.trim(),
        name: document.getElementById('rule-name').value.trim(),
        match_type: document.getElementById('rule-match-type').value,
        pattern: document.getElementById('rule-pattern').value.trim(),
        description: document.getElementById('rule-description').value.trim(),
        enabled: document.getElementById('rule-enabled').checked,
        require_elevation: document.getElementById('rule-req-elev').checked,
        check_paths: document.getElementById('rule-check-paths').checked
      };
      const data = await apiPost('save_rule', payload);
      state.config = data.config;
      document.getElementById('modal-rule').style.display = 'none';
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('rules-table').addEventListener('click', async e => {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const id = el.dataset.id;
    const act = el.dataset.act;
    try {
      if (act === 'toggle-rule') {
        const data = await apiPost('toggle_rule', { id, enabled: el.checked });
        state.config = data.config;
      } else if (act === 'edit-rule') {
        const r = (state.config.custom_rules || []).find(x => x.id === id);
        if (r) openRuleModal(r);
      } else if (act === 'del-rule') {
        if (!confirm(t('confirm_del_rule'))) return;
        const data = await apiPost('delete_rule', { id });
        state.config = data.config;
        renderAll();
        toast('OK');
      }
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-run-sim').addEventListener('click', async () => {
    const agent_id = document.getElementById('sim-agent').value;
    const command = document.getElementById('sim-command').value;
    const box = document.getElementById('sim-result');
    try {
      const data = await apiPost('simulate', { agent_id, command });
      const r = data.result;
      box.style.display = 'block';
      box.style.borderColor = r.allowed ? '#1f7a3e' : '#b3261e';
      box.innerHTML = `<strong>${r.allowed ? t('allowed') : t('denied')}</strong> (${esc(r.rule)}) — ${esc(r.reason)}`;
    } catch (err) { toast(err.message, true); }
  });

  function xmlEsc(str) {
    return String(str ?? '')
      .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function colLetter(idx) {
    let s = '';
    let n = idx + 1;
    while (n > 0) {
      const r = (n - 1) % 26;
      s = String.fromCharCode(65 + r) + s;
      n = Math.floor((n - 1) / 26);
    }
    return s;
  }

  const CRC_TABLE = (() => {
    const tbl = new Uint32Array(256);
    for (let i = 0; i < 256; i++) {
      let c = i;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      tbl[i] = c >>> 0;
    }
    return tbl;
  })();

  function crc32(bytes) {
    let c = 0xFFFFFFFF;
    for (let i = 0; i < bytes.length; i++) {
      c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
    }
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function buildXlsxBlob(rows) {
    const enc = new TextEncoder();
    const rowXml = rows.map((cols, rIdx) => {
      const cells = cols.map((val, cIdx) =>
        `<c r="${colLetter(cIdx)}${rIdx + 1}" t="inlineStr"><is><t xml:space="preserve">${xmlEsc(val)}</t></is></c>`
      ).join('');
      return `<row r="${rIdx + 1}">${cells}</row>`;
    }).join('');

    const sheetXml =
      '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
      '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
      '<cols>' +
      '<col min="1" max="1" width="24" customWidth="1"/>' +
      '<col min="2" max="2" width="12" customWidth="1"/>' +
      '<col min="3" max="3" width="16" customWidth="1"/>' +
      '<col min="4" max="4" width="16" customWidth="1"/>' +
      '<col min="5" max="5" width="44" customWidth="1"/>' +
      '<col min="6" max="6" width="26" customWidth="1"/>' +
      '<col min="7" max="7" width="48" customWidth="1"/>' +
      '</cols>' +
      `<sheetData>${rowXml}</sheetData>` +
      '</worksheet>';

    const files = [
      {
        name: '[Content_Types].xml',
        data: enc.encode(
          '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
          '<Default Extension="xml" ContentType="application/xml"/>' +
          '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
          '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
          '</Types>'
        )
      },
      {
        name: '_rels/.rels',
        data: enc.encode(
          '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
          '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
          '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
          '</Relationships>'
        )
      },
      {
        name: 'xl/workbook.xml',
        data: enc.encode(
          '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
          '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
          '<sheets><sheet name="Audit Log" sheetId="1" r:id="rId1"/></sheets>' +
          '</workbook>'
        )
      },
      {
        name: 'xl/_rels/workbook.xml.rels',
        data: enc.encode(
          '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
          '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
          '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
          '</Relationships>'
        )
      },
      {
        name: 'xl/worksheets/sheet1.xml',
        data: enc.encode(sheetXml)
      }
    ];

    const localParts = [];
    const centralParts = [];
    let offset = 0;

    for (const f of files) {
      const nameBytes = enc.encode(f.name);
      const crc = crc32(f.data);
      const size = f.data.length;

      const lfh = new Uint8Array(30 + nameBytes.length);
      const lv = new DataView(lfh.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(8, 0, true);
      lv.setUint16(10, 0, true);
      lv.setUint16(12, 0, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, size, true);
      lv.setUint32(22, size, true);
      lv.setUint16(26, nameBytes.length, true);
      lv.setUint16(28, 0, true);
      lfh.set(nameBytes, 30);

      const cdfh = new Uint8Array(46 + nameBytes.length);
      const cv = new DataView(cdfh.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true);
      cv.setUint16(14, 0, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, size, true);
      cv.setUint32(24, size, true);
      cv.setUint16(28, nameBytes.length, true);
      cv.setUint16(30, 0, true);
      cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true);
      cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      cdfh.set(nameBytes, 46);

      localParts.push(lfh, f.data);
      centralParts.push(cdfh);
      offset += lfh.length + size;
    }

    const centralSize = centralParts.reduce((a, b) => a + b.length, 0);
    const eocd = new Uint8Array(22);
    const ev = new DataView(eocd.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(4, 0, true);
    ev.setUint16(6, 0, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    ev.setUint16(20, 0, true);

    return new Blob([...localParts, ...centralParts, eocd], {
      type: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    });
  }

  document.getElementById('btn-export-excel').addEventListener('click', async () => {
    try {
      const status = document.getElementById('log-filter-status').value;
      const agent = document.getElementById('log-filter-agent').value;
      const search = document.getElementById('log-filter-search').value;
      const data = await apiGet('audit_log', { status, agent, search, limit: 5000 });
      const logs = data.logs || [];
      const rows = [
        [t('th_time'), t('th_result'), t('th_agent'), t('th_ip_short'), t('th_command'), 'Rule', 'Reason']
      ];
      for (const r of logs) {
        rows.push([
          r.ts || '',
          r.allowed ? 'ALLOW' : 'DENY',
          r.agent || '',
          r.ip || '',
          r.cmd || '',
          r.rule || '',
          r.reason || ''
        ]);
      }
      const blob = buildXlsxBlob(rows);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      const day = new Date().toISOString().slice(0, 10);
      a.download = `ssh-agent-guard-audit-${day}.xlsx`;
      a.click();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-refresh-log').addEventListener('click', loadAuditLog);
  document.getElementById('log-filter-status').addEventListener('change', loadAuditLog);
  document.getElementById('log-filter-agent').addEventListener('change', loadAuditLog);
  document.getElementById('log-filter-search').addEventListener('input', loadAuditLog);
  document.getElementById('log-auto-refresh').addEventListener('change', e => {
    if (logTimer) { clearInterval(logTimer); logTimer = null; }
    if (e.target.checked) logTimer = setInterval(loadAuditLog, 5000);
  });

  document.getElementById('btn-clear-log').addEventListener('click', async () => {
    if (!confirm(t('confirm_clear_log'))) return;
    try {
      await apiPost('clear_audit_log');
      loadAuditLog();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('audit-table').addEventListener('click', async e => {
    const btn = e.target.closest('button[data-act="allow-log"]');
    if (!btn) return;
    const cmd = btn.dataset.cmd;
    if (!confirm(`${t('confirm_allow_log')}\n${cmd}`)) return;
    try {
      const data = await apiPost('allow_from_log', { cmd });
      state.config = data.config;
      renderAll();
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  let bundledSkills = [];

  async function loadSkills() {
    try {
      const data = await apiGet('skills');
      bundledSkills = data.skills || [];
      const box = document.getElementById('skills-list');
      if (!bundledSkills.length) {
        box.innerHTML = '<div class="sag-card">No bundled skills found.</div>';
        return;
      }
      box.innerHTML = bundledSkills.map((sk, idx) => `
        <div class="sag-card">
          <div class="sag-card-head">
            <div>
              <h3 style="margin-bottom:4px;"><code>${esc(sk.name)}</code></h3>
              <p style="margin:0;opacity:0.88;">${esc(sk.description)}</p>
            </div>
            <div class="sag-btn-group">
              <button class="sag-btn sag-btn-sm" data-skill-act="copy" data-idx="${idx}">${esc(t('btn_copy_skill'))}</button>
              <button class="sag-btn sag-btn-sm sag-btn-primary" data-skill-act="download" data-idx="${idx}">${esc(t('btn_download_skill'))}</button>
            </div>
          </div>
          <details>
            <summary style="cursor:pointer;font-weight:600;font-size:13px;">${esc(t('skill_preview'))}</summary>
            <pre class="sag-codeblock" style="margin-top:8px;white-space:pre-wrap;">${esc(sk.content)}</pre>
          </details>
        </div>
      `).join('');
    } catch (err) { toast(err.message, true); }
  }

  document.getElementById('btn-copy-skills-cmd').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('skills-install-cmd').textContent);
      toast('OK');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('skills-list').addEventListener('click', async e => {
    const btn = e.target.closest('button[data-skill-act]');
    if (!btn) return;
    const sk = bundledSkills[Number(btn.dataset.idx)];
    if (!sk) return;
    if (btn.dataset.skillAct === 'copy') {
      try {
        await navigator.clipboard.writeText(sk.content);
        toast('OK');
      } catch (err) { toast(err.message, true); }
    } else if (btn.dataset.skillAct === 'download') {
      const blob = new Blob([sk.content], { type: 'text/markdown;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${sk.id}-SKILL.md`;
      a.click();
    }
  });

  loadState();
})();
