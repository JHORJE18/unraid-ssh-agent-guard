(() => {
  'use strict';

  const appEl = document.getElementById('sag-app');
  const CSRF = appEl ? appEl.dataset.csrf : '';
  const API_URL = '/plugins/ssh-agent-guard/include/api.php';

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
    // Unraid Dynamix local_prepend.php requires form-urlencoded $_POST['csrf_token']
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
  }

  function esc(str) {
    return String(str ?? '').replace(/[&<>"']/g, m => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
  }

  function renderAll() {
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
      badge.textContent = 'GUARD ACTIVE';
      badge.className = 'sag-badge sag-badge-ok';
    } else {
      badge.textContent = 'PAUSED (KILL SWITCH)';
      badge.className = 'sag-badge sag-badge-danger';
    }

    const elevBadge = document.getElementById('sag-elev-badge');
    const remaining = (cfg.elevated_until || 0) - Math.floor(Date.now() / 1000);
    if (remaining > 0) {
      elevBadge.style.display = 'inline-block';
      elevBadge.className = 'sag-badge sag-badge-warn';
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      elevBadge.textContent = `ELEVATED (${mins}m ${secs}s)`;
    } else {
      elevBadge.style.display = 'none';
    }
  }

  function renderWizardStatus() {
    const s = state.ssh_status || {};
    const el = document.getElementById('wiz-ssh-status');
    el.innerHTML = [
      `SSHD Running: <strong>${s.sshd_running ? 'Yes' : 'No (enable in Settings → Management Access)'}</strong>`,
      `Password Auth Disabled: <strong>${s.password_auth_disabled ? 'Yes' : 'No'}</strong>`,
      `Keys Synced: <strong>${s.keys_synced ? 'Yes' : 'No'}</strong>`
    ].join(' &nbsp;|&nbsp; ');

    const wizRestore = document.getElementById('wiz-btn-restore-ssh');
    wizRestore.style.display = s.has_sshd_backup ? 'inline-block' : 'none';

    const agents = state.config.agents || [];
    const testBox = document.getElementById('wiz-test-commands');
    if (agents.length > 0) {
      const id = agents[0].id;
      testBox.textContent =
        `# Should be ALLOWED:\nssh unraid-${id} "docker ps"\n\n` +
        `# Should be DENIED:\nssh unraid-${id} "cat /boot/config/shadow"`;
    } else {
      testBox.textContent = 'Add an agent in Step 2 to generate test commands.';
    }
  }

  function renderDashboard() {
    const cfg = state.config;
    const ks = document.getElementById('dash-kill-switch');
    ks.checked = !!cfg.enabled;
    document.getElementById('dash-kill-label').textContent = cfg.enabled
      ? 'Enabled (Agents may connect within allowlist)'
      : 'Paused (All agent connections blocked)';

    const elevStatus = document.getElementById('dash-elev-status');
    const revokeBtn = document.getElementById('dash-btn-revoke-elev');
    const remaining = (cfg.elevated_until || 0) - Math.floor(Date.now() / 1000);
    if (remaining > 0) {
      const mins = Math.floor(remaining / 60);
      const secs = remaining % 60;
      elevStatus.textContent = `Active — expires in ${mins}m ${secs}s`;
      revokeBtn.style.display = 'inline-block';
    } else {
      elevStatus.textContent = 'Inactive (Read-Only mode enforced for on-demand agents)';
      revokeBtn.style.display = 'none';
    }

    const s = state.ssh_status || {};
    const health = document.getElementById('dash-ssh-health');
    health.innerHTML = `
      <div class="sag-health-item">SSHD Service: <strong>${s.sshd_running ? 'Running' : 'Stopped'}</strong></div>
      <div class="sag-health-item">Password Login: <strong>${s.password_auth_disabled ? 'Disabled (Secure)' : 'Enabled (Hardening recommended)'}</strong></div>
      <div class="sag-health-item">Root Login: <strong>${s.permit_root_prohibit_password ? 'Key-Only' : 'Unrestricted'}</strong></div>
      <div class="sag-health-item">Authorized Keys Block: <strong>${s.keys_synced ? 'Synced' : 'Not Synced'}</strong></div>
    `;

    document.getElementById('dash-btn-restore-ssh').style.display = s.has_sshd_backup ? 'inline-block' : 'none';
    document.getElementById('dash-timeout').value = cfg.command_timeout || 30;
  }

  function renderAgents() {
    const tbody = document.querySelector('#agents-table tbody');
    const agents = state.config.agents || [];
    if (agents.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6">No agents configured yet. Click "+ Add Agent" or use the Setup Wizard.</td></tr>';
    } else {
      tbody.innerHTML = agents.map(a => `
        <tr>
          <td><span class="sag-badge ${a.enabled ? 'sag-badge-ok' : 'sag-badge-neutral'}">${a.enabled ? 'Active' : 'Paused'}</span></td>
          <td><strong>${esc(a.id)}</strong><br><small>${esc(a.name)}</small></td>
          <td><code>${esc(a.profile)}</code></td>
          <td><code>${esc(a.from_ip || 'Any IP')}</code></td>
          <td>${esc(a.notes || '')}</td>
          <td>
            <div class="sag-btn-group">
              <button class="sag-btn sag-btn-sm" data-act="toggle-agent" data-id="${esc(a.id)}" data-next="${!a.enabled}">${a.enabled ? 'Pause' : 'Enable'}</button>
              <button class="sag-btn sag-btn-sm" data-act="edit-agent" data-id="${esc(a.id)}">Edit</button>
              <button class="sag-btn sag-btn-sm" data-act="copy-snippet" data-id="${esc(a.id)}">Copy ~/.ssh/config</button>
              <button class="sag-btn sag-btn-sm sag-btn-danger" data-act="del-agent" data-id="${esc(a.id)}">Delete</button>
            </div>
          </td>
        </tr>
      `).join('');
    }

    const simSel = document.getElementById('sim-agent');
    simSel.innerHTML = agents.length
      ? agents.map(a => `<option value="${esc(a.id)}">${esc(a.id)} (${esc(a.profile)})</option>`).join('')
      : '<option value="">-- Add an agent first --</option>';

    const logAgentSel = document.getElementById('log-filter-agent');
    const prevVal = logAgentSel.value;
    logAgentSel.innerHTML = '<option value="">All Agents</option>' +
      agents.map(a => `<option value="${esc(a.id)}">${esc(a.id)}</option>`).join('');
    logAgentSel.value = prevVal;
  }

  function renderPermissions() {
    const cfg = state.config;
    const cat = state.presets_catalog || {};
    const list = document.getElementById('presets-list');
    list.innerHTML = Object.entries(cat).map(([key, info]) => {
      const checked = cfg.presets && cfg.presets[key] ? 'checked' : '';
      return `
        <div class="sag-preset-item">
          <label class="sag-checkbox-inline">
            <input type="checkbox" class="sag-preset-cb" data-preset="${esc(key)}" ${checked}>
            <strong>${esc(info.label)}</strong>
            ${info.elevated ? '<span class="sag-badge sag-badge-warn">Elevated</span>' : ''}
          </label>
          <div style="font-size:12px;opacity:0.85;margin-top:3px;">${esc(info.description)}</div>
          <div class="sag-preset-cmds">Commands: ${info.commands.map(c => `<code>${esc(c)}</code>`).join(', ')}</div>
        </div>
      `;
    }).join('');

    document.getElementById('paths-allowed').value = (cfg.allowed_paths || []).join('\n');
    document.getElementById('paths-denied').value = (cfg.denied_paths || []).join('\n');

    const rulesBody = document.querySelector('#rules-table tbody');
    const rules = cfg.custom_rules || [];
    if (rules.length === 0) {
      rulesBody.innerHTML = '<tr><td colspan="6">No custom rules defined.</td></tr>';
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
              <button class="sag-btn sag-btn-sm" data-act="edit-rule" data-id="${esc(r.id)}">Edit</button>
              <button class="sag-btn sag-btn-sm sag-btn-danger" data-act="del-rule" data-id="${esc(r.id)}">Delete</button>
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
        tbody.innerHTML = '<tr><td colspan="7">No audit events recorded yet.</td></tr>';
        return;
      }
      tbody.innerHTML = data.logs.map(row => `
        <tr>
          <td><small>${esc(row.ts)}</small></td>
          <td><span class="sag-badge ${row.allowed ? 'sag-badge-ok' : 'sag-badge-danger'}">${row.allowed ? 'ALLOW' : 'DENY'}</span></td>
          <td><code>${esc(row.agent)}</code></td>
          <td><code>${esc(row.ip)}</code></td>
          <td><code>${esc(row.cmd)}</code></td>
          <td><small><strong>${esc(row.rule)}</strong>: ${esc(row.reason)}</small></td>
          <td>${!row.allowed && row.cmd ? `<button class="sag-btn sag-btn-sm" data-act="allow-log" data-cmd="${esc(row.cmd)}">Allow Exact</button>` : ''}</td>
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
    document.getElementById('modal-agent-title').textContent = agent ? `Edit Agent: ${agent.id}` : 'Add Agent';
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
    document.getElementById('modal-rule-title').textContent = rule ? 'Edit Custom Rule' : 'Add Custom Rule';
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
      toast(e.target.checked ? 'SSH Agent Guard enabled.' : 'Global Kill Switch activated.');
    } catch (err) { toast(err.message, true); }
  });

  document.querySelectorAll('[data-elevate]').forEach(btn => {
    btn.addEventListener('click', async () => {
      try {
        const data = await apiPost('set_elevation', { minutes: Number(btn.dataset.elevate) });
        state.config = data.config;
        renderAll();
        toast(`Temporary elevation granted for ${btn.dataset.elevate} minutes.`);
      } catch (err) { toast(err.message, true); }
    });
  });

  document.getElementById('dash-btn-revoke-elev').addEventListener('click', async () => {
    try {
      const data = await apiPost('clear_elevation');
      state.config = data.config;
      renderAll();
      toast('Temporary elevation revoked.');
    } catch (err) { toast(err.message, true); }
  });

  async function doHarden() {
    if (!confirm('Disable SSH password login and enforce key-only root login in sshd_config?\n\nA backup (sshd_config.bak) will be saved and Unraid WebUI Terminal (>_) always remains available.')) {
      return;
    }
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
    if (!confirm('Restore /boot/config/ssh/sshd_config from sshd_config.bak and restart sshd?')) return;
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
      toast('Authorized keys synced.');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('dash-btn-save-settings').addEventListener('click', async () => {
    try {
      const command_timeout = Number(document.getElementById('dash-timeout').value);
      const data = await apiPost('save_settings', { command_timeout });
      state.config = data.config;
      renderAll();
      toast(`Command timeout set to ${data.config.command_timeout}s.`);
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
      if (!confirm('Overwrite current SSH Agent Guard configuration with imported JSON?')) return;
      const data = await apiPost('import_config', { config: parsed });
      state.config = data.config;
      state.ssh_status = data.ssh_status;
      renderAll();
      toast('Configuration imported and SSH keys synced.');
    } catch (err) { toast('Import failed: ' + err.message, true); }
  });

  document.getElementById('wiz-btn-check-logs').addEventListener('click', async () => {
    const box = document.getElementById('wiz-recent-logs');
    try {
      const data = await apiGet('audit_log', { limit: 5 });
      box.style.display = 'block';
      if (!data.logs.length) {
        box.textContent = 'No audit events recorded yet.';
        return;
      }
      box.innerHTML = data.logs.map(r =>
        `<div><span class="sag-badge ${r.allowed ? 'sag-badge-ok' : 'sag-badge-danger'}">${r.allowed ? 'ALLOW' : 'DENY'}</span> <code>${esc(r.agent)}</code>: <code>${esc(r.cmd)}</code> <small>(${esc(r.rule)})</small></div>`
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
      toast('Keypair generated. Save the private key now!');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-download-privkey').addEventListener('click', () => {
    const id = document.getElementById('agent-id').value.trim() || 'unraid_agent';
    const priv = document.getElementById('agent-privkey').value;
    const blob = new Blob([priv], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `id_ed25519_${id}`;
    a.click();
  });

  document.getElementById('btn-copy-privkey').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('agent-privkey').value);
      toast('Private key copied to clipboard!');
    } catch (err) { toast('Clipboard copy failed: ' + err.message, true); }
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
      toast('Agent saved & SSH keys synced.');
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
        if (!confirm(`Delete agent '${id}'?`)) return;
        const data = await apiPost('delete_agent', { id });
        state.config = data.config;
        renderAll();
        toast('Agent deleted.');
      } else if (act === 'copy-snippet') {
        const host = state.server_host.split(':')[0];
        const snippet = `Host unraid-${id}\n    HostName ${host}\n    User root\n    IdentityFile ~/.ssh/id_ed25519_${id}\n    IdentitiesOnly yes\n`;
        await navigator.clipboard.writeText(snippet);
        toast('Copied ~/.ssh/config snippet to clipboard!');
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
      toast('Presets saved.');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('btn-save-paths').addEventListener('click', async () => {
    const allowed_paths = document.getElementById('paths-allowed').value.split('\n').map(s => s.trim()).filter(Boolean);
    const denied_paths = document.getElementById('paths-denied').value.split('\n').map(s => s.trim()).filter(Boolean);
    try {
      const data = await apiPost('save_paths', { allowed_paths, denied_paths });
      state.config = data.config;
      renderAll();
      toast('Path policies saved.');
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
      toast('Custom rule saved.');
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
        if (!confirm('Delete this rule?')) return;
        const data = await apiPost('delete_rule', { id });
        state.config = data.config;
        renderAll();
        toast('Rule deleted.');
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
      box.innerHTML = `<strong>${r.allowed ? 'ALLOWED' : 'DENIED'}</strong> (rule: <code>${esc(r.rule)}</code>) — ${esc(r.reason)}`;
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
    if (!confirm('Clear all audit log entries?')) return;
    try {
      await apiPost('clear_audit_log');
      loadAuditLog();
      toast('Audit log cleared.');
    } catch (err) { toast(err.message, true); }
  });

  document.getElementById('audit-table').addEventListener('click', async e => {
    const btn = e.target.closest('button[data-act="allow-log"]');
    if (!btn) return;
    const cmd = btn.dataset.cmd;
    if (!confirm(`Add exact allow rule for:\n${cmd}`)) return;
    try {
      const data = await apiPost('allow_from_log', { cmd });
      state.config = data.config;
      renderAll();
      toast('Exact rule added!');
    } catch (err) { toast(err.message, true); }
  });

  loadState();
})();
