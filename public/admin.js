// ─── INIT ─────────────────────────────────────────────────────────────────
const initialOrigin = window.location.origin;
if (initialOrigin && initialOrigin.startsWith('http')) {
  document.getElementById('serverUrlInput').value = initialOrigin;
} else {
  document.getElementById('serverUrlInput').value = 'http://localhost:3000';
}

const savedKey = sessionStorage.getItem('agentguard_admin_key');
if (savedKey) {
  document.getElementById('adminKeyInput').value = savedKey;
}

// ─── AUTH ─────────────────────────────────────────────────────────────────
function saveAdminKey(val) {
  if (val !== undefined && val !== null) {
    const trimmed = val.trim();
    if (trimmed) {
      sessionStorage.setItem('agentguard_admin_key', trimmed);
    } else {
      sessionStorage.removeItem('agentguard_admin_key');
    }
  }
}

function clearAdminSession() {
  sessionStorage.removeItem('agentguard_admin_key');
  document.getElementById('adminKeyInput').value = '';
  document.getElementById('modalAdminKey').value = '';
  document.getElementById('authModal').classList.remove('hidden');
}

function handleAuthSubmit(e) {
  e.preventDefault();
  const val = document.getElementById('modalAdminKey').value.trim();
  document.getElementById('adminKeyInput').value = val;
  saveAdminKey(val);
  document.getElementById('authModal').classList.add('hidden');
  fetchData();
}

// ─── TAB SWITCHING ────────────────────────────────────────────────────────
function switchTab(targetTab) {
  const tabs = {
    analytics: { panelId: 'tabAnalytics', btnId: 'tabBtnAnalytics' },
    tenants:   { panelId: 'tabTenants',   btnId: 'tabBtnTenants' },
    keys:      { panelId: 'tabKeys',       btnId: 'tabBtnKeys' },
    circuits:  { panelId: 'tabCircuits',   btnId: 'tabBtnCircuits' },
    webhooks:  { panelId: 'tabWebhooks',   btnId: 'tabBtnWebhooks' },
    audit:     { panelId: 'tabAudit',      btnId: 'tabBtnAudit' }
  };
  Object.keys(tabs).forEach(key => {
    const panel = document.getElementById(tabs[key].panelId);
    const btn   = document.getElementById(tabs[key].btnId);
    if (panel && btn) {
      if (key === targetTab) {
        panel.classList.remove('hidden');
        panel.style.display = 'block';
        btn.classList.add('active');
      } else {
        panel.classList.add('hidden');
        panel.style.display = 'none';
        btn.classList.remove('active');
      }
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  ['analytics', 'tenants', 'keys', 'circuits', 'webhooks', 'audit'].forEach(t => {
    const btnId = 'tabBtn' + t.charAt(0).toUpperCase() + t.slice(1);
    const btn = document.getElementById(btnId);
    if (btn) btn.addEventListener('click', e => { e.preventDefault(); switchTab(t); });
  });
});

// ─── STATE ────────────────────────────────────────────────────────────────
let allTenantsCache = [];
let allKeysCache    = [];
let allAuditCache   = [];
let usageStatsCache = {};

// ─── HELPERS ──────────────────────────────────────────────────────────────
function escapeHtml(val) {
  if (val === null || val === undefined) return '';
  return String(val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}
function getServerUrl() { return document.getElementById('serverUrlInput').value.replace(/\/$/, ''); }
function getAdminKey()  { return document.getElementById('adminKeyInput').value.trim(); }
function authHeaders()  { const k = getAdminKey(); return k ? { Authorization: `Bearer ${k}` } : {}; }
function handleAuth(res) { if (res && res.status === 401) { document.getElementById('authModal').classList.remove('hidden'); return true; } return false; }

// Copy text from element and provide visual feedback
function copyText(elementId, btn) {
  const text = document.getElementById(elementId).innerText;
  navigator.clipboard.writeText(text).then(() => {
    const original = btn.innerText;
    btn.innerText = '✓ Copied!';
    btn.classList.add('copied');
    setTimeout(() => { btn.innerText = original; btn.classList.remove('copied'); }, 2000);
  }).catch(() => {
    alert('Copy failed — please select and copy manually:\n\n' + text);
  });
}

// ─── EXPORT ───────────────────────────────────────────────────────────────
const EXPORT_COLUMNS = {
  usage: ['tool_name', 'count'],
  audit: ['created_at', 'action', 'tenant_id', 'details', 'ip_address'],
};

// A spreadsheet runs text that begins like a formula, so such text gets a leading apostrophe.
function csvCell(val) {
  if (val === null || val === undefined) return '';
  let text = String(val);
  if (typeof val !== 'number' && /^\s*[=+\-@]|^[\t\r\n]/.test(text)) text = "'" + text;
  return /[",\r\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
}

function toCsv(rows, columns) {
  return [columns, ...rows.map(row => columns.map(c => row[c]))]
    .map(cells => cells.map(csvCell).join(',') + '\r\n')
    .join('');
}

function exportTable(table, format) {
  const rows = table === 'audit' ? filteredAuditLogs() : usageStatsCache.calls_by_tool || [];
  const isCsv = format === 'csv';
  // The mark in front makes Excel read the file as UTF-8.
  const content = isCsv ? '\uFEFF' + toCsv(rows, EXPORT_COLUMNS[table]) : JSON.stringify(rows, null, 2);
  const blob = new Blob([content], { type: isCsv ? 'text/csv;charset=utf-8' : 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `agentguard-${table}-${new Date().toISOString().slice(0, 10)}.${isCsv ? 'csv' : 'json'}`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

// ─── FETCH DATA ───────────────────────────────────────────────────────────
async function fetchData() {
  const serverUrl = getServerUrl();
  const headers   = authHeaders();
  const indicator = document.getElementById('syncIndicator');
  const errorAlert = document.getElementById('errorAlert');

  indicator.textContent = '⟳ Syncing…';
  indicator.classList.add('syncing');
  errorAlert.classList.add('hidden');

  try {
    const [usageRes, tenantsRes, keysRes, circuitsRes, webhooksRes, auditRes] = await Promise.all([
      fetch(`${serverUrl}/admin/usage`,      { headers }).catch(() => null),
      fetch(`${serverUrl}/admin/tenants`,    { headers }).catch(() => null),
      fetch(`${serverUrl}/admin/api-keys`,   { headers }).catch(() => null),
      fetch(`${serverUrl}/admin/circuits`,   { headers }).catch(() => null),
      fetch(`${serverUrl}/admin/webhooks`,   { headers }).catch(() => null),
      fetch(`${serverUrl}/admin/audit-logs`, { headers }).catch(() => null),
    ]);

    const responses = [usageRes, tenantsRes, keysRes, circuitsRes, webhooksRes, auditRes];
    if (responses.some(r => r && r.status === 401)) {
      document.getElementById('authModal').classList.remove('hidden');
      indicator.textContent = '● Auth Required';
      indicator.classList.remove('syncing');
      return;
    }

    if (responses.every(r => r === null)) {
      throw new Error('Server unreachable');
    }

    const failedResponses = responses.filter(r => r && !r.ok);
    if (failedResponses.length > 0 && responses.every(r => !r || !r.ok)) {
      const firstErr = failedResponses[0];
      errorAlert.innerText = '⚠ Admin API returned HTTP ' + firstErr.status + (firstErr.statusText ? ' (' + firstErr.statusText + ')' : '') + '.';
      errorAlert.classList.remove('hidden');
      indicator.textContent = '● Error · HTTP ' + firstErr.status;
      indicator.classList.remove('syncing');
      return;
    }

    // ── 1. Usage Analytics ───────────────────────────────────────────────
    if (usageRes && usageRes.ok) {
      const usage = await usageRes.json();
      usageStatsCache = usage;
      const totalCalls = usage.total_calls || (usage.tenants ? usage.tenants.reduce((a, t) => a + t.total_calls, 0) : 0);
      document.getElementById('statTotalCalls').innerText = totalCalls.toLocaleString();
      document.getElementById('statLatency').innerText = usage.avg_response_time_ms ? `${usage.avg_response_time_ms.toFixed(1)}ms` : '< 10ms';

      const toolBarsContainer = document.getElementById('toolBarsContainer');
      if (usage.calls_by_tool && usage.calls_by_tool.length > 0) {
        toolBarsContainer.innerHTML = usage.calls_by_tool.map(t => {
          const percent = Math.round((t.count / (totalCalls || 1)) * 100);
          return `
            <div>
              <div style="display: flex; justify-content: space-between; font-size: 12px; font-family: monospace; margin-bottom: 4px;">
                <span style="font-weight: 700; color: #00ff87;">${escapeHtml(t.tool_name)}</span>
                <span>${Number(t.count).toLocaleString()} calls (${percent}%)</span>
              </div>
              <div style="width: 100%; background: #0a0a0f; border-radius: 9999px; height: 8px; overflow: hidden; border: 1px solid rgba(255,255,255,0.05);">
                <div style="background: linear-gradient(90deg, #00ff87, #06b6d4); height: 100%; width: ${percent}%; border-radius: 9999px;"></div>
              </div>
            </div>
          `;
        }).join('');
      } else {
        toolBarsContainer.innerHTML = '<div style="color: #64748b; font-family: monospace; text-align: center; padding: 16px;">No tool calls recorded this month yet.</div>';
      }
    }

    // ── 2. Tenants ───────────────────────────────────────────────────────
    if (tenantsRes && tenantsRes.ok) {
      const d = await tenantsRes.json();
      allTenantsCache = d.tenants || [];
      document.getElementById('statTenants').innerText = allTenantsCache.length || 1;

      // Populate tenant dropdowns for Keys and Webhooks forms
      const optionsHtml = allTenantsCache.map(t => `<option value="${escapeHtml(t.tenant_id)}">${escapeHtml(t.name)} (${escapeHtml(t.tenant_id)}) — ${escapeHtml(String(t.plan).toUpperCase())}</option>`).join('');
      document.getElementById('selectKeyTenant').innerHTML     = optionsHtml || '<option value="default-tenant">Default Tenant</option>';
      document.getElementById('selectWebhookTenant').innerHTML = optionsHtml || '<option value="default-tenant">Default Tenant</option>';

      // Merge in usage stats per tenant if available
      const tenantUsage = (usageStatsCache.tenants || []).reduce((m, t) => { m[t.tenant_id] = t; return m; }, {});
      renderTenantsTable(allTenantsCache, tenantUsage);
    }

    // ── 3. API Keys ──────────────────────────────────────────────────────
    if (keysRes && keysRes.ok) {
      const d = await keysRes.json();
      allKeysCache = d.api_keys || [];
      renderKeysTable(allKeysCache);
    }

    // ── 4. Circuit Breakers ──────────────────────────────────────────────
    if (circuitsRes && circuitsRes.ok) {
      const d = await circuitsRes.json();
      const circuits = d.circuits || [];
      const openCount     = circuits.filter(c => c.state === 'OPEN').length;
      document.getElementById('statCircuits').innerHTML =
        `${circuits.length}${openCount > 0 ? ` <span style="font-size: 11px; color: #f87171; background: rgba(239,68,68,0.2); padding: 2px 8px; border-radius: 9999px; margin-left: 6px;">${openCount} OPEN</span>` : ''}`;

      const grid = document.getElementById('circuitsGrid');
      if (circuits.length > 0) {
        grid.innerHTML = circuits.map(c => {
          const stateClass = c.state === 'CLOSED' ? 'state-closed' : c.state === 'HALF_OPEN' ? 'state-half-open' : 'state-open';
          const cTenant = c.tenant_id || 'default-tenant';
          const cProject = c.project_id || 'default-project';
          return `
            <div class="circuit-card">
              <div>
                <div class="circuit-header">
                  <span style="font-family: monospace; font-size: 12px; font-weight: 700; color: #ffffff;">${escapeHtml(c.name)}</span>
                  <span class="state-badge ${stateClass}">${escapeHtml(c.state)}</span>
                </div>
                <div style="font-size: 10px; font-family: monospace; color: #64748b; margin-bottom: 8px;">${escapeHtml(cTenant)} / ${escapeHtml(cProject)}</div>
                <div style="font-size: 12px; font-family: monospace; color: #94a3b8; display: flex; flex-direction: column; gap: 4px;">
                  <div style="display: flex; justify-content: space-between;">
                    <span>Failures:</span>
                    <span style="color: ${c.failure_count > 0 ? '#f87171' : '#cbd5e1'}; font-weight: 700;">${Number(c.failure_count)}</span>
                  </div>
                  <div style="display: flex; justify-content: space-between;">
                    <span>Successes:</span>
                    <span style="color: #cbd5e1;">${Number(c.success_count)}</span>
                  </div>
                </div>
              </div>
              ${c.state !== 'CLOSED' ? `
                <button data-action="reset-circuit" data-circuit="${escapeHtml(c.name)}" data-tenant="${escapeHtml(cTenant)}" data-project="${escapeHtml(cProject)}" class="btn-reset">
                  ↺ Reset Circuit
                </button>
              ` : ''}
            </div>
          `;
        }).join('');
      } else {
        grid.innerHTML = '<div style="color: #64748b; font-family: monospace; text-align: center; grid-column: span 3; padding: 24px;">No circuits tracked yet. They appear here once your agents start using the circuit_breaker tool.</div>';
      }
    }

    // ── 5. Webhooks ──────────────────────────────────────────────────────
    if (webhooksRes && webhooksRes.ok) {
      const d = await webhooksRes.json();
      const webhooks = d.webhooks || [];
      const tbody = document.getElementById('webhooksTableBody');
      if (webhooks.length > 0) {
        tbody.innerHTML = webhooks.map(w => `
          <tr>
            <td style="font-weight: 700; color: #c084fc;">${escapeHtml(w.id)}</td>
            <td style="color: #ffffff;">${escapeHtml(w.tenant_id)}</td>
            <td style="color: #cbd5e1; max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtml(w.url)}</td>
            <td>
              <div class="event-badges">
                ${(w.events || []).map(ev => `<span class="event-badge">${escapeHtml(ev)}</span>`).join('')}
              </div>
            </td>
            <td style="text-align: right;">
              <button data-action="delete-webhook" data-id="${escapeHtml(w.id)}" style="padding: 4px 10px; border-radius: 4px; background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.3); font-size: 11px; cursor: pointer; font-family: monospace;">
                Delete
              </button>
            </td>
          </tr>
        `).join('');
      } else {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: #64748b; padding: 24px;">No webhooks configured.</td></tr>';
      }
    }

    // ── 6. Audit Trail ───────────────────────────────────────────────────
    if (auditRes && auditRes.ok) {
      const d = await auditRes.json();
      allAuditCache = d.audit_logs || [];
      filterAuditTable(); // keeps the filter, so the table and its export stay the same
    }

    if (failedResponses.length > 0) {
      errorAlert.innerText = '⚠ Partial sync failure: HTTP ' + failedResponses.map(r => r.status).join(', ');
      errorAlert.classList.remove('hidden');
      indicator.textContent = '● Degraded · ' + new Date().toLocaleTimeString();
    } else {
      indicator.textContent = '● Live · ' + new Date().toLocaleTimeString();
    }
    indicator.classList.remove('syncing');

  } catch (err) {
    errorAlert.innerText = '⚠ Error connecting to server: ' + err.message + ' — Is the server running at ' + getServerUrl() + '?';
    errorAlert.classList.remove('hidden');
    indicator.textContent = '● Disconnected';
    indicator.classList.remove('syncing');
  }
}

// ─── RENDER FUNCTIONS ─────────────────────────────────────────────────────
function renderTenantsTable(list, tenantUsage = {}) {
  const tbody = document.getElementById('tenantsTableBody');
  if (!tbody) return;
  if (list.length > 0) {
    tbody.innerHTML = list.map(t => {
      const usageData = tenantUsage[t.tenant_id] || {};
      const used  = usageData.total_calls || 0;
      const quota = t.monthly_quota || 1000;
      const pct   = Math.min(100, Math.round((used / quota) * 100));
      const barColor = pct >= 90 ? '#f87171' : pct >= 70 ? '#fbbf24' : '#00ff87';
      const nextStatus = t.status === 'active' ? 'suspended' : 'active';

      return `
        <tr>
          <td style="font-weight: 700; color: #06b6d4;">${escapeHtml(t.tenant_id)}</td>
          <td style="color: #ffffff; font-weight: 600;">${escapeHtml(t.name)}</td>
          <td style="color: #94a3b8; font-size: 12px;">${escapeHtml(t.email) || '—'}</td>
          <td>
            <select data-action="change-plan" data-tenant="${escapeHtml(t.tenant_id)}" style="background: #0a0a0f; border: 1px solid #334155; color: #00ff87; padding: 4px 8px; border-radius: 6px; font-family: monospace; font-size: 12px;">
              <option value="free"    ${t.plan === 'free'    ? 'selected' : ''}>FREE</option>
              <option value="starter" ${t.plan === 'starter' ? 'selected' : ''}>STARTER</option>
              <option value="pro"     ${t.plan === 'pro'     ? 'selected' : ''}>PRO</option>
              <option value="team"    ${t.plan === 'team'    ? 'selected' : ''}>TEAM</option>
            </select>
          </td>
          <td>
            <div style="display: flex; align-items: center; gap: 8px;">
              <div class="quota-bar-wrap"><div class="quota-bar" style="width: ${pct}%; background: ${barColor};"></div></div>
              <span style="font-size: 11px; font-family: monospace; color: #94a3b8;">${Number(used).toLocaleString()}/${Number(quota).toLocaleString()}</span>
            </div>
          </td>
          <td>
            <span style="font-size: 11px; padding: 2px 8px; border-radius: 4px; font-weight: 700; ${t.status === 'active' ? 'background: rgba(34,197,94,0.15); color: #4ade80; border: 1px solid rgba(34,197,94,0.3);' : 'background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.3);'}">
              ${escapeHtml(String(t.status).toUpperCase())}
            </span>
          </td>
          <td style="max-width: 160px; overflow: hidden;">
            <span style="font-size: 11px; color: #64748b; display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${escapeHtml(t.notes || '')}">${escapeHtml(t.notes) || '—'}</span>
            <button data-action="open-notes" data-tenant="${escapeHtml(t.tenant_id)}" style="font-size: 10px; color: #06b6d4; background: none; border: none; cursor: pointer; padding: 2px 0; font-family: monospace;">edit</button>
          </td>
          <td style="text-align: right; white-space: nowrap;">
            <button data-action="toggle-status" data-tenant="${escapeHtml(t.tenant_id)}" data-status="${nextStatus}"
              style="padding: 4px 10px; border-radius: 4px; background: ${t.status === 'active' ? 'rgba(239,68,68,0.15)' : 'rgba(34,197,94,0.15)'}; color: ${t.status === 'active' ? '#f87171' : '#4ade80'}; border: 1px solid ${t.status === 'active' ? 'rgba(239,68,68,0.3)' : 'rgba(34,197,94,0.3)'}; font-size: 11px; cursor: pointer; margin-right: 6px; font-family: monospace;">
              ${t.status === 'active' ? 'Suspend' : 'Activate'}
            </button>
            ${t.tenant_id !== 'default-tenant' ? `
              <button data-action="delete-tenant" data-tenant="${escapeHtml(t.tenant_id)}"
                style="padding: 4px 10px; border-radius: 4px; background: rgba(239,68,68,0.1); color: #f87171; border: 1px solid rgba(239,68,68,0.2); font-size: 11px; cursor: pointer; font-family: monospace;">
                Delete
              </button>
            ` : ''}
          </td>
        </tr>
      `;
    }).join('');
  } else {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align: center; color: #64748b; padding: 24px;">No tenants matching filter.</td></tr>';
  }
}

function renderKeysTable(list) {
  const tbody = document.getElementById('apiKeysTableBody');
  if (!tbody) return;
  if (list.length > 0) {
    tbody.innerHTML = list.map(k => {
      const scopeBadge = Array.isArray(k.scopes)
        ? (k.scopes.length > 0
            ? escapeHtml(k.scopes.join(', '))
            : '<span style="color:#f87171;">No access</span>')
        : '<span style="color:#64748b;">All tools</span>';
      const expiresCell = k.expires_at
        ? escapeHtml(k.expires_at.slice(0, 10))
        : '<span style="color:#64748b;">Never</span>';
      return `
      <tr>
        <td style="font-weight: 700; color: #00ff87;">${escapeHtml(k.prefix)}</td>
        <td style="color: #ffffff;">${escapeHtml(k.name)}</td>
        <td>${escapeHtml(k.tenant_id)}</td>
        <td style="color: #cbd5e1; font-size: 11px;">${scopeBadge}</td>
        <td style="color: #cbd5e1;">${expiresCell}</td>
        <td style="color: #64748b;">${escapeHtml(k.created_at ? k.created_at.slice(0, 10) : '')}</td>
        <td style="color: #64748b;">${escapeHtml(k.last_used_at ? k.last_used_at.slice(0, 10) : 'Never')}</td>
        <td style="text-align: right;">
          <button data-action="revoke-key" data-id="${escapeHtml(k.id)}" style="padding: 4px 10px; border-radius: 4px; background: rgba(239,68,68,0.15); color: #f87171; border: 1px solid rgba(239,68,68,0.3); font-size: 11px; cursor: pointer; font-family: monospace;">
            Revoke
          </button>
        </td>
      </tr>
    `;
    }).join('');
  } else {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align: center; color: #64748b; padding: 24px;">No API keys matching filter.</td></tr>';
  }
}

function renderAuditTable(list) {
  const tbody = document.getElementById('auditTableBody');
  if (!tbody) return;
  if (list.length > 0) {
    tbody.innerHTML = list.map(a => `
      <tr>
        <td style="color: #94a3b8; font-size: 11px; white-space: nowrap;">${escapeHtml(a.created_at ? a.created_at.replace('T', ' ').slice(0, 19) : '')}</td>
        <td><span style="background: rgba(6,182,212,0.15); color: #06b6d4; border: 1px solid rgba(6,182,212,0.3); padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 11px;">${escapeHtml(a.action)}</span></td>
        <td style="color: #ffffff;">${escapeHtml(a.tenant_id) || '—'}</td>
        <td style="color: #cbd5e1;">${escapeHtml(a.details) || '—'}</td>
        <td style="color: #64748b; font-size: 11px;">${escapeHtml(a.ip_address) || 'unknown'}</td>
      </tr>
    `).join('');
  } else {
    tbody.innerHTML = '<tr><td colspan="5" style="text-align: center; color: #64748b; padding: 24px;">No audit events recorded yet.</td></tr>';
  }
}

// Delegated UI event listeners (XSS-safe: avoids inline JS string interpolation)
document.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.getAttribute('data-action');
  if (action === 'reset-circuit') {
    handleResetCircuit(
      btn.getAttribute('data-circuit') || '',
      btn.getAttribute('data-tenant') || 'default-tenant',
      btn.getAttribute('data-project') || 'default-project'
    );
  } else if (action === 'delete-webhook') {
    handleDeleteWebhook(btn.getAttribute('data-id') || '');
  } else if (action === 'revoke-key') {
    handleRevokeKey(btn.getAttribute('data-id') || '');
  } else if (action === 'toggle-status') {
    handleToggleTenantStatus(btn.getAttribute('data-tenant') || '', btn.getAttribute('data-status') || 'active');
  } else if (action === 'delete-tenant') {
    const tid = btn.getAttribute('data-tenant') || '';
    const t = allTenantsCache.find(x => x.tenant_id === tid);
    handleDeleteTenant(tid, t ? t.name : tid);
  } else if (action === 'export') {
    exportTable(btn.getAttribute('data-table'), btn.getAttribute('data-format'));
  } else if (action === 'open-notes') {
    const tid = btn.getAttribute('data-tenant') || '';
    const t = allTenantsCache.find(x => x.tenant_id === tid);
    openNotesModal(tid, t ? t.name : tid, t ? (t.notes || '') : '');
  }
});

document.addEventListener('change', (e) => {
  const sel = e.target.closest('select[data-action="change-plan"]');
  if (!sel) return;
  handleUpdateTenantPlan(sel.getAttribute('data-tenant') || '', sel.value);
});

// ─── FILTER FUNCTIONS ─────────────────────────────────────────────────────
function filterTenantsTable() {
  const q = document.getElementById('searchTenantsInput').value.toLowerCase().trim();
  const tenantUsage = (usageStatsCache.tenants || []).reduce((m, t) => { m[t.tenant_id] = t; return m; }, {});
  renderTenantsTable(
    allTenantsCache.filter(t => t.tenant_id.toLowerCase().includes(q) || t.name.toLowerCase().includes(q) || t.plan.toLowerCase().includes(q) || (t.email || '').toLowerCase().includes(q)),
    tenantUsage
  );
}

function filterKeysTable() {
  const q = document.getElementById('searchKeysInput').value.toLowerCase().trim();
  renderKeysTable(allKeysCache.filter(k => k.prefix.toLowerCase().includes(q) || k.name.toLowerCase().includes(q) || k.tenant_id.toLowerCase().includes(q)));
}

function filteredAuditLogs() {
  const q = document.getElementById('searchAuditInput').value.toLowerCase().trim();
  return allAuditCache.filter(a => a.action.toLowerCase().includes(q) || (a.tenant_id && a.tenant_id.toLowerCase().includes(q)) || (a.details && a.details.toLowerCase().includes(q)));
}

function filterAuditTable() {
  renderAuditTable(filteredAuditLogs());
}

// ─── ACTION HANDLERS ──────────────────────────────────────────────────────
async function handleCreateTenant(e) {
  e.preventDefault();
  const tenant_id = document.getElementById('inputTenantId').value.trim();
  const name      = document.getElementById('inputTenantName').value.trim();
  const plan      = document.getElementById('inputTenantPlan').value;
  const email     = document.getElementById('inputTenantEmail').value.trim();
  const notes     = document.getElementById('inputTenantNotes').value.trim();

  try {
    const res = await fetch(`${getServerUrl()}/admin/tenants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({ tenant_id, name, plan, email, notes }),
    });
    if (handleAuth(res)) return;
    if (res.ok) {
      document.getElementById('inputTenantId').value    = '';
      document.getElementById('inputTenantName').value  = '';
      document.getElementById('inputTenantEmail').value = '';
      document.getElementById('inputTenantNotes').value = '';
      fetchData();
    } else {
      const d = await res.json();
      alert('Error: ' + (d.error || 'Unknown error'));
    }
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleUpdateTenantPlan(tenant_id, plan) {
  if (!confirm(`Change plan for '${tenant_id}' to '${plan.toUpperCase()}'?`)) { fetchData(); return; }
  try {
    const res = await fetch(`${getServerUrl()}/admin/tenants/${encodeURIComponent(tenant_id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({ plan }),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
    }
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleToggleTenantStatus(tenant_id, status) {
  try {
    const res = await fetch(`${getServerUrl()}/admin/tenants/${encodeURIComponent(tenant_id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({ status }),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
    }
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleDeleteTenant(tenant_id, name) {
  if (!confirm(`⚠️ PERMANENTLY DELETE tenant '${name}' (${tenant_id})?\n\nThis will also delete all their API keys and webhooks.\n\nThis action cannot be undone.`)) return;
  try {
    const res = await fetch(`${getServerUrl()}/admin/tenants/${encodeURIComponent(tenant_id)}`, {
      method: 'DELETE',
      headers: authHeaders(),
    });
    if (handleAuth(res)) return;
    if (res.ok) {
      fetchData();
    } else {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || 'Delete failed'));
    }
  } catch (err) { alert('Network error: ' + err.message); }
}

// Notes modal
function openNotesModal(tenantId, tenantName, currentNotes) {
  document.getElementById('notesTenantId').value     = tenantId;
  document.getElementById('notesTenantLabel').innerText = `Tenant: ${tenantName} (${tenantId})`;
  document.getElementById('notesTextarea').value     = currentNotes || '';
  document.getElementById('notesModal').classList.remove('hidden');
}
function closeNotesModal() {
  document.getElementById('notesModal').classList.add('hidden');
}
async function handleSaveNotes(e) {
  e.preventDefault();
  const tenant_id = document.getElementById('notesTenantId').value;
  const notes     = document.getElementById('notesTextarea').value.trim();
  try {
    const res = await fetch(`${getServerUrl()}/admin/tenants/${encodeURIComponent(tenant_id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({ notes }),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
      return;
    }
    closeNotesModal();
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleCreateApiKey(e) {
  e.preventDefault();
  const tenant_id = document.getElementById('selectKeyTenant').value;
  const name      = document.getElementById('inputKeyName').value.trim() || 'Production Key';
  const scopesRaw = document.getElementById('inputKeyScopes').value.trim();
  const expRaw    = document.getElementById('inputKeyExpiresDays').value.trim();

  const payload = { tenant_id, name };
  if (scopesRaw) {
    const scopes = scopesRaw.split(',').map(s => s.trim()).filter(Boolean);
    if (scopes.length > 0) payload.scopes = scopes;
  }
  if (expRaw) {
    const days = parseInt(expRaw, 10);
    if (!Number.isFinite(days) || days < 1 || days > 3650) {
      alert('Expires In Days must be an integer between 1 and 3650.');
      return;
    }
    payload.expires_in_days = days;
  }

  try {
    const res = await fetch(`${getServerUrl()}/admin/api-keys`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify(payload),
    });
    if (handleAuth(res)) return;
    if (res.ok) {
      const d = await res.json();
      const rawKey     = d.api_key;
      const bearerFmt  = `Bearer ${rawKey}`;
      document.getElementById('rawKeyDisplay').innerText    = rawKey;
      document.getElementById('bearerTokenDisplay').innerText = bearerFmt;
      document.getElementById('generatedKeyBox').classList.remove('hidden');
      document.getElementById('inputKeyName').value = '';
      document.getElementById('inputKeyScopes').value = '';
      document.getElementById('inputKeyExpiresDays').value = '';
      fetchData();
      document.getElementById('generatedKeyBox').scrollIntoView({ behavior: 'smooth' });
    } else {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || 'Key creation failed'));
    }
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleRevokeKey(id) {
  if (!confirm('Revoke this API key? Any agents using it will immediately lose access.')) return;
  try {
    const res = await fetch(`${getServerUrl()}/admin/api-keys/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: authHeaders(),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
    }
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleResetCircuit(circuitName, tenantId, projectId) {
  try {
    const res = await fetch(`${getServerUrl()}/admin/circuits/${encodeURIComponent(circuitName)}/reset`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({
        tenant_id: tenantId || 'default-tenant',
        project_id: projectId || 'default-project',
      }),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
    }
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleCreateWebhook(e) {
  e.preventDefault();
  const tenant_id = document.getElementById('selectWebhookTenant').value;
  const url       = document.getElementById('inputWebhookUrl').value.trim();
  const events    = [];
  if (document.getElementById('evtCircuit').checked) events.push('circuit.tripped');
  if (document.getElementById('evtAnomaly').checked) events.push('anomaly.detected');
  if (document.getElementById('evtQuota').checked)   events.push('quota.warning');
  if (document.getElementById('evtLoop') && document.getElementById('evtLoop').checked) events.push('loop.detected');
  if (events.length === 0) { alert('Select at least one event to subscribe to.'); return; }

  try {
    const res = await fetch(`${getServerUrl()}/admin/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...authHeaders() },
      body: JSON.stringify({ tenant_id, url, events }),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
      return;
    }
    document.getElementById('inputWebhookUrl').value = '';
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}

async function handleDeleteWebhook(id) {
  if (!confirm('Delete this webhook subscription?')) return;
  try {
    const res = await fetch(`${getServerUrl()}/admin/webhooks/${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: authHeaders(),
    });
    if (handleAuth(res)) return;
    if (!res.ok) {
      const d = await res.json().catch(() => ({}));
      alert('Error: ' + (d.error || res.statusText));
    }
    fetchData();
  } catch (err) { alert('Network error: ' + err.message); }
}


document.addEventListener("DOMContentLoaded", () => {
  const byId = (id) => document.getElementById(id);
  byId("adminKeyInput")?.addEventListener("change", (e) => saveAdminKey(e.target.value));
  byId("syncBtn")?.addEventListener("click", () => fetchData());
  byId("lockBtn")?.addEventListener("click", () => clearAdminSession());
  byId("copyRawKeyBtn")?.addEventListener("click", (e) => copyText("rawKeyDisplay", e.currentTarget));
  byId("copyBearerBtn")?.addEventListener("click", (e) => copyText("bearerTokenDisplay", e.currentTarget));
  byId("createTenantForm")?.addEventListener("submit", (e) => handleCreateTenant(e));
  byId("searchTenantsInput")?.addEventListener("keyup", () => filterTenantsTable());
  byId("createKeyForm")?.addEventListener("submit", (e) => handleCreateApiKey(e));
  byId("searchKeysInput")?.addEventListener("keyup", () => filterKeysTable());
  byId("createWebhookForm")?.addEventListener("submit", (e) => handleCreateWebhook(e));
  byId("searchAuditInput")?.addEventListener("keyup", () => filterAuditTable());
  byId("authForm")?.addEventListener("submit", (e) => handleAuthSubmit(e));
  byId("notesForm")?.addEventListener("submit", (e) => handleSaveNotes(e));
  byId("cancelNotesBtn")?.addEventListener("click", () => closeNotesModal());
});

// ─── BOOT ─────────────────────────────────────────────────────────────────
// Immediate data fetch + auto-refresh every 30 seconds
fetchData();
setInterval(fetchData, 30000);
