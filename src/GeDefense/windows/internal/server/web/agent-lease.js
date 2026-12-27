// STATUS: DIAMANT VGT SUPREME
'use strict';

// Dedicated UI page (#agent-lease) for operator-approved, revocable,
// ML-DSA-87-signed 12h AI agent leases (Antigravity / DeepSeek, Zero-MCP).
// Uses safe DOM APIs exclusively (zero innerHTML, zero inline styles, zero
// plaintext persistence of one-time tokens).

import {api} from './api.js';
import {byId, formatTime, node, pill, setBusy, setText, toast} from './dom.js';
import {downloadAgentsBlueprint} from './setup-wizard.js';

let bound = false;
let currentStatus = null;
let lastGranted = null;
let showToken = false;
let busy = false;

function formatRemaining(seconds) {
  const sec = Math.max(0, Math.floor(Number(seconds || 0)));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m ${String(s).padStart(2, '0')}s`;
  if (m > 0) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}

function downloadJson(filename, doc) {
  const blob = new Blob([JSON.stringify(doc, null, 2)], {type: 'application/json;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  globalThis.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(value, successMsg) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
    } else {
      const ta = document.createElement('textarea');
      ta.value = value;
      ta.setAttribute('readonly', '');
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(successMsg, 'good');
  } catch {
    toast('Kopieren nicht möglich – Text manuell markieren.', 'warn');
  }
}

function setFeedback(text, bad = false) {
  const el = byId('agentLeaseFeedback');
  if (!el) return;
  if (!text) {
    el.hidden = true;
    el.textContent = '';
    el.classList.remove('is-bad');
    return;
  }
  el.textContent = String(text);
  el.classList.toggle('is-bad', Boolean(bad));
  el.hidden = false;
}

function renderGrantedBox() {
  const host = byId('agentLeaseGranted');
  if (!host) return;
  host.replaceChildren();
  if (!lastGranted || !lastGranted.lease) {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  const title = node('strong', 'al-granted-title', `Einmalige Freigabe erstellt (${lastGranted.lease.client})`);
  const hint = node('p', 'al-row-meta', 'Dieser Token wird nur jetzt angezeigt und serverseitig niemals im Klartext gespeichert. Lade die .vgt-agent.json Datei für dein Plugin herunter.');

  const tokenRow = node('div', 'al-token-row');
  const masked = 'vgtal1.••••••••••••••••••••••••••••••••••••••••••••';
  const code = node('code', 'al-token', showToken ? lastGranted.token : masked);
  const toggleBtn = node('button', 'button ghost small', showToken ? 'Verbergen' : 'Anzeigen');
  toggleBtn.type = 'button';
  toggleBtn.addEventListener('click', () => {
    showToken = !showToken;
    renderGrantedBox();
  });
  tokenRow.append(code, toggleBtn);

  const actions = node('div', 'al-actions');
  const dlBtn = node('button', 'button primary small', '.vgt-agent.json herunterladen');
  dlBtn.type = 'button';
  dlBtn.addEventListener('click', () => {
    downloadJson(lastGranted.filename || 'gedefense-agent.vgt-agent.json', lastGranted.document);
    toast('Agent-Lease-Datei heruntergeladen.', 'good');
  });
  const copyBtn = node('button', 'button ghost small', 'Token kopieren');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => {
    void copyText(lastGranted.token, 'Lease-Token kopiert.');
  });
  const dismissBtn = node('button', 'button ghost small', 'Schließen');
  dismissBtn.type = 'button';
  dismissBtn.addEventListener('click', () => {
    lastGranted = null;
    showToken = false;
    renderGrantedBox();
  });
  actions.append(dlBtn, copyBtn, dismissBtn);
  host.append(title, hint, tokenRow, actions);
}

function remainingFor(item) {
  const expMs = Date.parse(String(item?.expires_at || ''));
  if (Number.isFinite(expMs)) return Math.max(0, Math.floor((expMs - Date.now()) / 1000));
  return Math.max(0, Number(item?.remaining_seconds || 0));
}

function renderStatus(status) {
  currentStatus = status || null;
  const leases = Array.isArray(status?.leases) ? status.leases : [];
  const activeCount = leases.length;
  const maxActive = Number(status?.max_active || 0);
  const maxHours = status?.max_ttl_seconds ? Math.round(Number(status.max_ttl_seconds) / 3600) : 12;

  const badge = byId('agentLeaseStateBadge');
  if (badge) {
    badge.textContent = activeCount > 0 ? `${activeCount} AKTIV` : 'KEIN ZUGRIFF (0 AKTIV)';
    badge.className = `status-pill ${activeCount > 0 ? 'warn' : 'good'}`;
  }
  setText('agentLeaseActiveCount', maxActive > 0 ? `${activeCount} / ${maxActive}` : String(activeCount));
  setText('agentLeaseMaxTtl', `${maxHours} h`);
  setText('agentLeaseEndpoint', status?.endpoint || '127.0.0.1:17831');
  setText('agentLeaseSignerAlg', status?.signer_alg || 'ML-DSA-87');
  setText('agentLeasePubHash', status?.signer_pubkey_sha256 ? `Signer-Key SHA-256: ${status.signer_pubkey_sha256}` : 'Signer-Key SHA-256: —');

  const revokeAll = byId('agentLeaseRevokeAll');
  if (revokeAll) revokeAll.disabled = activeCount === 0 || busy;

  const host = byId('agentLeaseList');
  if (!host) return;
  host.replaceChildren();
  if (!leases.length) {
    host.append(node('p', 'al-empty', 'Keine aktive Agentenfreigabe. Antigravity und DeepSeek haben aktuell keinerlei Zugriff auf diese lokale Control Plane.'));
    return;
  }

  leases.forEach((item) => {
    const row = node('div', 'al-row');
    const main = node('div', 'al-row-main');
    const titleRow = node('div', 'al-row-title');
    titleRow.append(
      node('strong', '', `${item.client} · ${item.label || 'Agent'}`),
      pill((item.scopes || []).join(', ') || 'read', 'info'),
    );
    const meta1 = node('span', 'al-row-meta');
    meta1.dataset.leaseExpires = String(item.expires_at || '');
    meta1.textContent = `Ablauf in ${formatRemaining(remainingFor(item))}`;
    const lastUsed = item.last_used_at ? formatTime(item.last_used_at) : 'noch nie';
    const meta2 = node('span', 'al-row-meta', `ID: ${item.id} · Zugriffe: ${Number(item.use_count || 0)} · Zuletzt: ${lastUsed}`);
    main.append(titleRow, meta1, meta2);

    const revokeBtn = node('button', 'button danger small', 'Sofort widerrufen');
    revokeBtn.type = 'button';
    revokeBtn.addEventListener('click', () => {
      void revokeLease(item.id, revokeBtn);
    });
    row.append(main, revokeBtn);
    host.append(row);
  });
}

async function grantLease() {
  if (busy) return;
  const client = byId('agentLeaseClient')?.value || 'antigravity';
  const scopeRaw = byId('agentLeaseScope')?.value || 'read';
  const ttlHours = Number(byId('agentLeaseTTL')?.value || 12);
  const label = String(byId('agentLeaseLabel')?.value || '').trim();
  const reason = String(byId('agentLeaseReason')?.value || '').trim();
  if (reason.length < 8) {
    setFeedback('Bitte eine Begründung mit mindestens 8 Zeichen angeben.', true);
    byId('agentLeaseReason')?.focus();
    return;
  }
  const btn = byId('agentLeaseGrantBtn');
  busy = true;
  if (btn) setBusy(btn, true);
  setFeedback('');
  try {
    const res = await api('/api/v1/agent-lease/grant', {
      method: 'POST',
      json: {
        client,
        label,
        scopes: scopeRaw.split(',').filter(Boolean),
        ttl_hours: ttlHours,
        reason,
      },
    });
    lastGranted = res;
    showToken = false;
    setFeedback(`Freigabe für ${res.lease.client} erstellt (${ttlHours}h, ML-DSA-87 signiert).`);
    toast('Agentenfreigabe erstellt.', 'good');
    renderGrantedBox();
    await loadAgentLease({silent: true});
  } catch (err) {
    const msg = `Freigabe abgelehnt: ${err?.message || err}`;
    setFeedback(msg, true);
    toast(msg, 'bad');
  } finally {
    busy = false;
    if (btn) setBusy(btn, false, 'Freigabe erstellen');
  }
}

async function revokeLease(id, button) {
  if (!id || busy) return;
  busy = true;
  if (button) button.disabled = true;
  try {
    await api(`/api/v1/agent-lease/${encodeURIComponent(id)}/revoke`, {method: 'POST', json: {}});
    if (lastGranted?.lease?.id === id) {
      lastGranted = null;
      showToken = false;
      renderGrantedBox();
    }
    setFeedback('Agentenfreigabe sofort widerrufen.');
    toast('Agentenfreigabe sofort widerrufen.', 'good');
    await loadAgentLease({silent: true});
  } catch (err) {
    const msg = `Widerruf fehlgeschlagen: ${err?.message || err}`;
    setFeedback(msg, true);
    toast(msg, 'bad');
  } finally {
    busy = false;
    if (button) button.disabled = false;
  }
}

async function revokeAllLeases() {
  if (busy) return;
  const btn = byId('agentLeaseRevokeAll');
  busy = true;
  if (btn) setBusy(btn, true);
  try {
    await api('/api/v1/agent-lease/revoke-all', {method: 'POST', json: {}});
    lastGranted = null;
    showToken = false;
    renderGrantedBox();
    setFeedback('Alle Agentenfreigaben wurden sofort widerrufen.');
    toast('Alle Agentenfreigaben widerrufen.', 'good');
    await loadAgentLease({silent: true});
  } catch (err) {
    const msg = `Widerruf fehlgeschlagen: ${err?.message || err}`;
    setFeedback(msg, true);
    toast(msg, 'bad');
  } finally {
    busy = false;
    if (btn) setBusy(btn, false, 'Alle widerrufen');
  }
}

export function bindAgentLease() {
  if (bound) return;
  bound = true;
  byId('agentLeaseGrantBtn')?.addEventListener('click', () => {void grantLease()});
  byId('agentLeaseRevokeAll')?.addEventListener('click', () => {void revokeAllLeases()});
  byId('agentLeaseRefresh')?.addEventListener('click', () => {void loadAgentLease({silent: false})});
  byId('agentLeaseDownloadAgents')?.addEventListener('click', () => {void downloadAgentsBlueprint()});
  renderGrantedBox();
}

export async function loadAgentLease({silent = false} = {}) {
  try {
    const status = await api('/api/v1/agent-lease/status');
    renderStatus(status);
  } catch (err) {
    if (!silent) {
      setFeedback(`Status konnte nicht geladen werden: ${err?.message || err}`, true);
    }
    if (!currentStatus) renderStatus({leases: []});
  }
}

export function tickAgentLeaseCountdowns() {
  const nodes = document.querySelectorAll('[data-lease-expires]');
  if (!nodes.length) return;
  nodes.forEach((el) => {
    const exp = el.dataset.leaseExpires;
    if (!exp) return;
    const ms = Date.parse(exp);
    if (!Number.isFinite(ms)) return;
    const rem = Math.max(0, Math.floor((ms - Date.now()) / 1000));
    el.textContent = `Ablauf in ${formatRemaining(rem)}`;
  });
}
