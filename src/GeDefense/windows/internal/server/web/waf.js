// STATUS: DIAMANT VGT SUPREME
'use strict';

// Dedicated UI page (#waf) for GeDefense Windows V7's Killerdom-backed L7 WAF
// reverse proxy and stateless dry-run inspector.
// Uses safe DOM APIs exclusively (zero innerHTML, zero inline styles).

import {api} from './api.js';
import {byId, formatNumber, formatTime, node, pill, setBusy, setText, toast} from './dom.js';

let bound = false;
let formDirty = false;
let busy = false;
let currentStatus = null;

function setFeedback(text, bad = false) {
  const el = byId('wafFeedback');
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

function actionTone(action) {
  const a = String(action || '').toUpperCase();
  if (a === 'BLOCK' || a === 'RATE_LIMIT') return 'bad';
  if (a === 'DETECT') return 'warn';
  return 'good';
}

function populateForm(status) {
  const enabled = byId('wafEnabled');
  const mode = byId('wafMode');
  const listenAddr = byId('wafListenAddr');
  const upstreamUrl = byId('wafUpstreamUrl');
  const allowedHosts = byId('wafAllowedHosts');
  const blockScore = byId('wafBlockScore');
  const maxBodyBytes = byId('wafMaxBodyBytes');
  const ratePerMin = byId('wafRatePerMin');
  const rateBurst = byId('wafRateBurst');
  const timeoutSec = byId('wafTimeoutSec');
  if (enabled) enabled.checked = Boolean(status.enabled);
  if (mode) mode.value = status.mode === 'detect' ? 'detect' : 'block';
  if (listenAddr) listenAddr.value = status.listenAddr || '127.0.0.1:18080';
  if (upstreamUrl) upstreamUrl.value = status.upstreamUrl || 'http://127.0.0.1:8080';
  if (allowedHosts) allowedHosts.value = Array.isArray(status.allowedUpstreamHosts) ? status.allowedUpstreamHosts.join(', ') : '';
  if (blockScore) blockScore.value = String(status.blockScore || 85);
  if (maxBodyBytes) maxBodyBytes.value = String(status.maxBodyBytes || 1048576);
  if (ratePerMin) ratePerMin.value = String(status.clientRatePerMinute || 240);
  if (rateBurst) rateBurst.value = String(status.clientRateBurst || 60);
  if (timeoutSec) timeoutSec.value = String(status.requestTimeoutSeconds || 15);
}

function renderStatus(status, {forceForm = false} = {}) {
  currentStatus = status || {};
  const badge = byId('wafStateBadge');
  if (badge) {
    if (!currentStatus.enabled) {
      badge.textContent = 'INAKTIV (OPT-IN)';
      badge.className = 'status-pill info';
    } else if (currentStatus.error || !currentStatus.listening) {
      badge.textContent = 'DEGRADED';
      badge.className = 'status-pill bad';
    } else {
      const m = String(currentStatus.mode || 'block').toUpperCase();
      badge.textContent = `AKTIV // ${m}`;
      badge.className = m === 'BLOCK' ? 'status-pill good' : 'status-pill warn';
    }
  }
  setText('wafRequestsTotal', formatNumber(currentStatus.requestsTotal || 0));
  setText('wafBlockedTotal', formatNumber(currentStatus.blockedTotal || 0));
  setText('wafRateLimitedTotal', formatNumber(currentStatus.rateLimitedTotal || 0));
  setText('wafRulesSummary', `${formatNumber(currentStatus.ruleCount || 0)} (${formatNumber(currentStatus.killerdomRuleCount || 0)} KD)`);
  if (currentStatus.error) {
    setFeedback(`Listener-Fehler: ${currentStatus.error}`, true);
  }
  if (forceForm || !formDirty) {
    populateForm(currentStatus);
    if (forceForm) formDirty = false;
  }
}

function renderEvents(items) {
  const host = byId('wafEventList');
  if (!host) return;
  host.replaceChildren();
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) {
    host.append(node('p', 'waf-empty', 'Noch keine WAF-Ereignisse aufgezeichnet.'));
    return;
  }
  for (const ev of list) {
    const row = node('div', 'waf-item');
    const head = node('div', 'waf-item-head');
    const left = node('strong', '', `${ev.method || 'GET'} ${ev.path || '/'}`);
    head.append(left, pill(String(ev.action || 'ALLOW'), actionTone(ev.action)));
    const findingCount = Array.isArray(ev.findings) ? ev.findings.length : 0;
    const meta = node(
      'p',
      'waf-item-meta',
      `${formatTime(ev.timestampUtc)} · ${ev.remoteIp || '—'} · Score ${ev.score || 0} · Confidence ${ev.confidence || 0}% · ${findingCount} Treffer`,
    );
    row.append(head, meta);
    host.append(row);
  }
}

function renderInspectResult(decision) {
  const host = byId('wafInspectResult');
  if (!host) return;
  host.replaceChildren();
  if (!decision) {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  const head = node('div', 'waf-result-head');
  head.append(
    node('strong', '', `${decision.method || 'GET'} ${decision.path || '/'}`),
    pill(String(decision.action || 'ALLOW'), actionTone(decision.action)),
  );
  const summary = node(
    'p',
    'waf-item-meta',
    `Score ${decision.score || 0} · Confidence ${decision.confidence || 0}% · Blockiert: ${decision.blocked ? 'ja' : 'nein'}`,
  );
  host.append(head, summary);

  const findings = Array.isArray(decision.findings) ? decision.findings : [];
  if (findings.length === 0) {
    host.append(node('p', 'waf-empty', 'Keine L7-/Killerdom-Regel ausgelöst.'));
    return;
  }
  const list = node('div', 'waf-finding-list');
  for (const f of findings) {
    const item = node('div', 'waf-item');
    const fHead = node('div', 'waf-item-head');
    fHead.append(
      node('strong', 'mono', `${f.ruleId || 'RULE'} · ${f.category || ''}`),
      pill(String(f.severity || 'INFO'), String(f.severity || '').toUpperCase() === 'CRITICAL' ? 'bad' : 'warn'),
    );
    const meta = node(
      'p',
      'waf-item-meta',
      `${f.summary || ''} (${f.location || '—'}, Score +${f.score || 0}, SHA-256 ${String(f.evidenceSha256 || '').slice(0, 12)})`,
    );
    item.append(fHead, meta);
    list.append(item);
  }
  host.append(list);
}

function readConfigFromForm() {
  const allowedRaw = String(byId('wafAllowedHosts')?.value || '');
  const allowedUpstreamHosts = allowedRaw
    .split(',')
    .map(s => s.trim())
    .filter(Boolean);
  return {
    enabled: Boolean(byId('wafEnabled')?.checked),
    mode: String(byId('wafMode')?.value || 'block'),
    listenAddr: String(byId('wafListenAddr')?.value || '').trim(),
    upstreamUrl: String(byId('wafUpstreamUrl')?.value || '').trim(),
    allowedUpstreamHosts,
    blockScore: Number(byId('wafBlockScore')?.value || 85),
    maxBodyBytes: Number(byId('wafMaxBodyBytes')?.value || 1048576),
    clientRatePerMinute: Number(byId('wafRatePerMin')?.value || 240),
    clientRateBurst: Number(byId('wafRateBurst')?.value || 60),
    requestTimeoutSeconds: Number(byId('wafTimeoutSec')?.value || 15),
  };
}

async function saveConfig() {
  if (busy) return;
  const saveBtn = byId('wafSaveBtn');
  const payload = readConfigFromForm();
  busy = true;
  setBusy(saveBtn, true, 'Speichere …');
  setFeedback('');
  try {
    const updated = await api('/api/v1/waf/config', {method: 'POST', json: payload});
    renderStatus(updated, {forceForm: true});
    const msg = updated.enabled
      ? (updated.listening ? `L7 WAF aktiv auf ${updated.listenAddr} (${String(updated.mode || '').toUpperCase()}).` : 'Konfiguration gespeichert, Listener nicht aktiv.')
      : 'L7 WAF deaktiviert und gespeichert.';
    setFeedback(msg, Boolean(updated.enabled && !updated.listening));
    toast(msg, updated.enabled && !updated.listening ? 'warn' : 'good');
  } catch (error) {
    const msg = error?.message || 'WAF-Konfiguration abgelehnt.';
    setFeedback(msg, true);
    toast(msg, 'bad');
  } finally {
    busy = false;
    setBusy(saveBtn, false);
  }
}

async function runInspect() {
  const btn = byId('wafInspectBtn');
  const uri = String(byId('wafInspectUri')?.value || '/').trim() || '/';
  const method = String(byId('wafInspectMethod')?.value || 'GET');
  const remoteIp = String(byId('wafInspectIp')?.value || '').trim();
  const body = String(byId('wafInspectBody')?.value || '');
  setBusy(btn, true, 'Prüfe …');
  try {
    const decision = await api('/api/v1/waf/inspect', {
      method: 'POST',
      json: {method, uri, remoteIp, body},
    });
    renderInspectResult(decision);
    const events = await api('/api/v1/waf/events?limit=50').catch(() => null);
    if (events) renderEvents(events);
  } catch (error) {
    toast(error?.message || 'Dry-Run-Prüfung fehlgeschlagen.', 'bad');
  } finally {
    setBusy(btn, false);
  }
}

export async function loadWaf({silent = false, forceForm = false} = {}) {
  try {
    const [status, events] = await Promise.all([
      api('/api/v1/waf/status'),
      api('/api/v1/waf/events?limit=50'),
    ]);
    renderStatus(status, {forceForm});
    renderEvents(events);
  } catch (error) {
    if (!silent) {
      setFeedback(error?.message || 'L7 WAF Status nicht verfügbar.', true);
      toast(error?.message || 'L7 WAF Status nicht verfügbar.', 'bad');
    }
  }
}

export function bindWaf() {
  if (bound) return;
  bound = true;
  const dirtyIds = [
    'wafEnabled', 'wafMode', 'wafListenAddr', 'wafUpstreamUrl',
    'wafAllowedHosts', 'wafBlockScore', 'wafMaxBodyBytes',
    'wafRatePerMin', 'wafRateBurst', 'wafTimeoutSec',
  ];
  for (const id of dirtyIds) {
    const el = byId(id);
    if (!el) continue;
    el.addEventListener('input', () => { formDirty = true; });
    el.addEventListener('change', () => { formDirty = true; });
  }
  byId('wafSaveBtn')?.addEventListener('click', () => { void saveConfig(); });
  byId('wafRefresh')?.addEventListener('click', () => { void loadWaf({forceForm: true}); });
  byId('wafInspectBtn')?.addEventListener('click', () => { void runInspect(); });
}
