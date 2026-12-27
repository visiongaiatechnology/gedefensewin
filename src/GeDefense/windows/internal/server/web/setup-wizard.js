// STATUS: PLATIN
'use strict';
/** First-run setup wizard.
 *
 * The wizard is a thin, honest operator flow over the existing enforcement APIs.
 * It never claims a protection is active from a local checkbox: the completion
 * step is gated by the server's measured Defender/ASR/CFA, policy and integrity
 * posture. Any unavailable or rejected apply remains visible as an error.
 */
import {api, optionalApi} from './api.js';
import {buildAgentStarterPrompt, buildWindowsAgentsMarkdown, sanitizeAgentLines} from './agents-blueprint.js';
import {toast} from './dom.js';
import {LANGUAGES, LANGUAGE_EVENT, LANGUAGE_NAMES, language, setLanguage} from './i18n.js';

const CASES = [
  {
    id: 'personal',
    eyebrow: 'PERSÖNLICHER PC',
    title: 'Sicher surfen, ohne Kontrolle zu verlieren',
    body: 'Für Alltag, Browser, Kommunikation und persönliche Dateien. Empfohlen: vollständiger Defender-Schutz, ASR/CFA im Blockmodus, Firewall, Titan STRICT und Integritätsüberwachung.',
    target: 'EnterpriseBalanced',
    titan: 'STRICT',
    autoQuarantine: true,
    warnings: ['Titan kann unautorisierte ausführbare Dateien in geschützte Quarantäne verschieben.', 'Unbekannte Installer werden nach der Einrichtung möglicherweise zusätzlich geprüft.'],
  },
  {
    id: 'gamer',
    eyebrow: 'GAMING / WORKSTATION',
    title: 'Hoher Schutz, sauber kompatibel mit Launchern & Anti-Cheat',
    body: 'Für Gaming-PCs mit Steam, Epic, Battle.net, GPU-Treibern und Kernel-Anti-Cheat. Empfohlen: EnterpriseBalanced, Defender blockierend, Titan STRICT ohne Auto-Quarantäne.',
    target: 'EnterpriseBalanced',
    titan: 'STRICT',
    autoQuarantine: false,
    warnings: ['Auto-Quarantäne bleibt aus, damit Game-Launcher, Mods und Shader-Caches nicht blockiert werden.', 'Signierte Launcher/Spiele-Ordner bei Bedarf gezielt als Owner-Vertrauen pflegen.'],
  },
  {
    id: 'business',
    eyebrow: 'UNTERNEHMEN / BÜRO',
    title: 'Nachvollziehbar schützen und reagieren',
    body: 'Für Arbeitsplätze mit geschäftlichen Daten und mehreren Schutzschichten. Empfohlen: EnterpriseBalanced, alle ASR-Regeln im Blockmodus, CFA, Firewall, Titan STRICT und lückenlose Evidenz.',
    target: 'EnterpriseBalanced',
    titan: 'STRICT',
    autoQuarantine: true,
    warnings: ['Blockierende ASR-Regeln können alte, unsignierte Fachanwendungen beeinträchtigen.', 'Titan-Quarantäne ist reversibel, ersetzt aber keine Freigabe durch den Betreiber.'],
  },
  {
    id: 'server',
    eyebrow: 'SERVER / HOCHRISIKO',
    title: 'Angriffsfläche reduzieren, Betrieb sichern',
    body: 'Für dauerhaft laufende Systeme ohne lokale Bedienung. Empfohlen: Isolation-Profil mit zusätzlich deaktiviertem USB-Speicher und RDP, Defender vollständig blockierend, Firewall und Titan STRICT.',
    target: 'Isolation',
    titan: 'STRICT',
    autoQuarantine: true,
    warnings: ['USB-Speicher und RDP werden deaktiviert. Nur wählen, wenn das zum Einsatzgebiet passt.', 'Remote-Verwaltung muss vorher über einen freigegebenen Weg eingerichtet sein.'],
  },
  {
    id: 'developer',
    eyebrow: 'ENTWICKLER / BUILD',
    title: 'Härtung ohne die eigene Toolchain zu blockieren',
    body: 'Für lokale Entwicklung und Builds. Empfohlen: EnterpriseBalanced, Defender blockierend, Titan STRICT mit Entwicklungsbaum und expliziten Owner-Prozessketten. Automatische Quarantäne bleibt hier aus.',
    target: 'EnterpriseBalanced',
    titan: 'STRICT',
    autoQuarantine: false,
    warnings: ['Entwicklungsbaum und Toolchain müssen als Owner-Vertrauen eingetragen werden.', 'Automatische Quarantäne ist für Entwickler nicht aktiv, damit Builds nicht zerstört werden.'],
  },
];

const LEVELS = [
  ['OBSERVE', 'Nur beobachten', 'Erkennt und protokolliert, blockiert nicht. Für Analyse und Erstinbetriebnahme, nicht als Dauerzustand.'],
  ['BALANCED', 'Ausgewogen', 'Defender vollständig, ASR/CFA blockierend, Firewall aktiv, Titan STRICT. Empfohlen für Privat und Büro.'],
  ['ISOLATION', 'Isolation', 'Zusätzlich USB-Speicher und RDP aus. Höchste Härtung, aber nur für passende Einsatzgebiete.'],
];

let overlay = null;
let selected = 'personal';
let step = 0;
let busy = false;
let lastVerification = null;
let previousFocus = null;
let languageSyncHandler = null;
let savedOwnerProcessesRaw = '';
let savedDevRootsRaw = '';
let liveHostSnapshot = null;
let agentLeaseStatus = null;
let agentLeaseError = '';
let lastGrantedLease = null;
let showGrantedToken = false;
let leaseCountdownTimer = null;

function downloadJsonFile(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], {type: 'application/json;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function formatRemaining(seconds) {
  const sec = Math.max(0, Number(seconds || 0));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`;
  if (m > 0) return `${m}m ${String(s).padStart(2, '0')}s`;
  return `${s}s`;
}

async function refreshAgentLeaseStatus() {
  try {
    const res = await optionalApi('/api/v1/agent-lease/status', {signal: AbortSignal.timeout(4000)});
    if (res?.ok && res.data) {
      agentLeaseStatus = res.data;
      agentLeaseError = '';
    } else {
      agentLeaseError = res?.message || 'Status nicht verfügbar';
    }
  } catch (err) {
    agentLeaseError = err?.status === 401 ? 'Bitte zuerst mit Operator-Key anmelden, um 12h-Agentenfreigaben zu verwalten.' : String(err?.message || err);
  }
  renderAgentLeaseList();
}

function renderAgentLeaseList() {
  const host = overlay?.querySelector('#setupLeaseList');
  const countBadge = overlay?.querySelector('#setupLeaseActiveBadge');
  if (!host) return;
  host.replaceChildren();
  const leases = Array.isArray(agentLeaseStatus?.leases) ? agentLeaseStatus.leases : [];
  if (countBadge) {
    countBadge.textContent = leases.length ? `${leases.length} AKTIV` : 'KEIN ZUGRIFF (0 AKTIV)';
    countBadge.dataset.active = leases.length ? 'true' : 'false';
  }
  if (agentLeaseError) {
    host.append(el('p', 'setup-lease-muted', agentLeaseError));
    return;
  }
  if (!leases.length) {
    host.append(el('p', 'setup-lease-muted', 'Keine aktive Agentenfreigabe. Antigravity und DeepSeek haben aktuell keinerlei Zugriff.'));
    return;
  }
  leases.forEach(item => {
    const row = el('div', 'setup-lease-row');
    const info = el('div', 'setup-lease-row-info');
    const expiresMs = Date.parse(String(item.expires_at || ''));
    const remSec = Number.isFinite(expiresMs) ? Math.max(0, Math.floor((expiresMs - Date.now()) / 1000)) : Number(item.remaining_seconds || 0);
    info.append(
      el('strong', '', `${item.client} · ${item.label || 'Agent'}`),
      el('span', 'setup-lease-row-meta', `Scope: ${(item.scopes || []).join(', ')} · ML-DSA-87 · Ablauf in ${formatRemaining(remSec)}`)
    );
    const revokeBtn = el('button', 'button ghost setup-lease-revoke', 'Sofort widerrufen');
    revokeBtn.type = 'button';
    revokeBtn.addEventListener('click', async () => {
      revokeBtn.disabled = true;
      try {
        await api(`/api/v1/agent-lease/${encodeURIComponent(item.id)}/revoke`, {method: 'POST', json: {}});
        if (lastGrantedLease?.lease?.id === item.id) lastGrantedLease = null;
        toast('Agentenfreigabe sofort widerrufen.', 'good');
        await refreshAgentLeaseStatus();
        renderGrantedLeaseBox();
      } catch (err) {
        toast(`Widerruf fehlgeschlagen: ${err?.message || err}`, 'warning');
      } finally {
        revokeBtn.disabled = false;
      }
    });
    row.append(info, revokeBtn);
    host.append(row);
  });
}

function renderGrantedLeaseBox() {
  const host = overlay?.querySelector('#setupLeaseGranted');
  if (!host) return;
  host.replaceChildren();
  if (!lastGrantedLease) {
    host.hidden = true;
    return;
  }
  host.hidden = false;
  host.append(
    el('strong', 'setup-lease-granted-title', `Einmalige Freigabe erstellt (${lastGrantedLease.lease.client} · max. 12h)`),
    el('p', 'setup-lease-muted', 'Dieser Token wird nur jetzt angezeigt und serverseitig niemals im Klartext gespeichert. Lade die .vgt-agent.json Datei für dein Plugin herunter.')
  );
  const tokenLine = el('div', 'setup-lease-token-line');
  const tokenBox = el('code', 'setup-lease-token', showGrantedToken ? lastGrantedLease.token : 'vgtal1.••••••••••••••••••••••••••••••••••••••••••••');
  const toggleBtn = el('button', 'button ghost', showGrantedToken ? 'Verbergen' : 'Anzeigen');
  toggleBtn.type = 'button';
  toggleBtn.addEventListener('click', () => {
    showGrantedToken = !showGrantedToken;
    renderGrantedLeaseBox();
  });
  tokenLine.append(tokenBox, toggleBtn);
  const actions = el('div', 'setup-agents-actions');
  const dlBtn = el('button', 'button primary', '.vgt-agent.json herunterladen');
  dlBtn.type = 'button';
  dlBtn.addEventListener('click', () => {
    downloadJsonFile(lastGrantedLease.filename || 'gedefense-agent.vgt-agent.json', lastGrantedLease.document);
    toast('Agent-Lease-Datei heruntergeladen.', 'good');
  });
  const copyBtn = el('button', 'button ghost', 'Token kopieren');
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => {
    void copyWizardText(lastGrantedLease.token, 'Lease-Token kopiert (nur 12h gültig).');
  });
  actions.append(dlBtn, copyBtn);
  host.append(tokenLine, actions);
}

function agentLeaseBox() {
  const box = el('section', 'setup-lease-card');
  const head = el('div', 'setup-agents-head');
  const copy = el('div', 'setup-agents-copy');
  copy.append(
    el('p', 'setup-agents-kicker', 'ZERO-MCP · P2P / LOOPBACK · ML-DSA-87 SIGNIERT'),
    el('h4', 'setup-agents-title', 'KI-Agenten-Freigabe (max. 12 Stunden)'),
    el('p', 'setup-agents-desc', 'Erlaube dem Antigravity- oder DeepSeek-Plugin vorübergehend Zugriff auf diese lokale Control Plane (127.0.0.1:17831). Ohne aktive Freigabe ist jeglicher Zugriff gesperrt; Ablauf erfolgt automatisch nach max. 12 h.')
  );
  const badge = el('span', 'setup-lease-badge', 'KEIN ZUGRIFF (0 AKTIV)');
  badge.id = 'setupLeaseActiveBadge';
  head.append(copy, badge);
  box.append(head);

  const form = el('div', 'setup-lease-form');
  const clientField = el('label', 'setup-lease-field');
  clientField.append(el('span', '', 'Agent / Plugin'));
  const clientSel = document.createElement('select');
  clientSel.id = 'setupLeaseClient';
  [['antigravity', 'Antigravity (extensions/antigravity)'], ['deepseek', 'DeepSeek (extensions/deepseek)']].forEach(([val, lbl]) => {
    const o = document.createElement('option');
    o.value = val;
    o.textContent = lbl;
    clientSel.append(o);
  });
  clientField.append(clientSel);

  const scopeField = el('label', 'setup-lease-field');
  scopeField.append(el('span', '', 'Berechtigung'));
  const scopeSel = document.createElement('select');
  scopeSel.id = 'setupLeaseScope';
  [
    ['read', 'Nur Lesen (Empfohlen)'],
    ['read,operate', 'Lesen + Betrieb (Scan/Reconcile)'],
    ['read,policy', 'Lesen + Policy-Anpassung'],
  ].forEach(([val, lbl]) => {
    const o = document.createElement('option');
    o.value = val;
    o.textContent = lbl;
    scopeSel.append(o);
  });
  scopeField.append(scopeSel);

  const ttlField = el('label', 'setup-lease-field');
  ttlField.append(el('span', '', 'Laufzeit'));
  const ttlSel = document.createElement('select');
  ttlSel.id = 'setupLeaseTTL';
  [['12', '12 Stunden (Maximum)'], ['4', '4 Stunden'], ['1', '1 Stunde']].forEach(([val, lbl]) => {
    const o = document.createElement('option');
    o.value = val;
    o.textContent = lbl;
    ttlSel.append(o);
  });
  ttlField.append(ttlSel);

  const labelField = el('label', 'setup-lease-field');
  labelField.append(el('span', '', 'Bezeichnung (optional)'));
  const labelInput = document.createElement('input');
  labelInput.id = 'setupLeaseLabel';
  labelInput.type = 'text';
  labelInput.maxLength = 64;
  labelInput.placeholder = 'z. B. Workstation Setup';
  labelField.append(labelInput);

  const reasonField = el('label', 'setup-lease-field setup-lease-field-wide');
  reasonField.append(el('span', '', 'Begründung für Evidenz-Protokoll (min. 8 Zeichen)'));
  const reasonInput = document.createElement('input');
  reasonInput.id = 'setupLeaseReason';
  reasonInput.type = 'text';
  reasonInput.maxLength = 256;
  reasonInput.value = 'Befristete Einrichtungshilfe durch Operator freigegeben';
  reasonField.append(reasonInput);

  form.append(clientField, scopeField, ttlField, labelField, reasonField);
  box.append(form);

  const statusLine = el('p', 'setup-agents-status');
  statusLine.id = 'setupLeaseFeedback';
  statusLine.hidden = true;

  const actions = el('div', 'setup-agents-actions');
  const grantBtn = el('button', 'button primary', '12h-Freigabe erstellen');
  grantBtn.type = 'button';
  grantBtn.id = 'setupLeaseGrantBtn';
  grantBtn.addEventListener('click', async () => {
    const reason = reasonInput.value.trim();
    if (reason.length < 8) {
      statusLine.textContent = 'Bitte eine Begründung mit mindestens 8 Zeichen angeben.';
      statusLine.hidden = false;
      return;
    }
    grantBtn.disabled = true;
    statusLine.hidden = true;
    try {
      const scopes = scopeSel.value.split(',');
      const res = await api('/api/v1/agent-lease/grant', {
        method: 'POST',
        json: {
          client: clientSel.value,
          label: labelInput.value.trim(),
          scopes,
          ttl_hours: Number(ttlSel.value),
          reason,
        },
      });
      lastGrantedLease = res;
      showGrantedToken = false;
      statusLine.textContent = `Freigabe für ${res.lease.client} erstellt (${ttlSel.value}h, ML-DSA-87 signiert).`;
      statusLine.hidden = false;
      toast('12h-Agentenfreigabe erstellt.', 'good');
      await refreshAgentLeaseStatus();
      renderGrantedLeaseBox();
    } catch (err) {
      statusLine.textContent = `Freigabe abgelehnt: ${err?.message || err}`;
      statusLine.hidden = false;
      toast(statusLine.textContent, 'warning');
    } finally {
      grantBtn.disabled = false;
    }
  });

  const revokeAllBtn = el('button', 'button ghost', 'Alle widerrufen');
  revokeAllBtn.type = 'button';
  revokeAllBtn.addEventListener('click', async () => {
    revokeAllBtn.disabled = true;
    try {
      await api('/api/v1/agent-lease/revoke-all', {method: 'POST', json: {}});
      lastGrantedLease = null;
      statusLine.textContent = 'Alle Agentenfreigaben wurden sofort widerrufen.';
      statusLine.hidden = false;
      toast(statusLine.textContent, 'good');
      await refreshAgentLeaseStatus();
      renderGrantedLeaseBox();
    } catch (err) {
      statusLine.textContent = `Widerruf fehlgeschlagen: ${err?.message || err}`;
      statusLine.hidden = false;
    } finally {
      revokeAllBtn.disabled = false;
    }
  });

  actions.append(grantBtn, revokeAllBtn);
  box.append(actions, statusLine);

  const grantedHost = el('div', 'setup-lease-granted');
  grantedHost.id = 'setupLeaseGranted';
  grantedHost.hidden = true;
  box.append(grantedHost);

  const listHost = el('div', 'setup-lease-list');
  listHost.id = 'setupLeaseList';
  box.append(listHost);

  queueMicrotask(() => {
    renderGrantedLeaseBox();
    renderAgentLeaseList();
  });
  return box;
}

async function refreshLiveHostSnapshot() {
  try {
    const res = await optionalApi('/api/v1/status', {signal: AbortSignal.timeout(4000)});
    if (res?.ok && res.data) {
      liveHostSnapshot = res.data;
      refreshAgentsPreview();
    }
  } catch {
    // Offline/unauthenticated fallback: AGENTS.md stays clean and standalone.
  }
}

function currentAgentOptions() {
  const item = caseById(selected);
  const ownerRaw = overlay?.querySelector('#setupOwnerProcesses')?.value ?? savedOwnerProcessesRaw;
  const devRaw = overlay?.querySelector('#setupDevRoots')?.value ?? savedDevRootsRaw;
  const protection = liveHostSnapshot?.protection || {};
  const mhx = liveHostSnapshot?.mhx || {};
  return {
    profile: item.id,
    profileLabel: item.eyebrow,
    targetProfile: item.target,
    titanMode: item.titan,
    autoQuarantine: item.autoQuarantine,
    devRoots: sanitizeAgentLines(devRaw),
    ownerProcesses: sanitizeAgentLines(ownerRaw),
    version: liveHostSnapshot?.version || undefined,
    platform: liveHostSnapshot?.platform || undefined,
    posture: {
      protectionMode: mhx.protectionMode,
      protectionHealth: mhx.protectionHealth,
      defender: Boolean(protection.Defender && protection.RealTimeProtection),
      cfa: Boolean(protection.ControlledFolderAccess),
    },
  };
}

function downloadMarkdownFile(filename, content) {
  const blob = new Blob([content], {type: 'text/markdown;charset=utf-8'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyWizardText(text, successMsg, statusNode) {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      document.body.append(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    if (statusNode) {
      statusNode.textContent = successMsg;
      statusNode.hidden = false;
    }
    toast(successMsg, 'good');
  } catch {
    const errMsg = 'Kopieren nicht möglich – Text aus der Vorschau markieren.';
    if (statusNode) {
      statusNode.textContent = errMsg;
      statusNode.hidden = false;
    }
    toast(errMsg, 'warning');
  }
}

function refreshAgentsPreview() {
  const pre = overlay?.querySelector('#setupAgentsPreview');
  if (!pre) return;
  pre.textContent = buildWindowsAgentsMarkdown(currentAgentOptions());
}

function agentsAssistantBox() {
  const box = el('section', 'setup-agents-card');
  const head = el('div', 'setup-agents-head');
  const copy = el('div', 'setup-agents-copy');
  copy.append(
    el('p', 'setup-agents-kicker', 'OFFLINE-BLUEPRINT · KEINE ZENTRALE KI-API'),
    el('h4', 'setup-agents-title', 'Mit lokalem KI-Agenten einrichten (AGENTS.md)'),
    el('p', 'setup-agents-desc', 'Exportiert eine auf dieses Windows-System, deine installierten Programme und Entwickler-Toolchains zugeschnittene AGENTS.md. Dein eigener lokaler Agent (Codex, Antigravity, Claude Code) prüft zuerst read-only und konfiguriert ohne exponierte KI-Schnittstelle.')
  );
  const badge = el('span', 'setup-agents-badge', 'ZERO REMOTE AI API');
  head.append(copy, badge);
  box.append(head);

  const feedback = el('p', 'setup-agents-status');
  feedback.setAttribute('role', 'status');
  feedback.hidden = true;

  const actions = el('div', 'setup-agents-actions');
  const dlBtn = el('button', 'button ghost', 'AGENTS.md herunterladen');
  dlBtn.type = 'button';
  dlBtn.id = 'setupDownloadAgents';
  dlBtn.addEventListener('click', () => {
    const md = buildWindowsAgentsMarkdown(currentAgentOptions());
    downloadMarkdownFile('AGENTS.md', md);
    feedback.textContent = 'AGENTS.md heruntergeladen.';
    feedback.hidden = false;
    toast('AGENTS.md heruntergeladen.', 'good');
  });

  const copyDocBtn = el('button', 'button ghost', 'AGENTS.md kopieren');
  copyDocBtn.type = 'button';
  copyDocBtn.id = 'setupCopyAgents';
  copyDocBtn.addEventListener('click', () => {
    const md = buildWindowsAgentsMarkdown(currentAgentOptions());
    void copyWizardText(md, 'AGENTS.md in Zwischenablage kopiert.', feedback);
  });

  const promptBtn = el('button', 'button primary', 'KI-Startprompt kopieren');
  promptBtn.type = 'button';
  promptBtn.id = 'setupCopyAgentPrompt';
  promptBtn.addEventListener('click', () => {
    const opts = currentAgentOptions();
    const promptText = buildAgentStarterPrompt({profile: opts.profile, profileTitle: opts.profileLabel, version: opts.version});
    void copyWizardText(promptText, 'KI-Startprompt kopiert.', feedback);
  });

  actions.append(dlBtn, copyDocBtn, promptBtn);
  box.append(actions, feedback);

  const details = el('details', 'setup-agents-preview');
  details.append(el('summary', '', 'AGENTS.md-Vorschau für dieses Windows-System anzeigen'));
  const pre = el('pre', 'setup-agents-pre');
  pre.id = 'setupAgentsPreview';
  pre.textContent = buildWindowsAgentsMarkdown(currentAgentOptions());
  details.append(pre);
  box.append(details);
  const wrap = document.createDocumentFragment();
  wrap.append(box, agentLeaseBox());
  return wrap;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function caseById(id) {
  return CASES.find(item => item.id === id) || CASES[0];
}

function showError(message) {
  const host = overlay?.querySelector('#setupError');
  if (!host) return;
  host.textContent = String(message || 'Unbekannter Fehler');
  host.hidden = false;
}

function clearError() {
  const host = overlay?.querySelector('#setupError');
  if (host) {
    host.hidden = true;
    host.textContent = '';
  }
}

function setBusy(value) {
  busy = Boolean(value);
  if (!overlay) return;
  overlay.querySelectorAll('button').forEach(button => {
    if (button.dataset.allowBusy !== 'true') button.disabled = busy;
  });
  const spinner = overlay.querySelector('#setupBusy');
  if (spinner) spinner.hidden = !busy;
}

function progress(value) {
  if (!overlay) return;
  overlay.querySelectorAll('[data-step-dot]').forEach((dot, index) => {
    dot.dataset.state = index < value ? 'done' : index === value ? 'active' : 'pending';
    if (index === value) dot.setAttribute('aria-current', 'step');
    else dot.removeAttribute('aria-current');
  });
  const bar = overlay.querySelector('#setupProgress');
  if (bar) bar.value = value;
}

function header() {
  const head = el('header', 'setup-head');
  const brand = el('div', 'setup-brand');
  const mark = el('span', 'setup-mark');
  mark.setAttribute('aria-hidden', 'true');
  const copy = el('div', 'setup-brand-copy');
  copy.append(el('p', 'setup-eyebrow', 'GEDEFENSE V7 · ERSTEINRICHTUNG'), el('h2', 'setup-title', 'Schutz vollständig aktivieren'));
  copy.append(el('p', 'setup-subtitle', 'Geführte V7-Einrichtung mit optionaler 12h-Agentenfreigabe (Antigravity / DeepSeek, kein MCP, ML-DSA-87 signiert). Jede Freigabe wird serverseitig geprüft.'));
  brand.append(mark, copy);
  const actions = el('div', 'setup-head-actions');
  const langWrap = el('label', 'language-switcher setup-lang-switcher');
  langWrap.setAttribute('for', 'setupLanguageSwitcher');
  const langSelect = document.createElement('select');
  langSelect.id = 'setupLanguageSwitcher';
  langSelect.setAttribute('aria-label', 'Sprache');
  langSelect.setAttribute('title', 'Sprache');
  for (const code of LANGUAGES) {
    const opt = document.createElement('option');
    opt.value = code;
    opt.textContent = LANGUAGE_NAMES[code] || code;
    langSelect.append(opt);
  }
  langSelect.value = language();
  langSelect.addEventListener('change', () => setLanguage(langSelect.value));
  langWrap.append(langSelect);
  const close = el('button', 'setup-close', '×');
  close.type = 'button';
  close.id = 'setupClose';
  close.dataset.allowBusy = 'false';
  close.setAttribute('aria-label', 'Einrichtung später fortsetzen');
  close.addEventListener('click', () => closeWizard());
  actions.append(langWrap, close);
  head.append(brand, actions);
  return head;
}

function progressRail() {
  const rail = el('ol', 'setup-steps');
  rail.setAttribute('aria-label', 'Einrichtungsschritte');
  const labels = ['Einsatzgebiet', 'Empfehlung', 'Aktivierung', 'Verifikation'];
  labels.forEach((label, index) => {
    const item = el('li', 'setup-step');
    const dot = el('span', 'setup-step-dot', String(index + 1));
    dot.dataset.stepDot = String(index);
    const text = el('span', 'setup-step-label', label);
    item.append(dot, text);
    rail.append(item);
  });
  const progress = el('progress', 'setup-progress');
  progress.id = 'setupProgress';
  progress.max = 3;
  progress.value = 0;
  progress.setAttribute('aria-label', 'Fortschritt der Ersteinrichtung');
  const wrap = el('div', 'setup-progress-wrap');
  wrap.append(rail, progress);
  return wrap;
}

function footer() {
  const foot = el('footer', 'setup-foot');
  const error = el('p', 'setup-error');
  error.id = 'setupError';
  error.setAttribute('role', 'alert');
  error.hidden = true;
  const busyIndicator = el('span', 'setup-busy', 'Prüfung läuft …');
  busyIndicator.id = 'setupBusy';
  busyIndicator.hidden = true;
  const back = el('button', 'button ghost setup-back', 'Zurück');
  back.type = 'button';
  back.id = 'setupBack';
  back.addEventListener('click', () => {
    if (busy) return;
    step = Math.max(0, step - 1);
    render();
  });
  const next = el('button', 'button primary setup-next', 'Weiter');
  next.type = 'button';
  next.id = 'setupNext';
  next.dataset.allowBusy = 'false';
  next.addEventListener('click', () => {
    if (busy) return;
    if (step === 0) {
      step = 1;
      render();
    } else if (step === 1) {
      void activate();
    } else if (step === 2) {
      void verify();
    } else {
      void complete();
    }
  });
  foot.append(error, busyIndicator, back, next);
  return foot;
}

function welcomeStep() {
  const fragment = document.createDocumentFragment();
  const intro = el('section', 'setup-intro');
  intro.append(
    el('p', 'setup-kicker', 'SCHRITT 1 · EINSATZGEBIET'),
    el('h3', 'setup-section-title', 'Wofür wird dieser PC geschützt?'),
    el('p', 'setup-copy', 'Die Auswahl bestimmt, welche Schutzstufe empfohlen wird. Sie ist keine Kosmetik: sie steuert die tatsächlich angewendete GeDefense-Härtung und die Titan-Richtlinie.')
  );
  const grid = el('div', 'setup-case-grid');
  CASES.forEach(item => {
    const card = el('button', 'setup-case');
    card.type = 'button';
    card.dataset.caseId = item.id;
    card.setAttribute('aria-pressed', item.id === selected ? 'true' : 'false');
    card.append(
      el('span', 'setup-case-eyebrow', item.eyebrow),
      el('strong', 'setup-case-title', item.title),
      el('span', 'setup-case-copy', item.body)
    );
    card.addEventListener('click', () => {
      selected = item.id;
      grid.querySelectorAll('.setup-case').forEach(other => other.setAttribute('aria-pressed', other.dataset.caseId === selected ? 'true' : 'false'));
      refreshAgentsPreview();
    });
    grid.append(card);
  });
  intro.append(grid, agentsAssistantBox());
  fragment.append(intro);
  return fragment;
}

function recommendationStep() {
  const item = caseById(selected);
  const fragment = document.createDocumentFragment();
  const section = el('section', 'setup-intro');
  section.append(
    el('p', 'setup-kicker', 'SCHRITT 2 · EMPFEHLUNG'),
    el('h3', 'setup-section-title', item.eyebrow),
    el('p', 'setup-copy', item.body)
  );
  const target = el('div', 'setup-target');
  target.append(el('span', 'setup-target-label', 'ANGEWENDETES PROFIL'), el('strong', 'setup-target-value', item.target === 'Isolation' ? 'VGT Isolation' : 'VGT Enterprise Balanced'));
  section.append(target);
  const list = el('ul', 'setup-checks');
  const checks = [
    ['Defender', 'Echtzeit-, Behavior-, IOAV- und Cloud-Schutz aktiv.'],
    ['ASR', 'Alle elf priorisierten Regeln im Blockmodus, keine Audit-Stilllegung.'],
    ['Controlled Folder Access', 'Schreibzugriffe auf geschützte Ordner werden blockiert.'],
    ['Firewall', 'Eingehend standardmäßig blockiert, Logging aktiv.'],
    ['Titan', `Modus ${item.titan}${item.autoQuarantine ? ' mit reversibler Auto-Quarantäne' : ' ohne automatische Quarantäne'}.`],
    ['Integrität', 'Authentifizierte Überwachung der GeDefense-Konfiguration und Baselines.'],
  ];
  checks.forEach(([name, detail]) => {
    const li = el('li', 'setup-check');
    li.append(el('span', 'setup-check-mark', '✓'), el('strong', '', name), el('span', '', ' ' + detail));
    list.append(li);
  });
  section.append(list);
  const warn = el('div', 'setup-warning');
  warn.append(el('strong', '', 'Bitte beachten'));
  const warnList = el('ul', 'setup-warning-list');
  item.warnings.forEach(text => warnList.append(el('li', '', text)));
  warn.append(warnList);
  section.append(warn);
  const levels = el('details', 'setup-levels');
  levels.append(el('summary', '', 'Was bedeuten die Schutzstufen?'));
  const table = el('div', 'setup-level-table');
  LEVELS.forEach(([id, title, body]) => {
    const row = el('div', 'setup-level-row');
    row.append(el('span', 'setup-level-id', id), el('strong', '', title), el('span', '', body));
    table.append(row);
  });
  levels.append(table);
  section.append(levels);
  if (selected === 'developer') {
    const toolchain = el('div', 'setup-toolchain');
    toolchain.append(
      el('label', 'setup-toolchain-label', 'Entwickler-Toolchain (optional)'),
      el('p', 'setup-toolchain-help', 'Absolute Pfade zu vertrauenswürdigen EXE-Dateien, eine pro Zeile. Sie werden nur für Ingress-/User-Content-Evidenz als TOLERATED behandelt; System- und Persistenzänderungen bleiben prüfpflichtig.')
    );
    const input = el('textarea', 'setup-toolchain-input');
    input.id = 'setupOwnerProcesses';
    input.rows = 3;
    input.spellcheck = false;
    input.placeholder = 'C:\\Tools\\Dev\\toolchain.exe';
    input.value = savedOwnerProcessesRaw;
    input.addEventListener('input', () => {
      savedOwnerProcessesRaw = input.value;
      refreshAgentsPreview();
    });
    toolchain.append(input);

    const rootsLabel = el('label', 'setup-toolchain-label setup-toolchain-label-spaced', 'Entwicklungsbäume / Workspaces (optional)');
    rootsLabel.setAttribute('for', 'setupDevRoots');
    toolchain.append(
      rootsLabel,
      el('p', 'setup-toolchain-help', 'Absolute Projekt- oder Repository-Ordner, einer pro Zeile (z. B. C:\\Users\\Name\\Projects). Werden bei Aktivierung und in AGENTS.md als Titan Development Roots geführt.')
    );
    const rootsInput = el('textarea', 'setup-toolchain-input');
    rootsInput.id = 'setupDevRoots';
    rootsInput.rows = 2;
    rootsInput.spellcheck = false;
    rootsInput.placeholder = 'C:\\Users\\Dev\\Projects';
    rootsInput.value = savedDevRootsRaw;
    rootsInput.addEventListener('input', () => {
      savedDevRootsRaw = rootsInput.value;
      refreshAgentsPreview();
    });
    toolchain.append(rootsInput);
    section.append(toolchain);
  }
  section.append(agentsAssistantBox());
  fragment.append(section);
  return fragment;
}

function activationStep() {
  const fragment = document.createDocumentFragment();
  const section = el('section', 'setup-intro');
  section.append(
    el('p', 'setup-kicker', 'SCHRITT 3 · AKTIVIERUNG'),
    el('h3', 'setup-section-title', 'GeDefense wird jetzt scharf geschaltet'),
    el('p', 'setup-copy', 'Die folgenden Schritte werden serverseitig ausgeführt. Wenn ein Schritt abgelehnt wird, bleibt die Einrichtung offen – es gibt keinen lokalen „erledigt“-Schalter.')
  );
  const list = el('ul', 'setup-action-list');
  const actions = [
    ['Härtungsprofil', `Defender/ASR/CFA/Firewall/Identität über das Profil ${caseById(selected).target === 'Isolation' ? 'Isolation' : 'EnterpriseBalanced'} anwenden.`],
    ['Integritätsmonitor', 'Authentifizierte Überwachung aktivieren und konfigurieren.'],
    ['Titan', `Richtlinie auf ${caseById(selected).titan} setzen; Evidenz bleibt lesbar.`],
    ['Policy-Abgleich', 'MHX-Schutzrichtlinie neu abgleichen und Bereitschaft messen.'],
  ];
  actions.forEach(([name, detail]) => {
    const li = el('li', 'setup-action');
    li.append(el('span', 'setup-check-mark', '›'), el('strong', '', name), el('span', '', ' ' + detail));
    list.append(li);
  });
  section.append(list);
  const note = el('p', 'setup-note', 'Nach der Aktivierung wird die reale Schutzlage gemessen. Erst wenn Defender, ASR/CFA, Firewall, Policy und Integrität tatsächlich verifiziert sind, kann die Einrichtung abgeschlossen werden.');
  section.append(note);
  fragment.append(section);
  return fragment;
}

function verificationStep() {
  const fragment = document.createDocumentFragment();
  const section = el('section', 'setup-intro');
  section.append(
    el('p', 'setup-kicker', 'SCHRITT 4 · VERIFIKATION'),
    el('h3', 'setup-section-title', 'Reale Schutzlage'),
    el('p', 'setup-copy', 'Diese Werte stammen aus der laufenden Control Plane, nicht aus dem Assistenten.')
  );
  const list = el('ul', 'setup-verification');
  list.id = 'setupVerification';
  if (!lastVerification) {
    list.append(el('li', 'setup-verify-pending', 'Messung wird vorbereitet …'));
  } else {
    lastVerification.checks.forEach(check => {
      const li = el('li', 'setup-verify');
      li.dataset.state = check.ok ? 'pass' : 'fail';
      li.append(el('span', 'setup-verify-mark', check.ok ? '✓' : '!'), el('strong', '', check.label), el('span', '', ' ' + check.detail));
      list.append(li);
    });
  }
  section.append(list);
  const summary = el('p', 'setup-note');
  const ready = Boolean(lastVerification?.ready);
  summary.textContent = ready ? 'Alle geprüften Schutzbereiche sind aktiv verifiziert. Die Einrichtung kann abgeschlossen werden.' : 'Mindestens ein Bereich ist noch nicht verifiziert. Bitte den Fehler beheben und erneut messen.';
  section.append(summary);
  fragment.append(section);
  return fragment;
}

function render() {
  if (!overlay) return;
  const body = overlay.querySelector('#setupBody');
  if (!body) return;
  body.replaceChildren();
  if (step === 0) body.append(welcomeStep());
  else if (step === 1) body.append(recommendationStep());
  else if (step === 2) body.append(activationStep());
  else body.append(verificationStep());
  progress(step);
  const back = overlay.querySelector('#setupBack');
  const next = overlay.querySelector('#setupNext');
  if (back) back.hidden = step === 0 || step === 3;
  if (next) {
    next.textContent = step === 0 ? 'Weiter' : step === 1 ? 'Profil anwenden' : step === 2 ? 'Jetzt verifizieren' : (lastVerification?.ready ? 'Einrichtung abschließen' : 'Erneut prüfen');
    next.disabled = busy;
  }
  clearError();
}

function mount() {
  previousFocus = document.activeElement;
  overlay = el('div', 'setup-wizard');
  overlay.id = 'setupWizard';
  overlay.setAttribute('role', 'dialog');
  overlay.setAttribute('aria-modal', 'true');
  overlay.setAttribute('aria-labelledby', 'setupTitle');
  const panel = el('div', 'setup-panel');
  panel.append(header(), progressRail());
  const body = el('div', 'setup-body');
  body.id = 'setupBody';
  panel.append(body, footer());
  overlay.append(panel);
  document.body.append(overlay);
  render();
  const focusTarget = overlay.querySelector('.setup-case');
  if (focusTarget) focusTarget.focus({preventScroll: true});
  overlay.addEventListener('keydown', trapFocus);
  languageSyncHandler = event => {
    const langSelect = overlay?.querySelector('#setupLanguageSwitcher');
    const nextLang = event?.detail?.language || language();
    if (langSelect && langSelect.value !== nextLang) langSelect.value = nextLang;
  };
  document.addEventListener(LANGUAGE_EVENT, languageSyncHandler);
  if (typeof overlay.showModal === 'function') {
    // A <div> overlay is intentional: the CSP-safe shell has no inline dialog
    // markup. Keep focus inside and restore it on close.
  }
}

function trapFocus(event) {
  if (event.key !== 'Tab') return;
  const focusable = [...overlay.querySelectorAll('button:not([disabled]), select:not([disabled]), input:not([disabled]), textarea:not([disabled]), summary, [tabindex="0"]')].filter(node => node.offsetParent !== null);
  if (!focusable.length) return;
  const first = focusable[0];
  const last = focusable[focusable.length - 1];
  if (event.shiftKey && document.activeElement === first) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && document.activeElement === last) {
    event.preventDefault();
    first.focus();
  }
}

function closeWizard() {
  if (busy) return;
  if (leaseCountdownTimer) {
    clearInterval(leaseCountdownTimer);
    leaseCountdownTimer = null;
  }
  if (languageSyncHandler) {
    document.removeEventListener(LANGUAGE_EVENT, languageSyncHandler);
    languageSyncHandler = null;
  }
  lastGrantedLease = null;
  showGrantedToken = false;
  overlay?.remove();
  overlay = null;
  if (previousFocus instanceof HTMLElement && previousFocus.isConnected) previousFocus.focus({preventScroll: true});
}

async function activate() {
  if (busy) return;
  setBusy(true);
  clearError();
  const choice = caseById(selected);
  const reason = `First-run setup: ${choice.eyebrow} · ${choice.target} · operator choice`;
  // Every mutation carries the typed confirmation phrase the control plane
  // requires. While the server-side setup marker is incomplete, the control
  // plane budgets this documented first-run sequence in its own bounded class;
  // there is no client-side rate or scope bypass.
  try {
    const hardening = await api('/api/v1/hardening/enforce', {
      method: 'POST',
      json: {profile: choice.target, reason, confirmation: 'APPLY HARDENING PROFILE'},
      signal: AbortSignal.timeout(660000),
    });
    if (hardening?.Error || hardening?.error) throw new Error(String(hardening.Error || hardening.error));
    const integrity = await api('/api/v1/integrity/configuration', {
      method: 'POST',
      json: {enabled: true, intervalHours: 24, reason, confirmation: 'CHANGE INTEGRITY MONITORING'},
      signal: AbortSignal.timeout(60000),
    });
    if (integrity?.state === 'DEGRADED') throw new Error('Integritätsmonitor ist nach der Aktivierung noch degradiert.');
    await api('/api/v1/titan/policy', {
      method: 'POST',
      json: {mode: choice.titan, autoQuarantine: choice.autoQuarantine, reason, confirmation: 'CHANGE TITAN POLICY'},
      signal: AbortSignal.timeout(60000),
    });
    if (selected === 'developer') {
      const raw = overlay?.querySelector('#setupOwnerProcesses')?.value ?? savedOwnerProcessesRaw;
      savedOwnerProcessesRaw = raw;
      const images = sanitizeAgentLines(raw);
      if (images.length) {
        await api('/api/v1/titan/owner-process-images', {
          method: 'POST',
          json: {images, reason, confirmation: 'UPDATE OWNER PROCESS IMAGES'},
          signal: AbortSignal.timeout(60000),
        });
      }
      const rawRoots = overlay?.querySelector('#setupDevRoots')?.value ?? savedDevRootsRaw;
      savedDevRootsRaw = rawRoots;
      const roots = sanitizeAgentLines(rawRoots);
      for (const rootPath of roots) {
        await api('/api/v1/titan/development-roots', {
          method: 'POST',
          json: {path: rootPath, reason, confirmation: 'ADD DEVELOPMENT ROOT'},
          signal: AbortSignal.timeout(60000),
        });
      }
    }
    await api('/api/v1/mhx/policy/reconcile', {method: 'POST', json: {}, signal: AbortSignal.timeout(240000)}).catch(() => {});
    await api('/api/v1/health/refresh', {method: 'POST', json: {}, signal: AbortSignal.timeout(130000)}).catch(() => {});
    step = 3;
    await verify();
  } catch (error) {
    if (step !== 3) {
      step = 2;
      render();
    }
    if (error?.status === 403) showError('Für die Aktivierung ist eine Operator-Sitzung erforderlich. Bitte über das Security Center anmelden und erneut versuchen.');
    else if (error?.status === 409) showError(`Die Control Plane hat die Aktivierung abgelehnt: ${error.message}. Bitte die angezeigten Voraussetzungen prüfen.`);
    else showError(`Aktivierung nicht abgeschlossen: ${error?.message || error}`);
  } finally {
    setBusy(false);
  }
}

function checkFromStatus(status, integrity, titan) {
  const protection = status?.protection || {};
  const mhx = status?.mhx || {};
  const checks = [
    {
      label: 'Microsoft Defender',
      ok: Boolean(protection.Defender && protection.DefenderService && protection.RealTimeProtection && protection.BehaviorProtection && protection.IoavProtection),
      detail: protection.Defender ? 'Echtzeit- und Verhaltensschutz gemeldet.' : 'Defender ist nicht verfügbar.',
    },
    {
      label: 'ASR-Regeln',
      ok: Number(protection.AsrRules || 0) >= 11 && Number(protection.AsrBlockRules || 0) >= 11,
      detail: `${Number(protection.AsrBlockRules || 0)}/${Number(protection.AsrRules || 0)} blockierend; 11/11 erforderlich.`,
    },
    {
      label: 'Controlled Folder Access',
      ok: Boolean(protection.ControlledFolderAccess),
      detail: protection.ControlledFolderAccess ? 'Blockmodus aktiv.' : 'Nicht im Blockmodus.',
    },
    {
      label: 'Windows Firewall',
      ok: Boolean(protection.Firewall),
      detail: protection.Firewall ? 'Firewall aktiv.' : 'Firewall nicht bestätigt.',
    },
    {
      label: 'Schutzrichtlinie',
      ok: mhx.protectionHealth === 'VERIFIED',
      detail: `ProtectionHealth = ${mhx.protectionHealth || 'unbekannt'}`,
    },
    {
      label: 'Integritätsmonitor',
      ok: Boolean(integrity?.enabled) && integrity?.state !== 'DEGRADED',
      detail: `${integrity?.state || 'unbekannt'}${integrity?.error ? ' · ' + integrity.error : ''}`,
    },
    {
      label: 'Titan',
      ok: titan?.mode === caseById(selected).titan,
      detail: `Modus ${titan?.mode || 'unbekannt'}; erwartet ${caseById(selected).titan}.`,
    },
  ];
  return {checks, ready: checks.every(check => check.ok)};
}

async function verify() {
  if (busy) return;
  setBusy(true);
  clearError();
  try {
    const [status, integrity, titan] = await Promise.all([
      api('/api/v1/status'),
      api('/api/v1/integrity/status').catch(() => ({enabled: false, state: 'unavailable'})),
      api('/api/v1/titan/status').catch(() => ({mode: 'unavailable'})),
    ]);
    lastVerification = checkFromStatus(status, integrity, titan);
    step = 3;
    render();
    if (!lastVerification.ready) showError('Die Schutzlage ist noch nicht vollständig verifiziert. Details stehen in der Prüfliste.');
  } catch (error) {
    showError(`Verifikation nicht möglich: ${error?.message || error}`);
  } finally {
    setBusy(false);
  }
}

async function complete() {
  if (busy) return;
  if (!lastVerification?.ready) {
    await verify();
    if (!lastVerification?.ready) return;
  }
  setBusy(true);
  clearError();
  try {
    const choice = caseById(selected);
    await api('/api/v1/setup/complete', {
      method: 'POST',
      json: {profile: selected, reason: `First-run setup completed after verified ${choice.target} posture.`, confirmation: 'COMPLETE SETUP'},
      signal: AbortSignal.timeout(60000),
    });
    const body = overlay?.querySelector('#setupBody');
    if (body) {
      body.replaceChildren();
      const done = el('section', 'setup-intro setup-done');
      done.append(el('p', 'setup-kicker', 'EINRICHTUNG ABGESCHLOSSEN'), el('h3', 'setup-section-title', 'GeDefense ist bereit.'), el('p', 'setup-copy', 'Die geprüfte Schutzlage ist gespeichert. Beim nächsten Start wird der Assistent nicht erneut angezeigt; die Bereitschaftsprüfung bleibt aktiv.'));
      body.append(done);
    }
    const next = overlay?.querySelector('#setupNext');
    if (next) next.hidden = true;
    const back = overlay?.querySelector('#setupBack');
    if (back) back.hidden = true;
    const close = overlay?.querySelector('#setupClose');
    if (close) close.disabled = false;
    const finish = el('button', 'button primary', 'Security Center öffnen');
    finish.type = 'button';
    finish.addEventListener('click', () => globalThis.location.reload());
    overlay?.querySelector('.setup-foot')?.append(finish);
  } catch (error) {
    showError(`Abschluss abgelehnt: ${error?.message || error}`);
  } finally {
    setBusy(false);
  }
}

export function openSetupWizard() {
  if (overlay) return;
  step = 0;
  mount();
  if (!leaseCountdownTimer) {
    leaseCountdownTimer = setInterval(() => {
      if (overlay) renderAgentLeaseList();
    }, 30000);
  }
  void refreshLiveHostSnapshot();
  void refreshAgentLeaseStatus();
}

export async function downloadAgentsBlueprint() {
  if (!liveHostSnapshot) await refreshLiveHostSnapshot();
  const md = buildWindowsAgentsMarkdown(currentAgentOptions());
  downloadMarkdownFile('AGENTS.md', md);
  toast('AGENTS.md heruntergeladen.', 'good');
}

export async function initSetupWizard() {
  if (overlay) return true;
  let result;
  try {
    result = await optionalApi('/api/v1/setup/status', {signal: AbortSignal.timeout(8000)});
  } catch {
    return false;
  }
  if (!result?.ok || result.data?.complete === true) return false;
  mount();
  if (!leaseCountdownTimer) {
    leaseCountdownTimer = setInterval(() => {
      if (overlay) renderAgentLeaseList();
    }, 30000);
  }
  void refreshLiveHostSnapshot();
  void refreshAgentLeaseStatus();
  return true;
}
