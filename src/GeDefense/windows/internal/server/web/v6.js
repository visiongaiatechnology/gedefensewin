// STATUS: PLATIN VGT SUPREME
'use strict';

import {getGiefCapability, getSentinelStatus, getV6Isolation, getV6Posture, getV6Status, getXdrSbc, getXdrSecCrit, setStyxWhitelist, setV6Mode} from './api.js';
import {byId, clear, formatBytes, metric, node, pill, requestReason, setBusy, setText, severity, toast} from './dom.js';

let initialized = false;
let currentV6 = null;
let currentV6Parity = {};
let v6ModeBusy = false;
const expandedStyxIDs = new Set();
const V6_PAGE_SIZE = 10;
let spywarePage = 1;
let styxPage = 1;

function textOrDash(value) {
  if (value === undefined || value === null || value === '') return '---';
  return String(value);
}

function toneForWitness(status) {
  if (status === 'CONNECTED') return 'ok';
  if (status === 'UNVERIFIED' || status === 'DISABLED') return 'info';
  if (status === 'DEGRADED') return 'warn';
  return 'bad';
}

function toneForSensor(active, degraded) {
  if (degraded) return 'warn';
  return active ? 'ok' : 'info';
}

export async function loadV6({silent = false} = {}) {
  try {
    const [data, giefRes, postureRes, sbcRes, secCritRes, isoRes] = await Promise.allSettled([
      getV6Status(100),
      getGiefCapability(),
      getV6Posture(),
      getXdrSbc(),
      getXdrSecCrit(),
      getV6Isolation(),
    ]);
    if (data.status !== 'fulfilled') {
      throw data.reason;
    }
    currentV6 = data.value;
    currentV6Parity = {
      gief: giefRes.status === 'fulfilled' ? giefRes.value : null,
      posture: postureRes.status === 'fulfilled' ? postureRes.value : null,
      sbc: sbcRes.status === 'fulfilled' ? sbcRes.value : null,
      secCrit: secCritRes.status === 'fulfilled' ? secCritRes.value : null,
      isolation: isoRes.status === 'fulfilled' ? isoRes.value : null,
    };
    renderV6(currentV6, currentV6Parity);
  } catch (error) {
    if (silent) return;
    toast(`V6 Sovereign Status fehlgeschlagen: ${error?.message || error}`, 'bad');
  }
}

async function applyV6ModeChange({spywareMode = '', styxMode = '', button = null} = {}) {
  if (v6ModeBusy) return;
  const curSpy = currentV6?.spyware?.mode || (currentV6?.spyware?.activeEnforced ? 'active' : 'observe');
  const curStyx = currentV6?.styx?.mode || 'observe';
  const rankStyx = m => (m === 'enforce' ? 3 : (m === 'observe' ? 2 : 1));
  const weakeningSpy = spywareMode && curSpy === 'active' && spywareMode !== 'active';
  const weakeningStyx = styxMode && (styxMode === 'off' || rankStyx(styxMode) < rankStyx(curStyx));
  const weakening = Boolean(weakeningSpy || weakeningStyx);

  let reason = 'Operator hat V6 Sovereign Schutz umgeschaltet';
  let confirmation = '';
  if (weakening) {
    const entered = await requestReason({
      title: 'V6 Sovereign Schutzstufe senken',
      text: 'Das Herabstufen von Aktiv/WFP-Enforce auf Observe oder Aus reduziert die aktive Durchsetzung. Bitte Begründung angeben.',
      label: 'Begründung',
      confirmLabel: 'Herabstufen',
      tone: 'danger',
    });
    if (!entered) return;
    reason = entered;
    confirmation = 'CHANGE V6 POSTURE';
  }

  v6ModeBusy = true;
  if (button) setBusy(button, true);
  try {
    const updated = await setV6Mode({spywareMode, styxMode, reason, confirmation});
    currentV6 = updated;
    renderV6(updated);
    const activeLabel = [];
    if (updated?.spyware?.activeEnforced) activeLabel.push('Anti-Spyware AKTIV');
    else if (updated?.spyware?.enabled && updated?.spyware?.mode === 'active') activeLabel.push('Anti-Spyware OBSERVE (OHNE ENFORCER)');
    else if (updated?.spyware?.enabled) activeLabel.push('Anti-Spyware OBSERVE');
    if (updated?.styx?.enforcing) {
      activeLabel.push(updated?.styx?.wfpActive ? `StyX WFP AKTIV (${updated.styx.wfpFilterCount || 0} Filter)` : 'StyX ENFORCE');
    } else if (updated?.styx?.mode) {
      activeLabel.push(`StyX ${String(updated.styx.mode).toUpperCase()}`);
    }
    toast(`V6 Sovereign aktualisiert: ${activeLabel.join(' · ') || 'OK'}`, 'good');
  } catch (error) {
    toast(`V6 Moduswechsel fehlgeschlagen: ${error?.message || error}`, 'bad');
  } finally {
    v6ModeBusy = false;
    if (button) setBusy(button, false);
  }
}

export function bindV6() {
  if (initialized) return;
  initialized = true;
  byId('v6Refresh')?.addEventListener('click', () => {
    void loadV6({silent: false});
  });
  byId('v6ActivateAllBtn')?.addEventListener('click', ev => {
    void applyV6ModeChange({spywareMode: 'active', styxMode: 'enforce', button: ev.currentTarget});
  });
  byId('v6SpyObserveBtn')?.addEventListener('click', () => {
    void applyV6ModeChange({spywareMode: 'observe'});
  });
  byId('v6SpyActiveBtn')?.addEventListener('click', () => {
    void applyV6ModeChange({spywareMode: 'active'});
  });
  byId('v6StyxOffBtn')?.addEventListener('click', () => {
    void applyV6ModeChange({styxMode: 'off'});
  });
  byId('v6StyxObserveBtn')?.addEventListener('click', () => {
    void applyV6ModeChange({styxMode: 'observe'});
  });
  byId('v6StyxEnforceBtn')?.addEventListener('click', () => {
    void applyV6ModeChange({styxMode: 'enforce'});
  });
  byId('v6WhitelistAddBtn')?.addEventListener('click', () => {
    const input = byId('v6WhitelistInput');
    const entry = String(input?.value || '').trim();
    if (!entry) return;
    void applyStyxWhitelist({action: 'add', entry, onSuccess: () => { if (input) input.value = ''; }});
  });
  byId('v6WhitelistInput')?.addEventListener('keydown', ev => {
    if (ev.key !== 'Enter') return;
    ev.preventDefault();
    byId('v6WhitelistAddBtn')?.click();
  });
  byId('v6SentinelSyncBtn')?.addEventListener('click', () => {
    void syncSentinelAppsToStyxWhitelist();
  });
}

async function syncSentinelAppsToStyxWhitelist() {
  if (v6ModeBusy) return;
  const btn = byId('v6SentinelSyncBtn');
  if (btn) setBusy(btn, true);
  try {
    const sentinel = await getSentinelStatus();
    const pinned = (Array.isArray(sentinel?.whitelist) ? sentinel.whitelist : [])
      .filter(item => item && item.enabled && typeof item.pathPattern === 'string')
      .map(item => item.pathPattern.trim())
      .filter(p => p && !p.includes('*') && !p.includes('?') && p.includes('\\'));
    const existing = Array.isArray(currentV6?.styxWhitelist) ? currentV6.styxWhitelist : [];
    const seen = new Set(existing.map(v => String(v).toLowerCase()));
    const additions = [];
    for (const p of pinned) {
      const k = p.toLowerCase();
      if (!seen.has(k)) {
        seen.add(k);
        additions.push(p);
      }
    }
    if (!additions.length) {
      toast('Alle freigegebenen Sentinel-Programmpfade sind bereits in der StyX-Whitelist.', 'info');
      return;
    }
    const reason = await requestReason({
      title: 'Vertraute Sentinel-Apps übernehmen',
      text: `${additions.length} konkrete, in Sentinel aktivierte Programmpfade (ohne Wildcards) werden in die StyX-Whitelist übernommen.`,
      label: 'Begründung (mind. 8 Zeichen)',
      confirmLabel: 'Übernehmen',
      tone: 'primary',
    });
    if (!reason) return;
    const merged = [...existing, ...additions];
    const updated = await setStyxWhitelist({action: 'set', entries: merged, reason});
    currentV6 = updated;
    renderV6(updated);
    toast(`${additions.length} Sentinel-App-Pfade in die StyX-Whitelist übernommen.`, 'good');
  } catch (error) {
    toast(`Sentinel-Übernahme fehlgeschlagen: ${error?.message || error}`, 'bad');
  } finally {
    if (btn) setBusy(btn, false);
  }
}

async function applyStyxWhitelist({action = 'add', entry = '', onSuccess = null} = {}) {
  if (v6ModeBusy || !entry) return;
  const isRemove = action === 'remove';
  const reason = await requestReason({
    title: isRemove ? 'StyX-Whitelist-Eintrag entfernen' : 'StyX Egress / WFP freigeben',
    text: isRemove
      ? `Der Eintrag "${entry}" wird aus der StyX-Whitelist entfernt.`
      : `Programm, Pfad oder Ziel "${entry}" wird auf die StyX-Whitelist gesetzt und eine aktive WFP-Sperre sofort aufgehoben.`,
    label: 'Begründung (mind. 8 Zeichen)',
    confirmLabel: isRemove ? 'Entfernen' : 'Freigeben (Whitelist)',
    tone: isRemove ? 'danger' : 'primary',
  });
  if (!reason) return;

  v6ModeBusy = true;
  try {
    const updated = await setStyxWhitelist({action, entry, reason});
    currentV6 = updated;
    renderV6(updated);
    if (typeof onSuccess === 'function') onSuccess();
    toast(isRemove ? `Whitelist-Eintrag entfernt: ${entry}` : `StyX Whitelist freigegeben: ${entry}`, 'good');
  } catch (error) {
    toast(`StyX Whitelist fehlgeschlagen: ${error?.message || error}`, 'bad');
  } finally {
    v6ModeBusy = false;
  }
}

function renderV6(data, parity = currentV6Parity) {
  const spy = data?.spyware || {};
  const wit = data?.witness || {};
  const styx = data?.styx || {};
  const styxCol = data?.styxCollector || {};
  const extPosture = parity?.posture?.posture || {};
  const giefCap = parity?.gief || {};
  const sbcRep = parity?.sbc || {};
  const secCritRep = parity?.secCrit || {};
  const isoRep = parity?.isolation || {};
  const spyFindings = Array.isArray(data?.spywareFindings) ? data.spywareFindings : [];
  const styxIncidents = Array.isArray(data?.styxIncidents) ? data.styxIncidents : [];
  const lockState = textOrDash(data?.lockState || 'UNAVAILABLE');

  const activeSensors = [
    spy.byovdWatched ? 'BYOVD' : null,
    spy.capabilityWatch ? 'Capability' : null,
    spy.persistenceWatch ? 'Persistence' : null,
    spy.lsassWatch ? 'LSASS' : null,
  ].filter(Boolean);

  const spyActive = Boolean(spy.enabled && spy.activeEnforced);
  const spyModeLabel = !spy.enabled
    ? 'DISABLED'
    : (spy.degraded ? 'DEGRADED' : (spyActive ? 'AKTIV' : (spy.mode === 'active' ? 'OBSERVE (KEIN ENFORCER)' : 'OBSERVE_ONLY')));
  const styxEnforcing = Boolean(styx.enforcing || styx.mode === 'enforce');
  const styxModeLabel = styxEnforcing
    ? (styx.wfpActive ? 'AKTIV (WFP)' : 'ENFORCE')
    : String(styx.mode || 'off').toUpperCase();
  const styxDetail = styx.wfpActive
    ? `Sensor: ${textOrDash(styx.sensorState)} · WFP: ${styx.wfpFilterCount || 0} Filter · Vorfälle: ${styxIncidents.length}`
    : `Sensor: ${textOrDash(styx.sensorState)} · Vorfälle: ${styxIncidents.length}`;

  const boot = data?.bootPosture || {};
  const metricsEl = clear('v6Metrics');
  if (metricsEl) {
    const spyTone = !spy.enabled ? 'info' : (spy.degraded ? 'warn' : 'ok');
    const bootSummary = boot.tpmAvailable ? `TPM v${boot.tpmVersion || 2} · ${String(boot.quoteKind || 'none').toUpperCase()}` : 'KEIN TPM';
    const bootDetail = `SecureBoot: ${boot.secureBootEnabled ? 'AN' : 'AUS/UNBEK.'} · HVCI: ${boot.hvciEnabled ? 'AN' : 'AUS'} · WBCL: ${boot.wbclBytes || 0}B`;
    metricsEl.append(
      metric(
        'Anti-Spyware Sensoren',
        spyModeLabel,
        `${activeSensors.length}/4 aktiv · ${spyFindings.length} Funde`,
        spyTone,
      ),
      metric(
        'Externer Witness',
        textOrDash(wit.status || 'DISABLED'),
        `Outbox: ${wit.outboxDepth ?? 0} (${wit.settingsState || 'DISABLED'})`,
        toneForWitness(wit.status),
      ),
      metric(
        'StyX Egress / Beacon',
        styxModeLabel,
        styxDetail,
        styx.mode === 'observe' || styx.mode === 'enforce' ? 'ok' : 'info',
      ),
      metric(
        'Boot & TPM Posture',
        bootSummary,
        bootDetail,
        boot.tpmAvailable && boot.secureBootEnabled ? 'ok' : 'warn',
      ),
      metric(
        'Arbeitsplatz-Sperre',
        lockState,
        lockState === 'UNAVAILABLE' ? 'Session-0 ohne Desktop-Zugriff' : 'Direkte Desktop-Prüfung',
        lockState === 'LOCKED' ? 'ok' : 'info',
      ),
      metric(
        'Extended Posture (7P)',
        extPosture.maxScore ? `${extPosture.score ?? 0}/${extPosture.maxScore}` : 'UNBEK.',
        extPosture.maxScore
          ? `HVCI: ${extPosture.hvciEnabled ? 'AN' : 'AUS'} · CredGuard: ${extPosture.credentialGuardEnabled ? 'AN' : 'AUS'}`
          : 'Erweiterte Posture wird ermittelt',
        extPosture.score >= 5 ? 'ok' : 'warn',
      ),
      metric(
        'SBC Corroboration',
        `${sbcRep.corroborated_entities ?? 0} korrob.`,
        `Entitäten: ${sbcRep.tracked_entities ?? 0} · Tracker: ${secCritRep.total_critical ?? 0} crit`,
        (sbcRep.corroborated_entities ?? 0) > 0 ? 'warn' : 'ok',
      ),
    );
  }

  const spyPill = byId('v6SpywarePill');
  if (spyPill) {
    spyPill.className = `status-pill ${toneForSensor(spy.enabled, spy.degraded)}`;
    spyPill.textContent = spyModeLabel;
  }
  const witPill = byId('v6WitnessPill');
  if (witPill) {
    witPill.className = `status-pill ${toneForWitness(wit.status)}`;
    witPill.textContent = textOrDash(wit.status || 'DISABLED');
  }
  const styxPill = byId('v6StyxPill');
  if (styxPill) {
    styxPill.className = `status-pill ${styx.mode && styx.mode !== 'off' ? 'ok' : 'info'}`;
    styxPill.textContent = styx.wfpActive
      ? `${styxModeLabel} · ${styx.wfpFilterCount || 0} Filter`
      : `${styxModeLabel} / ${textOrDash(styx.sensorState)}`;
  }

  const summaryPill = byId('v6ModeSummaryPill');
  if (summaryPill) {
    const fullyActive = spyActive && styxEnforcing && styx.wfpActive;
    const partialActive = spyActive || styxEnforcing;
    summaryPill.className = `status-pill ${fullyActive || partialActive ? 'ok' : 'info'}`;
    summaryPill.textContent = fullyActive ? 'AKTIV // WFP ENFORCE' : (partialActive ? 'TEILWEISE AKTIV' : 'OBSERVE');
  }
  const currentSpyMode = spyActive ? 'active' : 'observe';
  const currentStyxMode = String(styx.mode || 'observe').toLowerCase();
  for (const [id, active] of [
    ['v6SpyObserveBtn', currentSpyMode === 'observe'],
    ['v6SpyActiveBtn', currentSpyMode === 'active'],
    ['v6StyxOffBtn', currentStyxMode === 'off'],
    ['v6StyxObserveBtn', currentStyxMode === 'observe'],
    ['v6StyxEnforceBtn', currentStyxMode === 'enforce'],
  ]) {
    const btn = byId(id);
    if (btn) {
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', active ? 'true' : 'false');
    }
  }

  const sensorsGrid = clear('v6SensorMatrix');
  if (sensorsGrid) {
    const etwActive = giefCap?.visibility === 'OBSERVED';
    const lockActive = Boolean(isoRep?.lockdown?.latched);
    const items = [
      ['BYOVD-Treiber', spy.byovdWatched, spy.byovdWatched ? 'AKTIV' : 'INAKTIV', spy.byovdWatched ? 'ok' : 'info'],
      ['Kamera / Mikrofon / Ort', spy.capabilityWatch, spy.capabilityWatch ? 'AKTIV' : 'INAKTIV', spy.capabilityWatch ? 'ok' : 'info'],
      ['Persistenz-Pfade', spy.persistenceWatch, spy.persistenceWatch ? 'AKTIV' : 'INAKTIV', spy.persistenceWatch ? 'ok' : 'info'],
      ['LSASS-Speicherzugriff', spy.lsassWatch, spy.lsassWatch ? 'AKTIV' : 'INAKTIV', spy.lsassWatch ? 'ok' : 'info'],
      ['Active Enforcement Bereit', Boolean(spy.activeEnforceReady), spy.activeEnforceReady ? 'BEREIT' : 'INAKTIV', spy.activeEnforceReady ? 'ok' : 'info'],
      ['ETW Real-Time Consumer', etwActive, etwActive ? 'AKTIV' : 'INAKTIV', etwActive ? 'ok' : 'warn'],
      ['Parser-Cells Isolierung', Boolean(isoRep?.parserCells?.enabled && isoRep?.parserCells?.tickerRunning), (isoRep?.parserCells?.enabled && isoRep?.parserCells?.tickerRunning) ? 'AKTIV' : 'INAKTIV', (isoRep?.parserCells?.enabled && isoRep?.parserCells?.tickerRunning) ? 'ok' : 'info'],
      ['Notfall-Lockdown', lockActive, lockActive ? 'AUSGELÖST' : 'STAND-BY', lockActive ? 'warn' : 'ok'],
      ['StyX TCP-Telemetrie', Boolean(styxCol.tcpTableAvailable || styx.mode === 'observe' || styx.mode === 'enforce'), (styxCol.tcpTableAvailable || styx.mode === 'observe' || styx.mode === 'enforce') ? 'AKTIV' : 'INAKTIV', (styxCol.tcpTableAvailable || styx.mode === 'observe' || styx.mode === 'enforce') ? 'ok' : 'info'],
      ['StyX Bytes / Estats', Boolean(styxCol.dataObservationAvailable), styxCol.dataObservationAvailable ? 'AKTIV' : 'INAKTIV', styxCol.dataObservationAvailable ? 'ok' : 'info'],
    ];
    for (const [label, _active, statusText, tone] of items) {
      const card = node('div', 'metric-card');
      card.append(node('span', '', label), pill(statusText, tone));
      sensorsGrid.append(card);
    }
  }

  const notes = [];
  if (spy.lastError) notes.push(`Spyware: ${spy.lastError}`);
  if (wit.lastError) notes.push(`Witness: ${wit.lastError}`);
  else if (wit.settingsReason) notes.push(`Witness-Config: ${wit.settingsReason}`);
  if (styxCol.lastError) notes.push(`StyX: ${styxCol.lastError}`);
  if (isoRep?.error) notes.push(`Isolation: ${isoRep.error}`);
  if (secCritRep && secCritRep.quota_healthy === false) notes.push(`Vault-Quota: ${secCritRep.degraded_reason || 'Degraded'}`);
  if (styx.wfpLastError) notes.push(`StyX-WFP: ${styx.wfpLastError}`);
  else if (styx.wfpActive) notes.push(`GeDefense-V6-Sovereign-WFP aktiv (${styx.wfpFilterCount || 0} Kernel-Filter)`);
  setText('v6DiagnosticNote', notes.length > 0 ? notes.join(' · ') : 'Alle aktiven V6-Sensoren arbeiten ohne Störung.');

  renderSpywareFindings(spyFindings);
  renderStyxIncidents(styxIncidents);
  renderStyxWhitelist(
    Array.isArray(data?.styxWhitelist) ? data.styxWhitelist : [],
    Array.isArray(data?.styxBlockedTargets) ? data.styxBlockedTargets : [],
  );
}

function sortNewestFirst(items) {
  return items
    .slice()
    .sort((a, b) => Date.parse(b?.observedUtc || b?.timestampUtc || '') - Date.parse(a?.observedUtc || a?.timestampUtc || ''));
}

function renderV6Pagination({navId, infoId, actionsId, totalItems, currentPage, onPageChange}) {
  const nav = byId(navId);
  const actions = clear(actionsId);
  if (!nav || !actions) return 1;
  const totalPages = Math.max(1, Math.ceil(totalItems / V6_PAGE_SIZE));
  const page = Math.min(Math.max(1, currentPage), totalPages);
  if (totalItems <= 0) {
    nav.hidden = true;
    return 1;
  }
  nav.hidden = false;
  const start = (page - 1) * V6_PAGE_SIZE + 1;
  const end = Math.min(totalItems, page * V6_PAGE_SIZE);
  setText(infoId, `${start}–${end} von ${totalItems} · Seite ${page} von ${totalPages}`);

  if (totalPages <= 1) return page;

  const makePageBtn = (label, targetPage, {disabled = false, active = false} = {}) => {
    const btn = node('button', `button ${active ? 'primary' : 'ghost'} small`, label);
    btn.type = 'button';
    btn.disabled = disabled;
    if (active) btn.setAttribute('aria-current', 'page');
    btn.addEventListener('click', () => onPageChange(targetPage));
    return btn;
  };

  actions.append(makePageBtn('« Zurück', page - 1, {disabled: page <= 1}));
  const windowPages = [];
  for (let p = 1; p <= totalPages; p++) {
    if (p === 1 || p === totalPages || Math.abs(p - page) <= 1) {
      windowPages.push(p);
    } else if (windowPages[windowPages.length - 1] !== '...') {
      windowPages.push('...');
    }
  }
  for (const item of windowPages) {
    if (item === '...') {
      actions.append(node('span', 'pagination-info', '…'));
    } else {
      actions.append(makePageBtn(String(item), item, {active: item === page}));
    }
  }
  actions.append(makePageBtn('Weiter »', page + 1, {disabled: page >= totalPages}));
  return page;
}

function renderSpywareFindings(findings) {
  const sorted = sortNewestFirst(findings);
  setText('v6SpywareCount', String(sorted.length));
  const tbody = clear('v6SpywareRows');
  if (!tbody) return;
  spywarePage = renderV6Pagination({
    navId: 'v6SpywarePagination',
    infoId: 'v6SpywarePageInfo',
    actionsId: 'v6SpywarePages',
    totalItems: sorted.length,
    currentPage: spywarePage,
    onPageChange: nextPage => {
      spywarePage = nextPage;
      renderSpywareFindings(Array.isArray(currentV6?.spywareFindings) ? currentV6.spywareFindings : sorted);
    },
  });
  if (sorted.length === 0) {
    const tr = node('tr');
    const td = node('td', 'muted', 'Keine Anti-Spyware-Auffälligkeiten im aktuellen Zeitraum.');
    td.colSpan = 6;
    tr.append(td);
    tbody.append(tr);
    return;
  }
  const pageItems = sorted.slice((spywarePage - 1) * V6_PAGE_SIZE, spywarePage * V6_PAGE_SIZE);
  for (const f of pageItems) {
    const tr = node('tr');
    const tdSev = node('td');
    tdSev.append(severity(f.severity || 'INFO'));
    const tdFinding = node('td');
    tdFinding.append(
      node('strong', '', textOrDash(f.title)),
      ' — ',
      node('span', '', textOrDash(f.detail)),
    );
    tr.append(
      tdSev,
      node('td', 'mono', textOrDash(f.source)),
      tdFinding,
      node('td', 'mono', textOrDash(f.asset)),
      node('td', 'mono', textOrDash(f.response || 'OBSERVE_ONLY')),
      node('td', 'mono', textOrDash(f.observedUtc)),
    );
    tbody.append(tr);
  }
}

function renderStyxIncidents(incidents) {
  const sorted = sortNewestFirst(incidents);
  setText('v6StyxCount', String(sorted.length));
  const tbody = clear('v6StyxRows');
  if (!tbody) return;
  styxPage = renderV6Pagination({
    navId: 'v6StyxPagination',
    infoId: 'v6StyxPageInfo',
    actionsId: 'v6StyxPages',
    totalItems: sorted.length,
    currentPage: styxPage,
    onPageChange: nextPage => {
      styxPage = nextPage;
      renderStyxIncidents(Array.isArray(currentV6?.styxIncidents) ? currentV6.styxIncidents : sorted);
    },
  });
  if (sorted.length === 0) {
    const tr = node('tr');
    const td = node('td', 'muted', 'Keine StyX-Egress- oder Beaconing-Vorfälle erkannt.');
    td.colSpan = 7;
    tr.append(td);
    tbody.append(tr);
    return;
  }
  const pageItems = sorted.slice((styxPage - 1) * V6_PAGE_SIZE, styxPage * V6_PAGE_SIZE);
  for (const inc of pageItems) {
    const id = String(inc.id || `${inc.pid}:${inc.remote}:${inc.observedUtc || inc.timestampUtc}`);
    const isExpanded = expandedStyxIDs.has(id);
    const tr = node('tr');
    const tdSev = node('td');
    tdSev.append(severity(inc.severity || 'INFO'));

    const progLabel = inc.process || `PID ${inc.pid || 0}`;
    const tdProg = node('td');
    tdProg.append(
      node('strong', 'mono', progLabel),
      ...(inc.processPath ? [document.createElement('br'), node('small', 'muted mono', inc.processPath)] : []),
    );

    const tdAction = node('td');
    tdAction.append(pill(
      String(inc.action || 'none').toUpperCase(),
      inc.action === 'wfp-blocked' ? 'bad' : (inc.whitelisted || inc.action === 'whitelisted' ? 'good' : 'info'),
    ));

    const toggleBtn = node('button', 'button ghost small', isExpanded ? 'Ausblenden ▴' : 'Details ▾');
    toggleBtn.type = 'button';
    toggleBtn.setAttribute('aria-expanded', String(isExpanded));
    const tdToggle = node('td');
    tdToggle.append(toggleBtn);

    tr.append(
      tdSev,
      tdProg,
      node('td', 'mono', `${textOrDash(inc.category)} · ${inc.score ?? 0}`),
      node('td', '', textOrDash(inc.summary)),
      tdAction,
      node('td', 'mono', textOrDash(inc.timestampUtc || inc.observedUtc)),
      tdToggle,
    );
    tbody.append(tr);

    const detailTr = node('tr', 'v6-styx-detail-row');
    detailTr.hidden = !isExpanded;
    const detailTd = node('td');
    detailTd.colSpan = 7;

    const card = node('div', 'v6-styx-detail-card');
    const grid = node('div', 'v6-styx-detail-grid');

    const boxProg = node('div', 'v6-styx-detail-box');
    boxProg.append(
      node('small', '', 'Programm & Prozess'),
      node('strong', '', `${progLabel} (PID ${inc.pid ?? 0})`),
      node('code', '', `Lokaler Port: ${inc.localPort || '—'}`),
    );

    const boxPath = node('div', 'v6-styx-detail-box');
    boxPath.append(
      node('small', '', 'Programmpfad (Executable)'),
      node('code', '', inc.processPath || 'Nicht aufgelöst (System-/kurzlebiger Prozess)'),
    );

    const boxActivity = node('div', 'v6-styx-detail-box');
    boxActivity.append(
      node('small', '', 'Was wurde getan (Aktivität & Entscheidung)'),
      node('strong', '', `${(inc.signals || []).join(' + ') || inc.eventType || '—'} · Score ${inc.score ?? 0}`),
      node('code', '', `TX ${formatBytes(inc.txBytes || 0)} · RX ${formatBytes(inc.rxBytes || 0)} · ${inc.intervalSamples || 0} Intervalle${inc.pcrExfil ? ` · PCR +${Number(inc.pcr || 0).toFixed(2)}` : ''}`),
      node('span', 'muted', inc.outcome || '—'),
    );

    const geoLabel = inc.countryCode
      ? `${inc.countryCode}${inc.country ? ` · ${inc.country}` : ''}`
      : 'GeoIP nicht aufgelöst';
    const asnLabel = [inc.asn, inc.asName].filter(Boolean).join(' · ') || 'Keine ASN-Angabe';
    const boxDest = node('div', 'v6-styx-detail-box');
    boxDest.append(
      node('small', '', 'Wohin ging der Traffic (Ziel & GeoIP/ASN)'),
      node('code', '', inc.remote || '—'),
      node('strong', '', geoLabel),
      node('span', 'muted', asnLabel),
    );

    grid.append(boxProg, boxPath, boxActivity, boxDest);
    card.append(grid);

    const actions = node('div', 'v6-styx-detail-actions');
    const pathTarget = inc.processPath || (inc.process && inc.process !== 'unknown' ? inc.process : '');
    if (pathTarget) {
      const btnPath = node('button', 'button primary small', `Programm / Pfad freigeben (${inc.process || 'App'})`);
      btnPath.type = 'button';
      btnPath.addEventListener('click', () => {
        void applyStyxWhitelist({action: 'add', entry: pathTarget});
      });
      actions.append(btnPath);
    }
    const remoteTarget = inc.remoteIp || (inc.remote ? String(inc.remote).replace(/:\d+$/, '').replace(/^\[|\]$/g, '') : '');
    if (remoteTarget) {
      const btnIP = node('button', 'button ghost small', `Ziel-IP freigeben (${remoteTarget})`);
      btnIP.type = 'button';
      btnIP.addEventListener('click', () => {
        void applyStyxWhitelist({action: 'add', entry: remoteTarget});
      });
      actions.append(btnIP);
    }
    if (inc.whitelisted || inc.action === 'whitelisted') {
      actions.append(pill('DURCH WHITELIST FREIGEGEBEN', 'good'));
    }
    card.append(actions);
    detailTd.append(card);
    detailTr.append(detailTd);
    tbody.append(detailTr);

    toggleBtn.addEventListener('click', () => {
      const next = detailTr.hidden;
      detailTr.hidden = !next;
      if (next) expandedStyxIDs.add(id);
      else expandedStyxIDs.delete(id);
      toggleBtn.textContent = next ? 'Ausblenden ▴' : 'Details ▾';
      toggleBtn.setAttribute('aria-expanded', String(next));
    });
  }
}

function renderStyxWhitelist(whitelist, blockedTargets) {
  setText('v6WhitelistCount', `${whitelist.length} FREIGABEN`);
  const wlHost = clear('v6WhitelistList');
  if (wlHost) {
    if (!whitelist.length) {
      wlHost.append(node('span', 'muted', 'Noch keine StyX-Whitelist-Einträge konfiguriert.'));
    } else {
      for (const entry of whitelist) {
        const row = node('div', 'v6-chip-row');
        row.append(node('code', '', entry));
        const rmBtn = node('button', 'button ghost small', 'Entfernen');
        rmBtn.type = 'button';
        rmBtn.addEventListener('click', () => {
          void applyStyxWhitelist({action: 'remove', entry});
        });
        row.append(rmBtn);
        wlHost.append(row);
      }
    }
  }
  const blkHost = clear('v6BlockedTargetsList');
  if (blkHost) {
    if (!blockedTargets.length) {
      blkHost.append(node('span', 'muted', 'Keine aktiven dynamischen Kernel-WFP-Sperren.'));
    } else {
      for (const target of blockedTargets) {
        const row = node('div', 'v6-chip-row');
        row.append(node('code', '', target));
        const allowBtn = node('button', 'button primary small', 'Entsperren');
        allowBtn.type = 'button';
        allowBtn.addEventListener('click', () => {
          void applyStyxWhitelist({action: 'add', entry: target});
        });
        row.append(allowBtn);
        blkHost.append(row);
      }
    }
  }
}
