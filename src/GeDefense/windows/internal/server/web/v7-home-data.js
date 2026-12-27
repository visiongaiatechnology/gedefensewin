// STATUS: DIAMANT VGT SUPREME
'use strict';

// Pure data model for the GeDefense Windows V7 graphical overview (#home).
// Zero DOM, zero network. Every field consumed here is grounded in the real
// Go DTOs under internal/server/ and internal/{mhx,titan,spyware,integrity,
// threatintel,guardian,waf,evidence}. Missing or failed sources stay neutral
// ("—") and never fabricate a green state.

export const HOME_ENDPOINTS = Object.freeze([
  '/api/v1/status',
  '/api/v1/sentinel/status',
  '/api/v1/v6/status?limit=5',
  '/api/v1/titan/status',
  '/api/v1/integrity/status',
  '/api/v1/threat-intel/status',
  '/api/v1/mhx/symbiosis',
  '/api/v1/guardian/status',
  '/api/v1/waf/status',
  '/api/v1/evidence/page?limit=1&offset=0',
  '/api/v1/notifications?limit=5',
]);

const PATH = Object.freeze({
  status: HOME_ENDPOINTS[0],
  sentinel: HOME_ENDPOINTS[1],
  v6: HOME_ENDPOINTS[2],
  titan: HOME_ENDPOINTS[3],
  integrity: HOME_ENDPOINTS[4],
  ti: HOME_ENDPOINTS[5],
  symbiosis: HOME_ENDPOINTS[6],
  guardian: HOME_ENDPOINTS[7],
  waf: HOME_ENDPOINTS[8],
  evidence: HOME_ENDPOINTS[9],
  notifications: HOME_ENDPOINTS[10],
});

const CONTROL_KEYS = Object.freeze([
  'Defender', 'DefenderService', 'RealTimeProtection', 'BehaviorProtection',
  'CloudProtection', 'NetworkProtection', 'TamperProtection', 'Firewall',
  'SecureBoot', 'Tpm', 'BitLocker', 'Vbs', 'CredentialGuard',
  'MemoryIntegrity', 'LsaProtection', 'WindowsUpdate',
]);

function finite(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function str(value) {
  return typeof value === 'string' ? value.trim() : '';
}

function sumOf(...values) {
  let total = 0;
  let seen = false;
  for (const v of values) {
    const n = finite(v);
    if (n !== null) {
      total += n;
      seen = true;
    }
  }
  return seen ? total : null;
}

function unknown(failed, unavailableText) {
  return {
    state: 'neutral',
    badge: '—',
    metric: failed ? unavailableText : '—',
  };
}

function buildModuleGroups({get, failed, fmt, unavailableText}) {
  const status = get(PATH.status);
  const protection = status && status.protection && typeof status.protection === 'object' ? status.protection : null;
  const mhx = status && status.mhx && typeof status.mhx === 'object' ? status.mhx : null;
  const statusIntegrity = status && status.integrity && typeof status.integrity === 'object' ? status.integrity : null;
  const sentinel = get(PATH.sentinel);
  const v6 = get(PATH.v6);
  const titan = get(PATH.titan);
  const integrity = get(PATH.integrity) || statusIntegrity;
  const ti = get(PATH.ti) || (mhx && mhx.threatIntelligence ? mhx.threatIntelligence : null);
  const symbiosis = get(PATH.symbiosis);
  const guardian = get(PATH.guardian);
  const waf = get(PATH.waf);
  const evidence = get(PATH.evidence);

  const mhxTi = mhx && mhx.threatIntelligence ? mhx.threatIntelligence : null;
  const enforcement = (ti && ti.threatEnforcement) || (mhx && mhx.threatEnforcement) || {};
  const expectedGen = str(mhxTi?.enforcementGenerationSha256 || ti?.enforcementGenerationSha256);
  const tiVerified = (enforcement.state === 'VERIFIED' || enforcement.state === 'VERIFIED_CLEANUP_PENDING')
    && Boolean(enforcement.activeGenerationSha256)
    && Boolean(expectedGen)
    && enforcement.activeGenerationSha256 === expectedGen;

  const make = (id, view, icon, name, res, optional = false) => ({id, view, icon, name, optional, ...res});

  // 1. Kernabwehr
  const defenderMod = (() => {
    if (!protection) return unknown(failed(PATH.status), unavailableText);
    const svc = Boolean(protection.Defender && protection.DefenderService);
    const rt = Boolean(protection.RealTimeProtection);
    const extras = [protection.BehaviorProtection, protection.CloudProtection, protection.TamperProtection].filter(Boolean).length;
    if (!svc || !rt) return {state: 'bad', badge: 'AUS', metric: `Dienst ${svc ? 'an' : 'aus'} · Echtzeit ${rt ? 'an' : 'aus'}`};
    return {state: extras === 3 ? 'ok' : 'warn', badge: extras === 3 ? 'AKTIV' : 'TEILWEISE', metric: `Echtzeit an · ${extras}/3 Schutzschichten`};
  })();

  const amsiMod = (() => {
    if (!sentinel && !protection) return unknown(failed(PATH.sentinel) && failed(PATH.status), unavailableText);
    const enforced = Boolean(sentinel && sentinel.amsiShieldEnforced);
    const rt = Boolean(protection && protection.RealTimeProtection);
    if (sentinel && enforced) return {state: rt ? 'ok' : 'warn', badge: 'AKTIV', metric: rt ? 'AMSI-Prologschutz & Defender aktiv' : 'AMSI-Shield aktiv · Echtzeit prüfen'};
    if (sentinel && !enforced) return {state: 'warn', badge: 'OBSERVE', metric: 'AMSI-Shield nicht erzwungen'};
    return {state: rt ? 'neutral' : 'warn', badge: '—', metric: 'Sentinel-AMSI-Status lädt'};
  })();

  const mhxMod = (() => {
    if (!mhx) return unknown(failed(PATH.status), unavailableText);
    const health = str(mhx.protectionHealth) || 'STARTING';
    const mode = str(mhx.protectionMode).toUpperCase() || '—';
    const rt = Boolean(mhx.realtime);
    const state = !rt ? 'bad' : (health === 'VERIFIED' ? 'ok' : 'warn');
    return {
      state,
      badge: mode,
      metric: `${fmt(mhx.eventsEvaluated)} geprüft · ${fmt(mhx.eventsBlocked)} gestoppt`,
    };
  })();

  const sentinelMod = (() => {
    if (!sentinel) return unknown(failed(PATH.sentinel), unavailableText);
    const killer = Boolean(sentinel.killerdomEnabled);
    const paranoia = Boolean(sentinel.paranoiaMode);
    const ghost = Boolean(sentinel.ghostModeTelemetryKill);
    const ghostErr = str(sentinel.ghostModeLastError);
    const sigs = Array.isArray(sentinel.signatures) ? sentinel.signatures : [];
    const sigOn = sigs.filter((s) => s && s.enabled).length;
    const flags = [paranoia ? 'Paranoia' : null, ghost ? 'Ghost' : null].filter(Boolean).join(' · ');
    if (!killer) return {state: 'warn', badge: 'AUS', metric: 'Killerdom-Engine deaktiviert'};
    if (ghost && ghostErr) return {state: 'warn', badge: 'DEGRADED', metric: `${sigOn}/${sigs.length} Signaturen · Ghost-Fehler`};
    return {state: 'ok', badge: paranoia ? 'PARANOIA' : 'AKTIV', metric: `${sigOn}/${sigs.length} Signaturen${flags ? ` · ${flags}` : ''}`};
  })();

  const kineticMod = (() => {
    if (!mhx) return unknown(failed(PATH.status), unavailableText);
    const armed = Boolean(mhx.kineticArmed);
    const read = mhx.kineticReadiness || {};
    const snap = mhx.kinetic || {};
    const verified = read.threatRules === 'GENERATION_VERIFIED' && read.wfpAudit === 'BLOCK_EVENTS_OBSERVED';
    if (armed && verified) return {state: 'ok', badge: 'ARMED', metric: `${fmt(snap.blocksObserved)} WFP-Sperren · ${fmt(mhx.kineticThreatCorrelations)} Matches`};
    if (armed) return {state: 'warn', badge: 'DEGRADED', metric: `${fmt(snap.blocksObserved)} WFP-Sperren · Feed prüfen`};
    return {state: 'warn', badge: 'OBSERVE', metric: `${fmt(snap.blocksObserved)} beobachtet · ${fmt(snap.burstCandidates)} Bursts`};
  })();

  const wfpMod = (() => {
    if (!protection && !mhx) return unknown(failed(PATH.status), unavailableText);
    const fw = Boolean(protection && protection.Firewall);
    const wfpTel = str(mhx && mhx.wfpBlockTelemetry);
    const blocks = mhx ? mhx.wfpBlockedEvents : null;
    if (!fw) return {state: 'bad', badge: 'AUS', metric: 'Windows-Firewall deaktiviert'};
    if (wfpTel === 'DEGRADED') return {state: 'warn', badge: 'DEGRADED', metric: `${fmt(blocks)} Sperren (5157) · Audit prüfen`};
    return {state: 'ok', badge: 'AKTIV', metric: `${fmt(blocks)} Sperren (5157) · Firewall an`};
  })();

  // 2. Kernel & Anti-Spyware
  const titanMod = (() => {
    if (!titan) return unknown(failed(PATH.titan), unavailableText);
    const st = str(titan.state).toUpperCase() || '—';
    const mode = str(titan.mode).toUpperCase() || st;
    const badJournal = titan.journalVerified === false;
    let state = 'warn';
    if (badJournal) state = 'bad';
    else if (st === 'PROTECTING') state = 'ok';
    else if (st === 'OBSERVING' || st === 'DEGRADED') state = 'warn';
    return {
      state,
      badge: badJournal ? 'FEHLER' : (st === 'DEGRADED' ? 'DEGRADED' : mode),
      metric: `${fmt(titan.eventCount)} Ereignisse · ${fmt(titan.openFindings)} offen`,
    };
  })();

  const spywareMod = (() => {
    const spy = v6 && v6.spyware ? v6.spyware : null;
    if (!spy) return unknown(failed(PATH.v6), unavailableText);
    const watches = [spy.byovdWatched, spy.capabilityWatch, spy.persistenceWatch, spy.lsassWatch].filter(Boolean).length;
    const mode = str(spy.mode).toUpperCase() || (spy.enabled ? 'OBSERVE' : 'AUS');
    if (!spy.enabled) return {state: 'off', badge: 'AUS', metric: 'Anti-Spyware deaktiviert'};
    if (spy.degraded) return {state: 'warn', badge: 'DEGRADED', metric: `${watches}/4 Sensoren · ${fmt(spy.findings)} Funde`};
    if (spy.activeEnforced) return {state: 'ok', badge: 'AKTIV', metric: `${watches}/4 Sensoren · ${fmt(spy.findings)} Funde`};
    return {state: 'warn', badge: mode, metric: `${watches}/4 Sensoren · ${fmt(spy.findings)} Funde`};
  })();

  const styxMod = (() => {
    const styx = v6 && v6.styx ? v6.styx : null;
    if (!styx) return unknown(failed(PATH.v6), unavailableText);
    const mode = str(styx.mode).toUpperCase() || (styx.enabled ? 'OBSERVE' : 'AUS');
    if (!styx.enabled || mode === 'OFF') return {state: 'off', badge: 'AUS', metric: 'Egress-Sensor deaktiviert'};
    if (styx.degraded) return {state: 'warn', badge: 'DEGRADED', metric: `${fmt(styx.flowsTracked)} Flows · ${fmt(styx.incidentTotal)} Vorfälle`};
    if (styx.enforcing && styx.wfpActive) return {state: 'ok', badge: 'ENFORCE', metric: `${fmt(styx.wfpFilterCount)} WFP-Filter · ${fmt(styx.flowsTracked)} Flows`};
    if (styx.enforcing) return {state: 'ok', badge: 'ENFORCE', metric: `${fmt(styx.flowsTracked)} Flows · ${fmt(styx.incidentTotal)} Vorfälle`};
    return {state: 'warn', badge: mode, metric: `${fmt(styx.flowsTracked)} Flows · ${fmt(styx.incidentTotal)} Vorfälle`};
  })();

  const containmentMod = (() => {
    if (!symbiosis) return unknown(failed(PATH.symbiosis), unavailableText);
    const enabled = Boolean(symbiosis.enabled);
    const oracle = Boolean(symbiosis.oracleAvailable);
    const activeC = finite(symbiosis.activeContainments) ?? 0;
    const totalC = finite(symbiosis.totalContainments) ?? 0;
    if (!enabled) return {state: 'warn', badge: 'AUS', metric: 'Defender-Symbiose nicht aktiv'};
    return {
      state: oracle ? 'ok' : 'warn',
      badge: activeC > 0 ? `${activeC} ISOLIERT` : 'BEREIT',
      metric: `${oracle ? 'Scan-Oracle bereit' : 'Scan-Oracle fehlt'} · ${fmt(totalC)} gesamt`,
    };
  })();

  const appControlMod = (() => {
    if (!mhx) return unknown(failed(PATH.status), unavailableText);
    const raw = str(mhx.appControl) || '—';
    const kernel = Boolean(mhx.kernelEnforcement);
    const upper = raw.toUpperCase();
    const state = kernel || upper.includes('ENFORC') ? 'ok' : (upper.includes('AUDIT') || upper.includes('GUARD') ? 'warn' : 'neutral');
    return {
      state,
      badge: kernel ? 'ENFORCE' : (upper.slice(0, 10) || '—'),
      metric: kernel ? 'Kernel-Enforcement aktiv' : `Modus: ${raw}`,
    };
  })();

  const wafMod = (() => {
    if (!waf) return unknown(failed(PATH.waf), unavailableText);
    if (!waf.enabled) return {state: 'off', badge: 'AUS', metric: `Optional · ${fmt(waf.ruleCount)} Regeln geladen`};
    if (waf.error || !waf.listening) return {state: 'warn', badge: 'DEGRADED', metric: waf.error ? str(waf.error) : 'Listener nicht aktiv'};
    const mode = str(waf.mode).toUpperCase() || 'AKTIV';
    return {
      state: mode === 'BLOCK' || mode === 'ENFORCE' ? 'ok' : 'warn',
      badge: mode,
      metric: `${fmt(waf.requestsTotal)} Anfragen · ${fmt(waf.blockedTotal)} geblockt`,
    };
  })();

  // 3. Vertrauen & Plattform
  const tiMod = (() => {
    if (!ti) return unknown(failed(PATH.ti) && failed(PATH.status), unavailableText);
    const st = str(ti.state).toUpperCase() || '—';
    const ready = finite(ti.blockingFeedsReady);
    const total = finite(ti.blockingFeedsTotal);
    const ind = ti.indicators;
    const feedInfo = ready !== null && total !== null ? `${ready}/${total} Block-Feeds` : 'Feeds geladen';
    const err = str(ti.error);
    if (st === 'CURRENT' && tiVerified && !err) return {state: 'ok', badge: 'AKTUELL', metric: `${fmt(ind)} Indikatoren · ${feedInfo}`};
    if (err || st === 'FAILED' || st === 'ERROR') return {state: 'bad', badge: 'FEHLER', metric: `${fmt(ind)} Indikatoren · Sync fehlgeschlagen`};
    return {state: 'warn', badge: tiVerified ? st : 'PRÜFEN', metric: `${fmt(ind)} Indikatoren · ${feedInfo}`};
  })();

  const fimMod = (() => {
    if (!integrity) return unknown(failed(PATH.integrity) && failed(PATH.status), unavailableText);
    if (!integrity.enabled) return {state: 'off', badge: 'AUS', metric: 'Dateiintegrität deaktiviert'};
    const st = str(integrity.state).toUpperCase() || '—';
    const changes = sumOf(integrity.added, integrity.modified, integrity.deleted) ?? 0;
    const running = Boolean(integrity.running) || st === 'SCANNING';
    let state = 'warn';
    if (st === 'FAILED') state = 'bad';
    else if (running) state = 'ok';
    else if (st === 'DEGRADED' || changes > 0) state = 'warn';
    else if (st === 'VERIFIED' || st === 'BASELINE_CREATED' || st === 'SCHEDULED') state = 'ok';
    const badge = running ? 'SCAN' : (st === 'BASELINE_CREATED' ? 'BASELINE' : (st === 'VERIFIED' ? 'OK' : st));
    return {
      state,
      badge,
      metric: `${fmt(integrity.filesHashed)} Dateien · ${fmt(changes)} Änderungen`,
    };
  })();

  const hardeningMod = (() => {
    if (!protection) return unknown(failed(PATH.status), unavailableText);
    const activeCount = CONTROL_KEYS.filter((k) => k === 'Defender' ? Boolean(protection.Defender && protection.DefenderService) : Boolean(protection[k])).length;
    const total = CONTROL_KEYS.length;
    const pct = Math.round((activeCount / total) * 100);
    return {
      state: pct >= 85 ? 'ok' : (pct >= 60 ? 'warn' : 'bad'),
      badge: `${pct}%`,
      metric: `${activeCount}/${total} Windows-Kontrollen aktiv`,
    };
  })();

  const evidenceMod = (() => {
    if (!evidence && !titan && !v6) return unknown(failed(PATH.evidence), unavailableText);
    const total = evidence ? finite(evidence.total) : null;
    const journalOk = titan ? titan.journalVerified !== false : null;
    const witnessStatus = v6 && v6.witness ? str(v6.witness.status).toUpperCase() : '';
    const state = journalOk === false ? 'bad' : (journalOk === true || total !== null ? 'ok' : 'neutral');
    return {
      state,
      badge: journalOk === false ? 'FEHLER' : (witnessStatus === 'CONNECTED' ? 'WITNESS' : 'HMAC'),
      metric: `${fmt(total)} Einträge${witnessStatus && witnessStatus !== 'DISABLED' ? ` · Witness ${witnessStatus}` : ''}`,
    };
  })();

  const guardianMod = (() => {
    if (!guardian) return unknown(failed(PATH.guardian), unavailableText);
    const enabled = Boolean(guardian.config && guardian.config.enabled);
    if (!enabled) return {state: 'off', badge: 'AUS', metric: 'Optional · PQC Read-Only Companion'};
    if (guardian.listen_error || !guardian.listening) return {state: 'warn', badge: 'DEGRADED', metric: str(guardian.listen_error) || 'Listener nicht aktiv'};
    const conn = finite(guardian.connected_count) ?? 0;
    return {state: 'ok', badge: 'AKTIV', metric: `${conn} verbunden · ML-DSA-87 TLS 1.3`};
  })();

  const systemMod = (() => {
    if (!status) return unknown(failed(PATH.status), unavailableText);
    const netTel = str(mhx && mhx.networkTelemetry) || '—';
    const ver = str(status.version) || '—';
    const ok = mhx && Boolean(mhx.realtime);
    return {
      state: ok ? 'ok' : 'warn',
      badge: ok ? 'ONLINE' : 'PRÜFEN',
      metric: `v${ver} · Netzwerk ${netTel}`,
    };
  })();

  return {
    groups: [
      {
        id: 'core',
        title: 'Kernabwehr',
        sub: 'Echtzeitschutz, Firewall & Korrelation',
        items: [
          make('defender', 'protection', 'shield', 'Microsoft Defender', defenderMod),
          make('amsi', 'sentinel', 'bolt', 'AMSI Shield', amsiMod),
          make('mhx', 'xdr', 'xdr', 'MHX XDR', mhxMod),
          make('sentinel', 'sentinel', 'sentinel', 'Sentinel / Killerdom', sentinelMod),
          make('kinetic', 'kinetic', 'kinetic', 'Kinetic Defense', kineticMod),
          make('wfp', 'network', 'network', 'Firewall / WFP', wfpMod),
        ],
      },
      {
        id: 'kernel',
        title: 'Kernel & Anti-Spyware',
        sub: 'Integrität, Egress & Isolation',
        items: [
          make('titan', 'titan', 'titan', 'Titan Integrity', titanMod),
          make('spyware', 'v6', 'spy', 'V6 Anti-Spyware', spywareMod),
          make('styx', 'v6', 'styx', 'StyX Egress', styxMod),
          make('containment', 'xdr', 'lock', 'Prozess-Isolation', containmentMod),
          make('appcontrol', 'hardening', 'cells', 'App Control / WDAC', appControlMod),
          make('waf', 'waf', 'waf', 'Windows L7 / WAF', wafMod, true),
        ],
      },
      {
        id: 'trust',
        title: 'Vertrauen & Plattform',
        sub: 'Feeds, Härtung, Evidenz & Companion',
        items: [
          make('threatintel', 'threat-intel', 'intel', 'Threat Intelligence', tiMod),
          make('fim', 'integrity', 'fim', 'Dateiintegrität (FIM)', fimMod),
          make('hardening', 'hardening', 'hard', 'Systemhärtung', hardeningMod),
          make('evidence', 'evidence', 'witness', 'Evidenz-Ledger', evidenceMod),
          make('guardian', 'guardian', 'guardian', 'Guardian-App', guardianMod, true),
          make('system', 'system', 'system', 'Dienst & Control Plane', systemMod),
        ],
      },
    ],
    tiVerified,
    controlRatio: protection ? `${CONTROL_KEYS.filter((k) => k === 'Defender' ? Boolean(protection.Defender && protection.DefenderService) : Boolean(protection[k])).length} / ${CONTROL_KEYS.length}` : '—',
  };
}

export function buildHomeModel({details = {}, formatNumber, now = Date.now()}) {
  const num = typeof formatNumber === 'function' ? formatNumber : (v) => String(v);
  const fmt = (value) => {
    const n = finite(value);
    return n === null ? '—' : num(n);
  };
  const entry = (path) => (details && Object.prototype.hasOwnProperty.call(details, path) ? details[path] : null);
  const get = (path) => {
    const item = entry(path);
    return item && item.ok === true ? item.data : null;
  };
  const failed = (path) => {
    const item = entry(path);
    return Boolean(item && item.ok === false);
  };
  const unavailableText = 'Quelle nicht erreichbar';

  const status = get(PATH.status);
  const mhx = status && status.mhx ? status.mhx : null;
  const titan = get(PATH.titan);
  const v6 = get(PATH.v6);
  const evidence = get(PATH.evidence);
  const notificationsRaw = get(PATH.notifications);
  const events = Array.isArray(notificationsRaw) ? notificationsRaw.slice(0, 5) : [];

  const {groups, tiVerified, controlRatio} = buildModuleGroups({get, failed, fmt, unavailableText});
  const allItems = groups.flatMap((g) => g.items);

  // Exclude intentionally disabled optional modules (e.g. default-off Guardian/WAF)
  // and still-unknown sources from penalizing the active protection percentage.
  const evaluated = allItems.filter((item) => {
    if (item.optional && item.state === 'off') return false;
    return item.state === 'ok' || item.state === 'warn' || item.state === 'bad';
  });
  const okCount = evaluated.filter((item) => item.state === 'ok').length;
  const warnCount = evaluated.filter((item) => item.state === 'warn').length;
  const badCount = evaluated.filter((item) => item.state === 'bad').length;
  const offOptionalCount = allItems.filter((item) => item.optional && item.state === 'off').length;

  const hasData = Object.keys(details || {}).some((k) => details[k]?.ok === true);
  const failedCount = Object.keys(details || {}).filter((k) => details[k]?.ok === false).length;
  const coverage = evaluated.length > 0 ? Math.round((okCount / evaluated.length) * 100) : null;

  let overall = 'neutral';
  if (hasData) {
    if (badCount > 0) overall = 'bad';
    else if (warnCount > 0) overall = 'warn';
    else if (okCount > 0) overall = 'ok';
  }

  const verdictMap = {
    ok: {
      pill: 'GESCHÜTZT',
      ring: 'GESCHÜTZT',
      title: 'Alle aktiven Schutzschichten sind bereit.',
      desc: offOptionalCount > 0
        ? `Lokale Abwehr läuft ohne kritische Lücken. ${offOptionalCount} optionale Module sind bewusst deaktiviert.`
        : 'Lokale Abwehr, Telemetrie und Evidenz-Kette sind ohne kritische Lücken aktiv.',
    },
    warn: {
      pill: 'TEILWEISE GESCHÜTZT',
      ring: 'PRÜFEN',
      title: 'Schutz aktiv, aber einzelne Punkte prüfen.',
      desc: 'Mindestens ein Modul arbeitet eingeschränkt, im Observe-Modus oder wartet auf Verifikation.',
    },
    bad: {
      pill: 'EINGESCHRÄNKT',
      ring: 'KRITISCH',
      title: 'Wichtige Schutzschicht benötigt sofortige Prüfung.',
      desc: 'Ein Kernmodul meldet einen Fehler oder ist deaktiviert. Details stehen in den offenen Hinweisen.',
    },
    neutral: {
      pill: 'STATUS WIRD GELADEN',
      ring: 'LADEND',
      title: 'Schutzlage wird aus der Control Plane ermittelt.',
      desc: 'Es werden ausschließlich reale, lokal gemessene Modulzustände ohne Platzhalter angezeigt.',
    },
  };
  const copy = verdictMap[overall] || verdictMap.neutral;

  const platform = status ? str(status.platform) || 'Windows' : '';
  const version = status ? str(status.version) : '';
  const mode = mhx ? str(mhx.protectionMode).toUpperCase() : '';
  const nodeMeta = [platform, version ? `v${version}` : '', mode].filter(Boolean).join(' · ');

  const blockedTotal = mhx ? sumOf(mhx.eventsBlocked, mhx.wfpBlockedEvents) : null;
  const evidenceKpi = (() => {
    if (titan && titan.journalVerified === false) return 'FEHLER';
    if (titan && titan.journalVerified === true) return 'VERIFIZIERT';
    if (evidence && finite(evidence.total) !== null) return `${fmt(evidence.total)} Eintr.`;
    return '—';
  })();

  const findItem = (id) => allItems.find((item) => item.id === id);
  const byIdState = (id) => findItem(id)?.state || 'neutral';
  const chain = [
    {step: '01', name: 'Perimeter / WFP', view: 'kinetic', state: byIdState('wfp'), metric: mhx ? `${fmt(mhx.wfpBlockedEvents)} Sperren` : '—'},
    {step: '02', name: 'Defender & AMSI', view: 'protection', state: byIdState('defender'), metric: findItem('amsi')?.badge || '—'},
    {step: '03', name: 'MHX & Sentinel', view: 'xdr', state: byIdState('mhx'), metric: mhx ? `${fmt(mhx.eventsEvaluated)} geprüft` : '—'},
    {step: '04', name: 'Titan Integrity', view: 'titan', state: byIdState('titan'), metric: titan ? `${fmt(titan.openFindings)} offen` : '—'},
    {step: '05', name: 'V6 & StyX', view: 'v6', state: byIdState('spyware') === 'bad' || byIdState('styx') === 'bad' ? 'bad' : (byIdState('spyware') === 'ok' && byIdState('styx') === 'ok' ? 'ok' : (byIdState('spyware') === 'off' && byIdState('styx') === 'off' ? 'off' : 'warn')), metric: v6 && v6.styx ? `${fmt(v6.styx.flowsTracked)} Flows` : '—'},
    {step: '06', name: 'Evidenz & PQC', view: 'evidence', state: byIdState('evidence'), metric: evidence ? `${fmt(evidence.total)} Einträge` : '—'},
  ];

  const gaps = [];
  for (const item of allItems) {
    if (item.state === 'bad' || item.state === 'warn') {
      gaps.push({
        state: item.state,
        title: item.name,
        text: `${item.badge} · ${item.metric}`,
        view: item.view,
      });
    }
  }
  if (!tiVerified && status && !gaps.some((g) => g.title === 'Threat Intelligence')) {
    gaps.push({
      state: 'warn',
      title: 'Threat Intelligence',
      text: 'WFP-Generation noch nicht verifiziert',
      view: 'threat-intel',
    });
  }
  if (failedCount > 0) {
    gaps.push({
      state: 'warn',
      title: 'Teilweise Telemetrie',
      text: `${failedCount} Abfrage(n) konnten nicht geladen werden`,
      view: 'system',
    });
  }

  return {
    hasData,
    overall,
    verdict: copy.pill,
    ringLabel: copy.ring,
    title: copy.title,
    desc: copy.desc,
    coverage,
    nodeMeta,
    kpis: {
      modules: evaluated.length > 0 ? `${okCount} / ${evaluated.length}` : '—',
      blocked: fmt(blockedTotal),
      controls: controlRatio,
      evidence: evidenceKpi,
    },
    chain,
    groups,
    gaps,
    clean: gaps.length === 0 && hasData ? {
      state: overall === 'ok' ? 'ok' : 'neutral',
      title: overall === 'ok' ? 'Keine offenen Schutzlücken' : 'Keine akuten Warnungen',
      desc: overall === 'ok'
        ? 'Alle überwachten Windows-Schichten melden einen gesunden Zustand.'
        : 'Einzelne optionale Module sind deaktiviert oder warten auf Daten.',
    } : null,
    events,
    now,
  };
}

export function formatRelativeTime(iso, now = Date.now()) {
  const then = Date.parse(String(iso || ''));
  if (!Number.isFinite(then) || then <= 0) return '—';
  const diff = Math.max(0, Math.floor((now - then) / 1000));
  if (diff < 60) return `vor ${diff} s`;
  if (diff < 3600) return `vor ${Math.floor(diff / 60)} min`;
  if (diff < 86400) return `vor ${Math.floor(diff / 3600)} h`;
  return `vor ${Math.floor(diff / 86400)} d`;
}
