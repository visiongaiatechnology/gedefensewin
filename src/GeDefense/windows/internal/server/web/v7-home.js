// STATUS: DIAMANT VGT SUPREME
'use strict';

// GeDefense Windows V7 graphical overview controller (#home).
// Renders live module status via safe DOM APIs only (zero innerHTML,
// zero inline styles, zero external URLs). Legacy telemetry/map/traffic
// dashboard stays intact under data-page="statistic" (#statistic).

import {api} from './api.js';
import {byId, formatNumber, setText} from './dom.js';
import {HOME_ENDPOINTS, buildHomeModel, formatRelativeTime} from './v7-home-data.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const RING_RADIUS = 62;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

let inflight = null;
let loaded = false;
let lastDetails = {};
let lastSignature = '';
let onNavigate = null;
let onOpenNotifications = null;
let bound = false;

const ICONS = {
  shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z',
  bolt: 'M13 2L3 14h9l-1 8 10-12h-9l1-8z',
  xdr: 'M22 12h-4l-3 9L9 3l-3 9H2',
  sentinel: 'M12 3l7 3v6c0 4.2-2.9 7.4-7 9-4.1-1.6-7-4.8-7-9V6zM9 12l2.2 2.2L15.5 10',
  kinetic: 'M13 3L5 14h5l-1 7 8-11h-5z',
  network: 'M12 5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM5 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM19 20a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 5v5M10.5 12L6.5 16M13.5 12l4 4',
  titan: 'M12 2.2l8 4.2v7.2c0 4.6-3.4 8.1-8 9.4-4.6-1.3-8-4.8-8-9.4V6.4z',
  spy: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zm11-3a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
  styx: 'M3 7c3.5 0 3.5 5 7 5s3.5-5 7-5M3 17c3.5 0 3.5-5 7-5s3.5 5 7 5',
  lock: 'M3 11h18v11H3zM7 11V7a5 5 0 0 1 10 0v4',
  cells: 'M3 3h8v8H3zM13 3h8v8h-8zM3 13h8v8H3zM13 13h8v8h-8z',
  waf: 'M22 3H2l8 9.46V19l4 2v-8.54L22 3z',
  intel: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12zm0 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
  fim: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71',
  hard: 'M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5',
  witness: 'M12 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12zm-2.8 6l2 2 3.6-3.6M8 15.6L7 22l5-3 5 3-1-6.4',
  guardian: 'M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM12 18h.01',
  system: 'M4 6h16v12H4zM8 21h8M12 18v3',
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

function makeIcon(name) {
  const svg = svgEl('svg', {viewBox: '0 0 24 24', class: 'v7h-icon', 'aria-hidden': 'true'});
  svg.appendChild(svgEl('path', {d: ICONS[name] || ICONS.shield}));
  return svg;
}

function navigate(view) {
  if (!view) return;
  if (typeof onNavigate === 'function') onNavigate(view);
}

function renderHero(model) {
  const booting = !loaded && !model.hasData;
  const hero = byId('v7HomeHero');
  if (hero) hero.className = `v7h-hero is-${booting ? 'neutral' : model.overall}`;
  setText('v7HomeScore', model.coverage === null ? '—' : `${model.coverage}%`);
  setText('v7HomeScoreLabel', booting ? 'LADEND' : model.ringLabel);
  const progress = byId('v7HomeRingProgress');
  if (progress) {
    const offset = model.coverage === null
      ? RING_CIRCUMFERENCE
      : RING_CIRCUMFERENCE * (1 - model.coverage / 100);
    progress.setAttribute('stroke-dashoffset', offset.toFixed(2));
  }
  const pill = byId('v7HomeVerdictPill');
  if (pill) {
    pill.className = `v7h-state-pill is-${booting ? 'neutral' : model.overall}`;
    pill.textContent = booting ? 'STATUS WIRD GELADEN' : model.verdict;
  }
  setText('v7HomeNodeMeta', model.nodeMeta);
  setText('v7HomeVerdict', booting ? 'Schutzlage wird aus der Control Plane ermittelt.' : model.title);
  setText('v7HomeSummary', booting ? '' : model.desc);
  setText('v7HomeKpiModules', model.kpis.modules);
  setText('v7HomeKpiBlocked', model.kpis.blocked);
  setText('v7HomeKpiControls', model.kpis.controls);
  setText('v7HomeKpiEvidence', model.kpis.evidence);
}

function renderChain(model) {
  const host = byId('v7HomeChain');
  if (!host) return;
  const nodes = [];
  model.chain.forEach((stage, index) => {
    const btn = el('button', `v7h-stage is-${stage.state}`);
    btn.type = 'button';
    const top = el('div', 'v7h-stage-top');
    top.append(el('span', 'v7h-stage-step', stage.step), el('i', 'v7h-dot'));
    btn.append(top, el('strong', '', stage.name), el('small', '', stage.metric));
    btn.addEventListener('click', () => navigate(stage.view));
    nodes.push(btn);
    if (index < model.chain.length - 1) nodes.push(el('span', 'v7h-chain-arrow', '›'));
  });
  host.replaceChildren(...nodes);
}

function renderModules(model) {
  const host = byId('v7HomeModules');
  if (!host) return;
  const columns = model.groups.map((group) => {
    const card = el('div', 'v7h-group');
    const head = el('div', 'v7h-group-head');
    const box = el('div');
    box.append(el('h3', '', group.title), el('p', '', group.sub));

    const evaluated = group.items.filter((i) => !(i.optional && i.state === 'off') && i.state !== 'neutral');
    const okCount = evaluated.filter((i) => i.state === 'ok').length;
    const hasBad = evaluated.some((i) => i.state === 'bad');
    const ratioTone = evaluated.length === 0 ? 'is-neutral' : (hasBad ? 'is-bad' : (okCount === evaluated.length ? 'is-ok' : 'is-warn'));
    const ratio = el('span', `v7h-group-ratio ${ratioTone}`, evaluated.length ? `${okCount}/${evaluated.length}` : '—');
    head.append(box, ratio);

    const list = el('div', 'v7h-mod-list');
    group.items.forEach((item) => {
      const btn = el('button', `v7h-mod is-${item.state}`);
      btn.type = 'button';
      btn.dataset.moduleId = item.id;
      btn.addEventListener('click', () => navigate(item.view));
      const iconWrap = el('span', 'v7h-mod-icon');
      iconWrap.appendChild(makeIcon(item.icon));
      const copy = el('span', 'v7h-mod-text');
      copy.append(el('strong', '', item.name), el('small', '', item.metric));
      const badge = el('span', `v7h-mod-badge is-${item.state}`, item.badge);
      btn.append(iconWrap, copy, badge);
      list.appendChild(btn);
    });

    card.append(head, list);
    return card;
  });
  host.replaceChildren(...columns);
}

function renderGaps(model) {
  const host = byId('v7HomeGaps');
  if (!host) return;
  if (model.gaps.length) {
    const list = el('div', 'v7h-gap-list');
    model.gaps.forEach((gap) => {
      const row = el('div', `v7h-gap is-${gap.state}`);
      const copy = el('div', 'v7h-gap-copy');
      copy.append(el('strong', '', gap.title), el('small', '', gap.text));
      const btn = el('button', 'v7h-gap-btn', 'Öffnen');
      btn.type = 'button';
      btn.addEventListener('click', () => navigate(gap.view));
      row.append(copy, btn);
      list.appendChild(row);
    });
    host.replaceChildren(list);
    return;
  }
  if (model.clean) {
    const clean = el('div', `v7h-clean is-${model.clean.state}`);
    const dot = el('i', 'v7h-dot');
    const copy = el('div');
    copy.append(el('strong', '', model.clean.title), el('small', '', model.clean.desc));
    clean.append(dot, copy);
    host.replaceChildren(clean);
    return;
  }
  host.replaceChildren(el('p', 'muted', 'Statusdaten werden geladen …'));
}

function renderEvents(model) {
  const host = byId('v7HomeEvents');
  if (!host) return;
  if (!model.events.length) {
    const empty = el('li', 'v7h-ev is-info');
    const body = el('div', 'v7h-ev-body');
    body.append(el('strong', '', 'Keine aktuellen Benachrichtigungen'), el('small', '', 'Neue Alarme, Blockierungen und Änderungen erscheinen hier automatisch.'));
    empty.append(el('i', 'v7h-dot'), body, el('time', '', '—'));
    host.replaceChildren(empty);
    return;
  }
  const items = model.events.map((ev) => {
    const sev = String(ev?.severity || 'info').toLowerCase();
    const row = el('li', `v7h-ev is-${sev}`);
    const body = el('div', 'v7h-ev-body');
    body.append(
      el('strong', '', ev?.title || ev?.kind || 'Ereignis'),
      el('small', '', ev?.detail || ev?.kind || ''),
    );
    const time = el('time', '', formatRelativeTime(ev?.timestampUtc, model.now));
    if (ev?.timestampUtc) time.setAttribute('datetime', String(ev.timestampUtc));
    row.append(el('i', 'v7h-dot'), body, time);
    return row;
  });
  host.replaceChildren(...items);
}

function renderHome(details = lastDetails) {
  const model = buildHomeModel({details, formatNumber, now: Date.now()});
  const sig = JSON.stringify({
    model,
    minute: Math.floor(Date.now() / 60000),
    loaded,
  });
  if (sig === lastSignature) return;
  lastSignature = sig;
  renderHero(model);
  renderChain(model);
  renderModules(model);
  renderGaps(model);
  renderEvents(model);
}

function setRefreshBusy(busy) {
  const btn = byId('v7HomeRefresh');
  if (!btn) return;
  btn.disabled = Boolean(busy);
  btn.setAttribute('aria-busy', busy ? 'true' : 'false');
}

export function bindHome({navigate: navFn, openNotifications} = {}) {
  if (typeof navFn === 'function') onNavigate = navFn;
  if (typeof openNotifications === 'function') onOpenNotifications = openNotifications;
  if (bound) return;
  bound = true;
  byId('v7HomeRefresh')?.addEventListener('click', () => {
    void loadHome({force: true});
  });
  byId('v7HomeOpenStatistic')?.addEventListener('click', () => navigate('statistic'));
  byId('v7HomeOpenProtection')?.addEventListener('click', () => navigate('protection'));
  byId('v7HomeOpenNotifications')?.addEventListener('click', () => {
    if (typeof onOpenNotifications === 'function') onOpenNotifications();
  });
}

export async function loadHome({force = false} = {}) {
  if (inflight) return inflight;
  if (!loaded || force) setRefreshBusy(true);
  if (!loaded) renderHome({});
  inflight = (async () => {
    try {
      const settled = await Promise.allSettled(HOME_ENDPOINTS.map((path) => api(path)));
      const next = {};
      settled.forEach((result, index) => {
        const path = HOME_ENDPOINTS[index];
        next[path] = result.status === 'fulfilled'
          ? {ok: true, data: result.value}
          : {ok: false, error: result.reason};
      });
      lastDetails = next;
      loaded = true;
    } finally {
      inflight = null;
      setRefreshBusy(false);
      renderHome(lastDetails);
    }
  })();
  return inflight;
}
