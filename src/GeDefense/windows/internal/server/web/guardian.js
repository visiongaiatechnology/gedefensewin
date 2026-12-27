// STATUS: DIAMANT VGT SUPREME
'use strict';
/**
 * GeDefense Windows V7 — Guardian Companion Sender UI.
 * Strictly DOM-safe (createElement / createElementNS only, zero innerHTML).
 * Wired directly to /api/v1/guardian/*.
 */
import {api} from './api.js';
import {byId, setText, toast} from './dom.js';

let bound = false;

function renderQR(matrix) {
  const host = byId('guardianQrContainer');
  if (!host) return;
  host.replaceChildren();
  if (!matrix || !Array.isArray(matrix.rows) || !matrix.size) {
    host.hidden = true;
    return;
  }
  const ns = 'http://www.w3.org/2000/svg';
  const pad = 2;
  const dim = matrix.size + pad * 2;
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', `0 0 ${dim} ${dim}`);
  svg.setAttribute('width', '208');
  svg.setAttribute('height', '208');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', 'Guardian Pairing QR-Code');

  const bg = document.createElementNS(ns, 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(dim));
  bg.setAttribute('height', String(dim));
  bg.setAttribute('fill', '#ffffff');
  svg.appendChild(bg);

  matrix.rows.forEach((row, y) => {
    for (let x = 0; x < row.length; x++) {
      if (row[x] === '1' || row[x] === '#') {
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', String(x + pad));
        rect.setAttribute('y', String(y + pad));
        rect.setAttribute('width', '1');
        rect.setAttribute('height', '1');
        rect.setAttribute('fill', '#0d0b11');
        svg.appendChild(rect);
      }
    }
  });
  host.appendChild(svg);
  host.hidden = false;
}

function renderClients(clients) {
  const list = byId('guardianClients');
  if (!list) return;
  list.replaceChildren();
  if (!Array.isArray(clients) || clients.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'Noch kein Guardian-Gerät gekoppelt.';
    list.appendChild(empty);
    return;
  }
  clients.forEach((c) => {
    const row = document.createElement('div');
    row.className = 'guardian-client-row';

    const info = document.createElement('div');
    const title = document.createElement('strong');
    title.textContent = c.label || c.id;
    const meta = document.createElement('small');
    meta.className = 'muted mono';
    meta.style.display = 'block';
    const state = c.connected ? 'Verbunden' : 'Getrennt';
    meta.textContent = `${c.id} · ${state} · Key ${(c.client_key_sha256 || '').slice(0, 12)}…`;
    info.append(title, meta);

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'button danger small';
    btn.textContent = 'Widerrufen';
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        await api(`/api/v1/guardian/clients/${encodeURIComponent(c.id)}/revoke`, {method: 'POST'});
        toast(`Gerät ${c.label || c.id} widerrufen.`, 'good');
        await loadGuardian();
      } catch (err) {
        toast(err?.message || 'Widerruf fehlgeschlagen.', 'bad');
        btn.disabled = false;
      }
    });

    row.append(info, btn);
    list.appendChild(row);
  });
}

export async function loadGuardian() {
  const status = await api('/api/v1/guardian/status');
  setText('guardianStateText', status.listening ? 'AKTIV · READ-ONLY' : (status.config?.enabled ? 'FEHLER' : 'DEAKTIVIERT'));
  setText('guardianNodeId', status.node_id || '---');
  setText('guardianProtocol', `${status.protocol || 'vgt-guardian-msg-v1'} · ML-DSA-87`);
  setText('guardianServerKey', (status.server_key_sha256 || '').slice(0, 24) + (status.server_key_sha256 ? '…' : ''));
  setText('guardianClientsCount', `${status.connected_count || 0} verbunden / ${(status.clients || []).length} gekoppelt`);
  setText('guardianListenError', status.listen_error || '');

  const enabled = byId('guardianEnabled');
  const listenAddr = byId('guardianListenAddr');
  const advertised = byId('guardianAdvertisedEndpoint');
  if (enabled) enabled.checked = Boolean(status.config?.enabled);
  if (listenAddr && document.activeElement !== listenAddr) listenAddr.value = status.config?.listen_addr || '0.0.0.0:9846';
  if (advertised && document.activeElement !== advertised) advertised.value = status.config?.advertised_endpoint || '';

  const pairActive = Boolean(status.pairing?.active);
  setText('guardianPairStatus', pairActive
    ? `Pairing-Fenster offen (${status.pairing.remaining_seconds}s · ${status.pairing.attempts_left} Versuche)`
    : 'Kein aktives Pairing-Fenster');

  renderClients(status.clients || []);
}

export function bindGuardian() {
  if (bound) return;
  bound = true;

  const saveBtn = byId('guardianSaveConfig');
  if (saveBtn) {
    saveBtn.addEventListener('click', async () => {
      saveBtn.disabled = true;
      try {
        await api('/api/v1/guardian/config', {
          method: 'POST',
          json: {
            enabled: Boolean(byId('guardianEnabled')?.checked),
            listen_addr: (byId('guardianListenAddr')?.value || '').trim(),
            advertised_endpoint: (byId('guardianAdvertisedEndpoint')?.value || '').trim(),
          },
        });
        toast('Guardian-Konfiguration gespeichert.', 'good');
        await loadGuardian();
      } catch (err) {
        toast(err?.message || 'Speichern fehlgeschlagen.', 'bad');
      } finally {
        saveBtn.disabled = false;
      }
    });
  }

  const pairStartBtn = byId('guardianPairStart');
  if (pairStartBtn) {
    pairStartBtn.addEventListener('click', async () => {
      pairStartBtn.disabled = true;
      try {
        const offer = await api('/api/v1/guardian/pair/start', {method: 'POST'});
        renderQR(offer.qr);
        const box = byId('guardianCompact');
        if (box) {
          box.textContent = offer.compact || '';
          box.hidden = !offer.compact;
        }
        const dlBtn = byId('guardianPairDownload');
        if (dlBtn) dlBtn.disabled = false;
        const cancelBtn = byId('guardianPairCancel');
        if (cancelBtn) cancelBtn.disabled = false;
        toast('Einmal-Pairing-Fenster (120s) geöffnet.', 'good');
        await loadGuardian();
      } catch (err) {
        toast(err?.message || 'Pairing konnte nicht gestartet werden.', 'bad');
      } finally {
        pairStartBtn.disabled = false;
      }
    });
  }

  const dlBtn = byId('guardianPairDownload');
  if (dlBtn) {
    dlBtn.addEventListener('click', async () => {
      dlBtn.disabled = true;
      try {
        const res = await fetch('/api/v1/guardian/pair/download', {credentials: 'same-origin', cache: 'no-store'});
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        const disp = res.headers.get('Content-Disposition') || '';
        const match = /filename="([a-zA-Z0-9._-]+)"/.exec(disp);
        a.download = match ? match[1] : 'guardian-pair-windows.vgtg.json';
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast('Pairing-Datei heruntergeladen.', 'good');
      } catch (err) {
        toast(err?.message || 'Download fehlgeschlagen.', 'bad');
      } finally {
        dlBtn.disabled = false;
      }
    });
  }

  const cancelBtn = byId('guardianPairCancel');
  if (cancelBtn) {
    cancelBtn.addEventListener('click', async () => {
      cancelBtn.disabled = true;
      try {
        await api('/api/v1/guardian/pair/cancel', {method: 'POST'});
        renderQR(null);
        const box = byId('guardianCompact');
        if (box) {
          box.textContent = '';
          box.hidden = true;
        }
        toast('Pairing-Fenster geschlossen.', 'good');
        await loadGuardian();
      } catch (err) {
        toast(err?.message || 'Abbruch fehlgeschlagen.', 'bad');
      }
    });
  }
}
