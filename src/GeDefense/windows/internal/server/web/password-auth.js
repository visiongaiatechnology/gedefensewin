// STATUS: DIAMANT VGT SUPREME
'use strict';

// Operator password unlock (#authDialog) and configuration panel (#system).
// Plaintext passwords are never stored in browser storage, cookies, or logs.

import {
  clearOperatorToken,
  configureOperatorPassword,
  getPasswordStatus,
  loginWithPassword,
  logoutSession,
} from './api.js';
import {byId, formatTime, setBusy, setText, toast} from './dom.js';

let bound = false;
let currentPwStatus = {configured: false, requireOnOpen: false, lockedOutSeconds: 0, minLength: 10};

function setPanelFeedback(text, bad = false) {
  const el = byId('pwPanelFeedback');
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

function setAuthDialogFeedback(text, bad = true) {
  const el = byId('authDialogFeedback');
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

function applyPanelState(status) {
  currentPwStatus = status || {configured: false, requireOnOpen: false, lockedOutSeconds: 0, minLength: 10};
  const badge = byId('pwStateBadge');
  if (badge) {
    if (!currentPwStatus.configured) {
      badge.textContent = 'NICHT EINGERICHTET';
      badge.className = 'status-pill warn';
    } else if (currentPwStatus.requireOnOpen) {
      badge.textContent = 'PASSWORT AKTIV · SPERRE AN';
      badge.className = 'status-pill good';
    } else {
      badge.textContent = 'PASSWORT AKTIV';
      badge.className = 'status-pill info';
    }
  }
  const currentWrap = byId('pwCurrentWrap');
  if (currentWrap) currentWrap.hidden = !currentPwStatus.configured;
  const requireToggle = byId('pwRequireOnOpen');
  if (requireToggle) requireToggle.checked = currentPwStatus.configured ? Boolean(currentPwStatus.requireOnOpen) : true;
  const disableBtn = byId('pwDisableBtn');
  if (disableBtn) disableBtn.disabled = !currentPwStatus.configured;
  const updated = byId('pwUpdatedNote');
  if (updated) {
    updated.textContent = currentPwStatus.configured && currentPwStatus.updatedUtc
      ? `Zuletzt geändert: ${formatTime(currentPwStatus.updatedUtc)}`
      : 'Noch kein Passwort gesetzt. Der Hintergrundschutz läuft unabhängig davon immer weiter.';
  }
}

export async function prepareAuthDialog() {
  let status = {configured: false, requireOnOpen: false, lockedOutSeconds: 0, minLength: 10};
  try {
    status = await getPasswordStatus();
  } catch {
    /* keep fallback */
  }
  currentPwStatus = status;
  const pwWrap = byId('authPasswordSection');
  const pwHint = byId('authSetupHint');
  const fallback = byId('authKeyFallback');
  const pwSubmit = byId('authPasswordSubmit');
  const pwInput = byId('operatorPassword');
  setAuthDialogFeedback('');
  if (pwInput) pwInput.value = '';

  if (status.configured) {
    if (pwWrap) pwWrap.hidden = false;
    if (pwHint) pwHint.hidden = true;
    if (fallback) fallback.open = false;
    if (pwSubmit) pwSubmit.disabled = false;
    setText('authCopy', 'Gib dein Operator-Passwort ein, um die Oberfläche zu entsperren. Der Hintergrundschutz läuft durchgehend weiter.');
    if (status.lockedOutSeconds > 0) {
      setAuthDialogFeedback(`Zu viele Fehlversuche. Gesperrt für ${status.lockedOutSeconds} Sekunden.`, true);
    } else if (status.corrupt) {
      setAuthDialogFeedback('Passwort-Speicher nicht lesbar. Bitte Notfall-Zugang (Operator-Key) nutzen.', true);
    }
    if (pwInput) globalThis.setTimeout(() => pwInput.focus(), 50);
  } else {
    if (pwWrap) pwWrap.hidden = true;
    if (pwHint) pwHint.hidden = false;
    if (fallback) fallback.open = true;
    setText('authCopy', 'Noch kein Operator-Passwort eingerichtet. Starte die Oberfläche über GeDefense Security Center und lege unter System ein Passwort fest — oder nutze den Notfall-Zugang.');
  }
  return status;
}

export async function loadPasswordPanel() {
  try {
    const status = await getPasswordStatus();
    applyPanelState(status);
  } catch {
    /* ignore silent refresh failures */
  }
}

async function handleSavePassword() {
  const btn = byId('pwSaveBtn');
  const currentPassword = String(byId('pwCurrent')?.value || '');
  const newPassword = String(byId('pwNew')?.value || '');
  const confirmPassword = String(byId('pwConfirm')?.value || '');
  const requireOnOpen = Boolean(byId('pwRequireOnOpen')?.checked);
  const minLen = Number(currentPwStatus.minLength || 10);

  setPanelFeedback('');
  if (newPassword === '' && currentPwStatus.configured) {
    // Only update requireOnOpen toggle
    setBusy(btn, true, 'Speichere …');
    try {
      const updated = await configureOperatorPassword({action: 'update', currentPassword, requireOnOpen});
      applyPanelState(updated);
      if (byId('pwCurrent')) byId('pwCurrent').value = '';
      const msg = requireOnOpen
        ? 'Sperre beim Öffnen aktiviert.'
        : 'Sperre beim Öffnen deaktiviert.';
      setPanelFeedback(msg, false);
      toast(msg, 'good');
    } catch (error) {
      setPanelFeedback(error?.message || 'Speichern fehlgeschlagen.', true);
    } finally {
      setBusy(btn, false);
    }
    return;
  }
  if (newPassword.length < minLen) {
    setPanelFeedback(`Passwort muss mindestens ${minLen} Zeichen lang sein.`, true);
    return;
  }
  if (newPassword !== confirmPassword) {
    setPanelFeedback('Neues Passwort und Bestätigung stimmen nicht überein.', true);
    return;
  }
  setBusy(btn, true, 'Speichere …');
  try {
    const updated = await configureOperatorPassword({
      action: 'set',
      currentPassword,
      newPassword,
      requireOnOpen,
    });
    applyPanelState(updated);
    if (byId('pwCurrent')) byId('pwCurrent').value = '';
    if (byId('pwNew')) byId('pwNew').value = '';
    if (byId('pwConfirm')) byId('pwConfirm').value = '';
    const msg = 'Operator-Passwort gespeichert (scrypt RFC 7914). Andere Browser-Sitzungen wurden abgemeldet.';
    setPanelFeedback(msg, false);
    toast(msg, 'good');
  } catch (error) {
    setPanelFeedback(error?.message || 'Passwort konnte nicht gespeichert werden.', true);
  } finally {
    setBusy(btn, false);
  }
}

async function handleDisablePassword() {
  const btn = byId('pwDisableBtn');
  const currentPassword = String(byId('pwCurrent')?.value || '');
  setPanelFeedback('');
  setBusy(btn, true, 'Entferne …');
  try {
    const updated = await configureOperatorPassword({action: 'disable', currentPassword});
    applyPanelState(updated);
    if (byId('pwCurrent')) byId('pwCurrent').value = '';
    if (byId('pwNew')) byId('pwNew').value = '';
    if (byId('pwConfirm')) byId('pwConfirm').value = '';
    setPanelFeedback('Operator-Passwort entfernt.', false);
    toast('Operator-Passwort entfernt.', 'good');
  } catch (error) {
    setPanelFeedback(error?.message || 'Passwort konnte nicht entfernt werden.', true);
  } finally {
    setBusy(btn, false);
  }
}

export function bindPasswordAuth({onUnlocked, onLocked} = {}) {
  if (bound) return;
  bound = true;

  byId('authPasswordSubmit')?.addEventListener('click', async event => {
    event.preventDefault();
    const input = byId('operatorPassword');
    const pw = String(input?.value || '');
    const btn = byId('authPasswordSubmit');
    if (!pw) {
      setAuthDialogFeedback('Bitte Operator-Passwort eingeben.', true);
      return;
    }
    setBusy(btn, true, 'Prüfe …');
    setAuthDialogFeedback('');
    try {
      await loginWithPassword(pw);
      if (input) input.value = '';
      clearOperatorToken();
      byId('authDialog')?.close();
      toast('Oberfläche entsperrt.', 'good');
      if (typeof onUnlocked === 'function') await onUnlocked();
    } catch (error) {
      if (input) input.value = '';
      setAuthDialogFeedback(error?.message || 'Falsches Operator-Passwort.', true);
    } finally {
      setBusy(btn, false);
    }
  });

  byId('pwSaveBtn')?.addEventListener('click', () => { void handleSavePassword(); });
  byId('pwDisableBtn')?.addEventListener('click', () => { void handleDisablePassword(); });
  byId('systemLockUi')?.addEventListener('click', async () => {
    try {
      await logoutSession();
    } catch {
      /* session already ended */
    }
    clearOperatorToken();
    toast('Oberfläche gesperrt. Hintergrundschutz läuft weiter.', 'info');
    if (typeof onLocked === 'function') await onLocked();
  });
}
