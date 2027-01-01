'use strict';
// Login-Logik (CSP-sicher, keine Inline-Skripte). Sendet Passwort + optional
// MFA an /api/auth/login; bei Erfolg Weiterleitung aufs Dashboard.
// Sprache wie im Dashboard: gespeicherte Wahl (servnix-lang), sonst Browser.
(function () {
  const T = {
    de: { title: 'Anmeldung', sub: 'Melde dich am Security-Dashboard an.', secure: 'Geschützte Server-Anmeldung', securityHint: 'Passwort und MFA-Code werden nur an diesen Servnix-Server gesendet.', user: 'Benutzername', pass: 'Passwort', mfa: 'MFA- oder Wiederherstellungscode',
      submit: 'Anmelden', pageTitle: 'Servnix · Anmeldung', failed: 'Anmeldung fehlgeschlagen.', mfaRequired: 'MFA-Code erforderlich.', mfaInvalid: 'MFA- bzw. Wiederherstellungscode ungültig.',
      mfaReplay: 'Dieser MFA-Code wurde bereits verwendet. Bitte den nächsten Code abwarten.', tooMany: 'Zu viele Fehlversuche. Bitte später erneut versuchen.', network: 'Verbindungsfehler. Bitte erneut versuchen.', langBtn: 'English' },
    en: { title: 'Sign in', sub: 'Sign in to the security dashboard.', secure: 'Protected server sign-in', securityHint: 'Your password and MFA code are sent only to this Servnix server.', user: 'Username', pass: 'Password', mfa: 'MFA or recovery code',
      submit: 'Sign in', pageTitle: 'Servnix · Sign in', failed: 'Sign-in failed.', mfaRequired: 'MFA code required.', mfaInvalid: 'MFA or recovery code invalid.',
      mfaReplay: 'This MFA code was already used. Please wait for the next code.', tooMany: 'Too many failed attempts. Please try again later.', network: 'Connection error. Please try again.', langBtn: 'Deutsch' },
  };
  let lang = null;
  try { lang = localStorage.getItem('servnix-lang'); } catch { /* egal */ }
  if (lang !== 'de' && lang !== 'en') lang = (navigator.language || 'en').toLowerCase().startsWith('de') ? 'de' : 'en';
  const t = (k) => T[lang][k];
  document.documentElement.lang = lang;
  document.title = t('pageTitle');
  document.querySelectorAll('[data-t]').forEach((el) => { el.textContent = t(el.dataset.t); });
  const langBtn = document.getElementById('loginLang');
  if (langBtn) {
    langBtn.textContent = t('langBtn');
    langBtn.addEventListener('click', () => { try { localStorage.setItem('servnix-lang', lang === 'de' ? 'en' : 'de'); } catch { /* egal */ } location.reload(); });
  }

  const form = document.getElementById('loginForm');
  const errBox = document.getElementById('loginError');
  const mfaField = document.getElementById('mfaField');
  const btn = document.getElementById('loginBtn');

  function showError(msg) {
    errBox.textContent = msg;
    errBox.classList.remove('hidden');
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errBox.classList.add('hidden');
    btn.disabled = true;
    const body = {
      username: document.getElementById('username').value,
      password: document.getElementById('password').value,
      mfa: document.getElementById('mfa').value || undefined,
    };
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        window.location.href = '/';
        return;
      }
      if (res.status === 429) showError(t('tooMany'));
      else if (data.mfaRequired) {
        mfaField.classList.remove('hidden');
        document.getElementById('mfa').focus();
        showError(data.reason === 'mfa-replay' ? t('mfaReplay') : body.mfa ? t('mfaInvalid') : t('mfaRequired'));
      } else showError(t('failed'));
    } catch (err) {
      showError(t('network'));
    } finally {
      btn.disabled = false;
    }
  });
})();
