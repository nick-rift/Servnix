'use strict';
// Login-Logik (CSP-sicher, keine Inline-Skripte). Sendet Passwort + optional
// MFA an /api/auth/login; bei Erfolg Weiterleitung aufs Dashboard.
(function () {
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
      if (data.mfaRequired) {
        mfaField.classList.remove('hidden');
        document.getElementById('mfa').focus();
        showError(data.error || 'MFA-Code erforderlich.');
      } else {
        showError(data.error || 'Anmeldung fehlgeschlagen.');
      }
    } catch (err) {
      showError('Verbindungsfehler. Bitte erneut versuchen.');
    } finally {
      btn.disabled = false;
    }
  });
})();
