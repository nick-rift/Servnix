'use strict';

/**
 * rbac.js – Rollen & Berechtigungen (fail-closed).
 *
 * Zwei Rollen: 'admin' (voller Zugriff) und 'readonly' (nur lesen). Die Pruefung
 * ist bewusst restriktiv: unbekannte Rollen oder Methoden erhalten KEINEN Zugriff.
 */

const ROLES = Object.freeze({
  admin: { label: 'Administrator', canWrite: true },
  readonly: { label: 'Nur-Lesen', canWrite: false },
});

const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** Ist die Rolle gueltig? */
function isRole(role) {
  return Object.prototype.hasOwnProperty.call(ROLES, role);
}

/**
 * Darf diese Rolle eine Anfrage mit dieser HTTP-Methode ausfuehren?
 * fail-closed: ohne gueltige Rolle -> false; schreibende Methode -> nur admin.
 */
function can(role, method) {
  if (!isRole(role)) return false;
  const m = String(method || '').toUpperCase();
  if (READ_METHODS.has(m)) return true;        // Lesen: beide Rollen
  if (!m) return false;                         // keine Methode -> verweigern
  return ROLES[role].canWrite === true;         // Schreiben: nur admin
}

/** Explizite Schreibrechte-Abfrage (fail-closed). */
function canWrite(role) {
  return isRole(role) && ROLES[role].canWrite === true;
}

module.exports = { ROLES, isRole, can, canWrite, READ_METHODS };
