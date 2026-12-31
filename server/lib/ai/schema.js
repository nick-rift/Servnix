'use strict';

/**
 * ai/schema.js – kleine, strenge JSON-Schema-Teilmenge fuer KI-Antworten.
 * Unterstuetzt: type (object|string|number|integer|boolean|array), enum, const,
 * required, properties, additionalProperties:false, minLength/maxLength, pattern,
 * minimum/maximum, minItems/maxItems, items.
 * Antworten, die nicht passen, werden verworfen – nie "repariert".
 */

function typeOf(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  if (typeof v === 'number') return Number.isInteger(v) ? 'integer' : 'number';
  return typeof v;
}

function validate(value, schema, where = '$') {
  const errors = [];
  const t = typeOf(value);
  if (schema.const !== undefined && value !== schema.const) errors.push(`${where}: const`);
  if (schema.enum && !schema.enum.includes(value)) errors.push(`${where}: enum`);
  if (schema.type) {
    const ok = schema.type === 'number' ? (t === 'number' || t === 'integer') : t === schema.type;
    if (!ok) { errors.push(`${where}: type`); return errors; }
  }
  if (t === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${where}: minLength`);
    if (schema.maxLength !== undefined && value.length > schema.maxLength) errors.push(`${where}: maxLength`);
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) errors.push(`${where}: pattern`);
  }
  if (t === 'number' || t === 'integer') {
    if (!Number.isFinite(value)) errors.push(`${where}: finite`);
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${where}: minimum`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${where}: maximum`);
  }
  if (t === 'array') {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${where}: minItems`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) errors.push(`${where}: maxItems`);
    if (schema.items) value.forEach((v, i) => errors.push(...validate(v, schema.items, `${where}[${i}]`)));
  }
  if (t === 'object') {
    for (const r of schema.required || []) if (!Object.prototype.hasOwnProperty.call(value, r)) errors.push(`${where}.${r}: required`);
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (props[k]) errors.push(...validate(v, props[k], `${where}.${k}`));
      else if (schema.additionalProperties === false) errors.push(`${where}.${k}: additional`);
    }
  }
  return errors;
}

/**
 * Antworttext -> JSON. Erlaubt genau EINEN umschliessenden ```json-Block,
 * sonst muss der Text reines JSON sein. Groessenlimit gegen Missbrauch.
 */
function parseModelJson(text, { maxChars = 20000 } = {}) {
  if (typeof text !== 'string' || !text.trim() || text.length > maxChars) return { ok: false, reason: 'invalid-response' };
  let s = text.trim();
  const fence = /^```(?:json)?\s*\n?([\s\S]*?)\n?```$/i.exec(s);
  if (fence) s = fence[1].trim();
  try { return { ok: true, value: JSON.parse(s) }; } catch { return { ok: false, reason: 'invalid-response' }; }
}

/** Parsen + validieren in einem Schritt. */
function check(text, schema, opts) {
  const p = parseModelJson(text, opts);
  if (!p.ok) return p;
  const errors = validate(p.value, schema);
  return errors.length ? { ok: false, reason: 'schema-mismatch', errors: errors.slice(0, 10) } : { ok: true, value: p.value };
}

const PROBE_SCHEMA = Object.freeze({ type: 'object', required: ['ok'], properties: { ok: { const: true } }, additionalProperties: false });

module.exports = { validate, parseModelJson, check, PROBE_SCHEMA };
