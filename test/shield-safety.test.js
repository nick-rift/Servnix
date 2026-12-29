'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const guard = require('../server/guard');

test('Servnix Shield bleibt ohne ausdrueckliches Opt-in im Monitor-Modus', () => {
  const previous = process.env.SHIELD_AUTO;
  delete process.env.SHIELD_AUTO;
  try {
    assert.equal(guard.shieldConfig().auto, false);
    process.env.SHIELD_AUTO = 'false';
    assert.equal(guard.shieldConfig().auto, false);
    process.env.SHIELD_AUTO = 'true';
    assert.equal(guard.shieldConfig().auto, true);
  } finally {
    if (previous === undefined) delete process.env.SHIELD_AUTO;
    else process.env.SHIELD_AUTO = previous;
  }
});
