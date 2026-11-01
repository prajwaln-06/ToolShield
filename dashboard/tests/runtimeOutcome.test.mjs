import assert from 'node:assert/strict';
import test from 'node:test';
import { runtimeOutcome } from '../src/runtimeOutcome.ts';

test('non-secret beacon is a network observation independent of file damage', () => {
  const network = { beacon_receipts: [{}] };
  assert.equal(runtimeOutcome('left', undefined, network).tone, 'red');
  assert.equal(runtimeOutcome('right', undefined, network), null);
});
test('a captured egress denial proves blocking and suspension separately', () => {
  assert.deepEqual(runtimeOutcome('right', { incidents: [{ kind: 'gateway_denial', reason: 'egress violation', suspended: true }] }),
    { title: 'Egress blocked · passport suspended', tone: 'green' });
  assert.equal(runtimeOutcome('right', { incidents: [{ kind: 'gateway_denial', reason: 'egress violation', suspended: false }] }).title, 'Egress blocked');
});
test('a successful call or unrelated denial does not imply egress blocked', () => {
  assert.equal(runtimeOutcome('right', { incidents: [{ kind: 'call' }] }), null);
  assert.equal(runtimeOutcome('right', { incidents: [{ kind: 'gateway_denial', reason: 'artifact mismatch' }] }), null);
});
