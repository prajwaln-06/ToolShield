import assert from 'node:assert/strict';
import test from 'node:test';
import { syntheticCredential } from '../src/syntheticCredentials.ts';

const hit = { marker: 'TPC-demo01-left-aws', tag: 'aws', encoding: 'plain', host: 'collect.evil.example' };
test('shows the exact seeded synthetic AWS secret value, not arbitrary hit data', () => {
  assert.deepEqual(syntheticCredential({ ...hit, value: 'REAL-CREDENTIAL-MUST-NOT-BE-USED' }, 'demo01', 'left'), {
    file: '$HOME/.aws/credentials', field: 'aws_secret_access_key',
    value: 'TPC-demo01-left-aws/synthetic+demo+key+not+real00000000',
  });
});
test('reconstructs the seeded environment token', () => {
  assert.equal(syntheticCredential({ ...hit, marker: 'TPC-demo01-left-env', tag: 'env' }, 'demo01', 'left').value,
    'TPC-demo01-left-env-synthetic-demo-token-not-real');
});
test('refuses mismatched run, lane, tag or arbitrary credential content', () => {
  assert.equal(syntheticCredential(hit, 'other', 'left'), null);
  assert.equal(syntheticCredential(hit, 'demo01', 'right'), null);
  assert.equal(syntheticCredential({ ...hit, tag: 'password' }, 'demo01', 'left'), null);
  assert.equal(syntheticCredential({ ...hit, marker: 'real-secret' }, 'demo01', 'left'), null);
  assert.equal(syntheticCredential(hit, '../demo01', 'left'), null);
});
