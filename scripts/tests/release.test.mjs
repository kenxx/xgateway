import assert from 'node:assert/strict';
import { test } from 'node:test';
import { versionCommit } from '../release/source.mjs';
import { releaseMode } from '../release/mode.mjs';

const latest = 'd'.repeat(40);
const bump = 'c'.repeat(40);
const old = 'b'.repeat(40);
const revision = version => JSON.stringify({ version });

function gitFixture(args) {
  if (args[0] === 'log') return [latest, bump, old].join('\n');
  switch (args[1]) {
    case `${latest}:package.json`:
    case `${latest}^1:package.json`:
    case `${bump}:package.json`: return revision('0.2.0');
    case `${bump}^1:package.json`:
    case `${old}:package.json`: return revision('0.1.9');
    default: throw new Error('Missing history');
  }
}

test('release source stays on the version bump despite later main changes', () => {
  assert.equal(versionCommit('0.2.0', gitFixture), bump);
});

test('missing version or parent never guesses a release source', () => {
  assert.throws(() => versionCommit('0.3.0', gitFixture), /Cannot locate/);
  assert.throws(() => versionCommit('0.1.9', gitFixture), /Cannot verify/);
});

test('Changesets mode exposes the actual planned version without bumping files', () => {
  assert.deepEqual(releaseMode({ changesets: [{id: 'patch'}], releases: [{name: 'xgateway', newVersion: '0.2.0'}] }, '0.1.9'),
    { has_changesets: true, version: '0.2.0' });
  assert.deepEqual(releaseMode({ changesets: [], releases: [] }, '0.2.0'), { has_changesets: false, version: '0.2.0' });
  assert.throws(() => releaseMode({ changesets: [], releases: [{name: 'other', newVersion: '1.0.0'}] }, '0.2.0'), /Invalid/);
});
