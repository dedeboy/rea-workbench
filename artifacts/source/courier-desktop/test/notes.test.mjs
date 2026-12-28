import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const { slugify, mergeRemoteNotes, buildNotePayload, toMarkdown } = require('../lib/notes.js');

test('slugify normalizes titles', () => {
  assert.equal(slugify('Release Notes — v1.4!'), 'release-notes-v1-4');
  assert.equal(slugify('   '), 'untitled');
});

test('mergeRemoteNotes keeps newest copy', () => {
  const local = [{ id: 'a', title: 'Old', updatedAt: '2024-01-01T00:00:00.000Z', dirty: true }];
  const remote = [{ id: 'a', title: 'New', updatedAt: '2024-02-01T00:00:00.000Z' }];
  const merged = mergeRemoteNotes(local, remote);
  assert.equal(merged[0].title, 'New');
  assert.equal(merged[0].dirty, false);
});

test('buildNotePayload and markdown export', () => {
  const payload = buildNotePayload({ id: 'n1', title: 'Hello', body: 'Body', tags: ['work'] });
  assert.deepEqual(payload.tags, ['work']);
  assert.match(toMarkdown({ title: 'Hello', body: 'Body', tags: ['work'] }), /^# Hello\n\n#work\n\nBody\n$/);
});
