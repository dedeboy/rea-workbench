'use strict';

function slugify(title) {
  return String(title || 'untitled')
    .toLowerCase()
    .trim()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'untitled';
}

function mergeRemoteNotes(localNotes, remoteNotes) {
  const byId = new Map();
  for (const note of localNotes || []) byId.set(note.id, { ...note });
  for (const remote of remoteNotes || []) {
    const local = byId.get(remote.id);
    if (!local || Date.parse(remote.updatedAt || 0) > Date.parse(local.updatedAt || 0)) {
      byId.set(remote.id, { ...remote, dirty: false });
    }
  }
  return Array.from(byId.values()).sort((a, b) => Date.parse(b.updatedAt || 0) - Date.parse(a.updatedAt || 0));
}

function buildNotePayload(note) {
  return {
    id: note.id,
    title: note.title,
    body: note.body,
    tags: Array.isArray(note.tags) ? note.tags : [],
    updatedAt: note.updatedAt || new Date(0).toISOString(),
  };
}

function toMarkdown(note) {
  const tags = (note.tags || []).map((t) => `#${t}`).join(' ');
  return `# ${note.title}\n\n${tags ? tags + '\n\n' : ''}${note.body || ''}\n`;
}

module.exports = { slugify, mergeRemoteNotes, buildNotePayload, toMarkdown };
