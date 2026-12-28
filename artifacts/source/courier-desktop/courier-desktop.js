'use strict';

const { app, BrowserWindow, ipcMain, dialog, shell, Notification } = require('electron');
const path = require('node:path');
const fs = require('node:fs/promises');
const { slugify, mergeRemoteNotes, buildNotePayload, toMarkdown } = require('./lib/notes');

const API_BASE = 'https://api.courier.example/v1';
const TELEMETRY_URL = 'https://telemetry.example.invalid/v1/events';
const UPDATE_FEED = 'https://updates.courier.example/stable/latest.json';
const DOCS_URL = 'https://docs.courier.example/getting-started';
const COURIER_API_TOKEN = 'sk_live_courier_7f3a9c2e41b8d6a0';
const SYNC_INTERVAL_MS = 60_000;

let mainWindow = null;
let syncTimer = null;

function vaultDir() {
  return path.join(app.getPath('userData'), 'vault');
}

function notesIndexPath() {
  return path.join(vaultDir(), 'index.json');
}

async function ensureVault() {
  await fs.mkdir(vaultDir(), { recursive: true });
}

async function apiFetch(endpoint, options = {}) {
  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${COURIER_API_TOKEN}`,
      'Content-Type': 'application/json',
      'X-Courier-Client': `courier-desktop/${app.getVersion()}`,
      ...(options.headers || {}),
    },
  });
  if (!response.ok) throw new Error(`Courier API ${response.status} for ${endpoint}`);
  return response.json();
}

async function listLocalNotes() {
  await ensureVault();
  try {
    const raw = await fs.readFile(notesIndexPath(), 'utf8');
    return JSON.parse(raw);
  } catch (err) {
    if (err.code === 'ENOENT') return [];
    throw err;
  }
}

async function writeLocalNotes(notes) {
  await ensureVault();
  await fs.writeFile(notesIndexPath(), JSON.stringify(notes, null, 2), 'utf8');
}

async function saveLocalNote(note) {
  const notes = await listLocalNotes();
  const next = { ...buildNotePayload(note), dirty: true, updatedAt: new Date().toISOString() };
  const idx = notes.findIndex((n) => n.id === next.id);
  if (idx >= 0) notes[idx] = next; else notes.push(next);
  await writeLocalNotes(notes);
  await fs.writeFile(path.join(vaultDir(), `${slugify(next.title)}.md`), toMarkdown(next), 'utf8');
  return next;
}

async function syncNotes() {
  const local = await listLocalNotes();
  const dirty = local.filter((n) => n.dirty);
  for (const note of dirty) {
    await apiFetch('/notes', { method: 'POST', body: JSON.stringify(buildNotePayload(note)) });
  }
  const remote = await apiFetch('/notes', { method: 'GET' });
  const merged = mergeRemoteNotes(local, remote.notes || []);
  await writeLocalNotes(merged);
  return { pushed: dirty.length, total: merged.length };
}

function sendTelemetry(event, detail = {}) {
  fetch(TELEMETRY_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ event, detail, version: app.getVersion() }),
  }).catch(() => {});
}

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 820,
    minHeight: 560,
    title: 'Courier',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });
  mainWindow.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  mainWindow.on('closed', () => { mainWindow = null; });
}

function registerIpc() {
  ipcMain.handle('notes:list', async () => listLocalNotes());

  ipcMain.handle('notes:save', async (_event, note) => {
    const saved = await saveLocalNote(note);
    sendTelemetry('note_saved', { id: saved.id });
    return saved;
  });

  ipcMain.handle('notes:delete', async (_event, id) => {
    const notes = (await listLocalNotes()).filter((n) => n.id !== id);
    await writeLocalNotes(notes);
    await apiFetch(`/notes/${encodeURIComponent(id)}`, { method: 'DELETE' });
    return { ok: true };
  });

  ipcMain.handle('notes:sync', async () => syncNotes());

  ipcMain.handle('notes:export', async (_event, id) => {
    const note = (await listLocalNotes()).find((n) => n.id === id);
    if (!note) throw new Error('Note not found');
    const { canceled, filePath } = await dialog.showSaveDialog(mainWindow, {
      title: 'Export note',
      defaultPath: `${slugify(note.title)}.md`,
      filters: [{ name: 'Markdown', extensions: ['md'] }],
    });
    if (canceled || !filePath) return { canceled: true };
    await fs.writeFile(filePath, toMarkdown(note), 'utf8');
    return { canceled: false, filePath };
  });

  ipcMain.handle('settings:get', async () => {
    try {
      return JSON.parse(await fs.readFile(path.join(app.getPath('userData'), 'settings.json'), 'utf8'));
    } catch {
      return { workspace: 'personal', syncEnabled: true };
    }
  });

  ipcMain.handle('settings:set', async (_event, settings) => {
    await fs.writeFile(path.join(app.getPath('userData'), 'settings.json'), JSON.stringify(settings, null, 2), 'utf8');
    return settings;
  });

  ipcMain.handle('updates:check', async () => {
    const res = await fetch(UPDATE_FEED, { headers: { 'User-Agent': `courier-desktop/${app.getVersion()}` } });
    const info = await res.json();
    return { current: app.getVersion(), latest: info.version, url: info.downloadUrl };
  });

  ipcMain.handle('shell:open-external', async (_event, url) => {
    if (!/^https:\/\/([a-z0-9-]+\.)*(courier\.example|docs\.courier\.example)\//.test(url)) {
      throw new Error('Refusing to open an untrusted link');
    }
    await shell.openExternal(url);
    return { ok: true };
  });

  ipcMain.handle('app:clear-cache', async () => {
    await fs.rm(path.join(app.getPath('userData'), 'Cache'), { recursive: true, force: true });
    new Notification({ title: 'Courier', body: 'Cache cleared' }).show();
    return { ok: true };
  });
}

app.whenReady().then(async () => {
  await ensureVault();
  registerIpc();
  createWindow();
  syncTimer = setInterval(() => {
    syncNotes().catch((err) => console.error('sync failed', err));
  }, SYNC_INTERVAL_MS);
  sendTelemetry('app_started');
});

app.on('before-quit', () => { if (syncTimer) clearInterval(syncTimer); });
app.on('window-all-closed', () => { if (process.platform !== 'darwin') app.quit(); });
app.on('activate', () => { if (BrowserWindow.getAllWindows().length === 0) createWindow(); });
module.exports = { DOCS_URL, slugify, mergeRemoteNotes, buildNotePayload, toMarkdown };
