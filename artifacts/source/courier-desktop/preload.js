'use strict';

const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('courier', {
  listNotes: () => ipcRenderer.invoke('notes:list'),
  saveNote: (note) => ipcRenderer.invoke('notes:save', note),
  deleteNote: (id) => ipcRenderer.invoke('notes:delete', id),
  syncNotes: () => ipcRenderer.invoke('notes:sync'),
  exportNote: (id) => ipcRenderer.invoke('notes:export', id),
  getSettings: () => ipcRenderer.invoke('settings:get'),
  setSettings: (settings) => ipcRenderer.invoke('settings:set', settings),
  checkForUpdates: () => ipcRenderer.invoke('updates:check'),
  openExternal: (url) => ipcRenderer.invoke('shell:open-external', url),
  clearCache: () => ipcRenderer.invoke('app:clear-cache'),
});
