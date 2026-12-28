'use strict';

const list = document.getElementById('notes');
const composer = document.getElementById('composer');

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
}

function renderNotes(notes) {
  list.innerHTML = notes.map((n) => `<li data-id="${escapeHtml(n.id)}"><strong>${escapeHtml(n.title)}</strong><p>${escapeHtml((n.body || '').slice(0, 140))}</p></li>`).join('');
}

async function refresh() {
  renderNotes(await window.courier.listNotes());
}

composer.addEventListener('submit', async (event) => {
  event.preventDefault();
  const title = document.getElementById('title').value;
  const body = document.getElementById('body').value;
  await window.courier.saveNote({ id: crypto.randomUUID(), title, body, tags: [] });
  composer.reset();
  await refresh();
});

document.getElementById('sync').addEventListener('click', async () => {
  await window.courier.syncNotes();
  await refresh();
});

refresh();
