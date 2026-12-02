const config = require('../config');

// CONTEXT MANAGER: contesto conversazionale a finestra scorrevole per sessione.
// Il numero di sessioni è limitato (config.ai.maxSessions, default 200) con
// eviction LRU deterministica: l'uso aggiorna la posizione (Map ordinate per
// inserimento) e al superamento del limite viene eliminata la sessione meno
// recentemente utilizzata. Nessun timer né listener: l'eviction avviene solo
// al momento dell'uso.
const sessions = new Map(); // sessionId -> [{role, content, ts}] (ordine = LRU)
const MAX = config.ai.maxContextMessages;
const MAX_SESSIONS = Number(config.ai.maxSessions) || 200;

function isValidSessionId(sessionId) {
  return typeof sessionId === 'string' && sessionId.length > 0 && sessionId.length <= 200;
}

function touch(sessionId) {
  // Aggiorna la posizione LRU della sessione (ultima = più recente).
  const list = sessions.get(sessionId);
  if (!list) return null;
  sessions.delete(sessionId);
  sessions.set(sessionId, list);
  return list;
}

function evictLRU() {
  // Elimina la sessione meno recentemente utilizzata finché rientriamo nel limite.
  while (sessions.size > MAX_SESSIONS) {
    const oldest = sessions.keys().next().value;
    sessions.delete(oldest);
  }
}

function push(sessionId, role, content) {
  if (!isValidSessionId(sessionId)) return;
  let list = touch(sessionId);
  if (!list) {
    list = [];
    sessions.set(sessionId, list);
  }
  list.push({ role, content: String(content || '').slice(0, 4000), ts: new Date().toISOString() });
  while (list.length > MAX) list.shift();
  evictLRU(); // non elimina mai la sessione corrente: touch() l'ha già spostata in fondo
}

function get(sessionId) {
  if (!isValidSessionId(sessionId)) return [];
  touch(sessionId); // anche la lettura conta come utilizzo (LRU)
  return [...(sessions.get(sessionId) || [])];
}

function clear(sessionId) {
  if (!isValidSessionId(sessionId)) return;
  sessions.delete(sessionId);
}

function snapshot() {
  return {
    sessions: [...sessions.entries()].map(([id, list]) => ({ id, messages: list.length })),
    maxMessages: MAX,
    maxSessions: MAX_SESSIONS,
    activeSessions: sessions.size
  };
}

module.exports = { push, get, clear, snapshot };
