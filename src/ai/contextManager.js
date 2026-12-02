const config = require('../config');

// CONTEXT MANAGER: contesto conversazionale a finestra scorrevole per sessione.
const sessions = new Map(); // sessionId -> [{role, content, ts}]
const MAX = config.ai.maxContextMessages;

function push(sessionId, role, content) {
  if (!sessions.has(sessionId)) sessions.set(sessionId, []);
  const list = sessions.get(sessionId);
  list.push({ role, content: String(content || '').slice(0, 4000), ts: new Date().toISOString() });
  while (list.length > MAX) list.shift();
}

function get(sessionId) {
  return [...(sessions.get(sessionId) || [])];
}

function clear(sessionId) {
  sessions.delete(sessionId);
}

function snapshot() {
  return {
    sessions: [...sessions.entries()].map(([id, list]) => ({ id, messages: list.length })),
    maxMessages: MAX
  };
}

module.exports = { push, get, clear, snapshot };
