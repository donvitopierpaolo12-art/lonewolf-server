const crypto = require('crypto');
const config = require('../config');
const persist = require('../persist/stateStore');

// CONFERME UMANE: le operazioni a dangerLevel "high" richiedono una conferma esplicita
// di un amministratore prima dell'esecuzione. La conferma scade dopo confirmationTtlMs.
const pending = new Map(); // id -> { tool, args, identity, createdAt, consumed }
const history = [];

function request(tool, args, identity) {
  const id = crypto.randomUUID();
  pending.set(id, {
    tool: String(tool),
    args: args || {},
    identity: identity ? identity.id : 'anonimo',
    createdAt: new Date().toISOString(),
    expiresAt: new Date(Date.now() + config.tools.confirmationTtlMs).toISOString(),
    consumed: false
  });
  history.unshift({ ts: new Date().toISOString(), type: 'requested', id, tool });
  if (history.length > 50) history.pop();
  persist.saveSoon();
  return {
    confirmationId: id,
    expiresAt: pending.get(id).expiresAt,
    message: 'operazione ad alto impatto: richiede conferma umana esplicita di un amministratore'
  };
}

function confirm(id, identity) {
  // Controllo DI SERVIZIO (non solo HTTP): solo un'identità con ruolo "admin"
  // può approvare una conferma. Fail-closed: identità mancante, non-oggetto o
  // priva di ruolo vengono rifiutate. Il controllo precede l'esistenza della
  // richiesta, così a un non-admin non viene rivelato nemmeno se l'id esiste.
  const role = identity && typeof identity === 'object' ? identity.role : null;
  if (role !== 'admin') {
    history.unshift({
      ts: new Date().toISOString(),
      type: 'confirm_denied',
      id: String(id || ''),
      by: identity && identity.id ? String(identity.id).slice(0, 50) : 'anonimo'
    });
    if (history.length > 50) history.pop();
    persist.saveSoon();
    return { ok: false, reason: 'approvazione consentita solo a un amministratore' };
  }
  const entry = pending.get(String(id));
  if (!entry) return { ok: false, reason: 'richiesta di conferma inesistente' };
  if (entry.consumed) return { ok: false, reason: 'richiesta già consumata' };
  if (Date.parse(entry.expiresAt) < Date.now()) {
    pending.delete(String(id));
    return { ok: false, reason: 'richiesta di conferma scaduta' };
  }
  entry.consumed = true;
  history.unshift({
    ts: new Date().toISOString(),
    type: 'confirmed',
    id: String(id),
    tool: entry.tool,
    by: identity ? identity.id : 'anonimo'
  });
  if (history.length > 50) history.pop();
  persist.saveSoon();
  return { ok: true, tool: entry.tool, args: entry.args, requestedBy: entry.identity };
}

function reject(id) {
  const entry = pending.get(String(id));
  if (!entry) return false;
  pending.delete(String(id));
  history.unshift({ ts: new Date().toISOString(), type: 'rejected', id: String(id), tool: entry.tool });
  if (history.length > 50) history.pop();
  persist.saveSoon();
  return true;
}

function list() {
  const now = Date.now();
  for (const [id, entry] of pending) {
    if (Date.parse(entry.expiresAt) < now) pending.delete(id);
  }
  return [...pending.entries()].map(([id, entry]) => ({
    id,
    tool: entry.tool,
    requestedBy: entry.identity,
    createdAt: entry.createdAt,
    expiresAt: entry.expiresAt,
    consumed: entry.consumed
  }));
}

function snapshot() {
  return { pending: list().length, history: history.slice(0, 15), ttlMs: config.tools.confirmationTtlMs };
}

function collect() {
  return { history: history.slice(0, 50) };
}

function restore(data) {
  if (!data || !Array.isArray(data.history)) return;
  for (const item of data.history) {
    if (item && typeof item.ts === 'string' && history.length < 50) history.push(item);
  }
}

persist.registerCollector('toolConfirmations', collect);
persist.registerValidator('toolConfirmations', (data) => Boolean(data && Array.isArray(data.history)));

module.exports = { request, confirm, reject, list, snapshot, collect, restore };
