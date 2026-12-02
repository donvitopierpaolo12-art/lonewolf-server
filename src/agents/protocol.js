const crypto = require('crypto');
const eventBus = require('../events/eventBus');

// NOTA: la governance viene richiesta LAZILMENTE dentro send() per evitare la
// dipendenza circolare stateStore -> protocol -> governance -> stateStore.

// PROTOCOLLO DI COMUNICAZIONE TRA AGENTI (Fase 9, esteso in Fase 15.5).
// Ogni messaggio ha una busta standardizzata: message ID, sender, recipient,
// tipo whitelisted, correlation ID opzionale, timestamp, dimensione payload.
// Controlli: mittente registrato e abilitato nella governance, tipo consentito
// dalla whitelist, payload entro il limite dimensionale, deduplicazione dei
// message ID (finestra), tracciamento completo (audit) e ancore di integrita.

const MAX_PAYLOAD_BYTES = 8192;
const MAX_DEDUPE_ENTRIES = 500;

const HANDLERS = {
  core: new Map(),
  guard: new Map(),
  analyst: new Map(),
  developer: new Map(),
  researcher: new Map(),
  planner: new Map()
};

const ALLOWED = new Map([
  ['core', new Set(['integrity_request', 'task_assign'])],
  ['guard', new Set(['threat_report', 'digest', 'integrity_result'])],
  ['analyst', new Set(['task_result'])],
  ['developer', new Set(['task_result'])],
  ['researcher', new Set(['task_result'])],
  ['planner', new Set(['task_result'])]
]);

// PERMESSI GRANULARI (Fase 15.1): ogni tipo di messaggio richiede un permesso
// esplicito in governance, oltre all'abilitazione del mittente. Il mapping
// rispecchia i permessi dichiarati in permissions.js.
const TYPE_PERMISSIONS = new Map([
  ['task_assign', 'assign_tasks'],
  ['task_result', 'reply_to_core'],
  ['threat_report', 'report_to_core'],
  ['integrity_request', 'query_guard_integrity'],
  ['integrity_result', 'log_activity'],
  ['digest', 'log_activity']
]);

const comms = [];
const seenMessageIds = new Set(); // deduplicazione (finestra)

const anchor = { seq: 0, hash: '0'.repeat(64) };

function anchorRegistry(seq, hash) {
  if (seq >= anchor.seq) {
    anchor.seq = seq;
    anchor.hash = hash;
  }
}

function currentAnchor() {
  return { seq: anchor.seq, hash: anchor.hash };
}

function record(to, from, type, accepted, extra = {}) {
  comms.unshift({
    ts: new Date().toISOString(),
    from,
    to,
    type,
    accepted,
    messageId: extra.messageId || null,
    correlationId: extra.correlationId || null,
    bytes: extra.bytes || 0,
    reason: extra.reason || null
  });
  if (comms.length > 100) comms.pop();
}

function send(from, to, type, payload = {}, options = {}) {
  const governance = require('./governance'); // lazy: evita il ciclo con stateStore
  const envelope = {
    messageId:
      typeof options.messageId === 'string' && options.messageId.length <= 100
        ? options.messageId
        : crypto.randomUUID(),
    correlationId:
      typeof options.correlationId === 'string' && options.correlationId.length <= 100 ? options.correlationId : null,
    senderId: from,
    recipientId: to,
    type,
    ts: new Date().toISOString()
  };

  // Autenticazione/autorizzazione del mittente via governance con PERMESSO
  // GRANULARE: l'agente deve essere registrato, abilitato, non revocato e avere
  // il permesso specifico per il tipo di messaggio (assertAllowed, fail-closed;
  // identita non contraffatabile: la busta e costruita lato server, mai
  // passata dal client).
  const requiredPermission = TYPE_PERMISSIONS.get(type) || 'log_activity';
  const govCheck = governance.assertAllowed(from, requiredPermission);
  if (!govCheck.ok) {
    record(to, from, type, false, { ...envelope, reason: govCheck.reason });
    return { accepted: false, reason: govCheck.reason };
  }

  // Anche il DESTINATARIO deve essere un agente noto e abilitato: un agente
  // disattivato o revocato non riceve messaggi.
  if (!governance.isEnabled(to)) {
    record(to, from, type, false, { ...envelope, reason: 'destinatario non abilitato nella governance' });
    return { accepted: false, reason: 'destinatario non abilitato nella governance' };
  }

  // Deduplicazione: lo stesso message ID non puo essere consegnato due volte.
  if (seenMessageIds.has(envelope.messageId)) {
    record(to, from, type, false, { ...envelope, reason: 'messaggio duplicato' });
    return { accepted: false, reason: 'messaggio duplicato (messageId gia consegnato)' };
  }
  seenMessageIds.add(envelope.messageId);
  if (seenMessageIds.size > MAX_DEDUPE_ENTRIES) {
    // Finestra: si rimuove il piu vecchio (primo inserito).
    seenMessageIds.delete(seenMessageIds.values().next().value);
  }

  // Limite dimensionale del payload.
  let bytes = 0;
  try {
    bytes = Buffer.byteLength(JSON.stringify(payload || {}));
  } catch (err) {
    record(to, from, type, false, { ...envelope, reason: 'payload non serializzabile' });
    return { accepted: false, reason: 'payload non serializzabile' };
  }
  if (bytes > MAX_PAYLOAD_BYTES) {
    record(to, from, type, false, { ...envelope, bytes, reason: 'payload oltre il limite' });
    return { accepted: false, reason: `payload troppo grande (${bytes} > ${MAX_PAYLOAD_BYTES} byte)` };
  }

  // Validazione strutturale del payload: oggetto piano, con taskId per i
  // messaggi di task (anti-injection sui campi usati dal routing).
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    record(to, from, type, false, { ...envelope, reason: 'payload non conforme allo schema' });
    return { accepted: false, reason: 'payload non conforme allo schema (oggetto richiesto)' };
  }
  if (
    (type === 'task_assign' || type === 'task_result') &&
    (typeof payload.taskId !== 'string' || payload.taskId.length === 0 || payload.taskId.length > 200)
  ) {
    record(to, from, type, false, { ...envelope, bytes, reason: 'taskId mancante o non valido' });
    return { accepted: false, reason: 'payload non conforme allo schema (taskId richiesto)' };
  }

  const recipients = HANDLERS[to];
  const allowedTypes = ALLOWED.get(from);

  if (!recipients || !allowedTypes) {
    record('nessuno', from, type, false, { ...envelope, bytes });
    return { accepted: false, reason: 'mittente o destinatario non registrato' };
  }
  if (!allowedTypes.has(type)) {
    record(to, from, type, false, { ...envelope, bytes });
    return { accepted: false, reason: `messaggio "${type}" non consentito per "${from}"` };
  }

  const handler = recipients.get(type);
  if (!handler) {
    record(to, from, type, false, { ...envelope, bytes });
    return { accepted: false, reason: `nessun gestore attivo per "${type}"` };
  }

  governance.track(from, `messaggio ${type} -> ${to}`);
  record(to, from, type, true, { ...envelope, bytes });
  eventBus.publish('agents', {
    scope: 'comm',
    from,
    to,
    type,
    messageId: envelope.messageId
  });

  try {
    handler(payload, from);
    return { accepted: true, messageId: envelope.messageId, correlationId: envelope.correlationId };
  } catch (err) {
    record(to, from, `${type}:error`, false, { ...envelope, bytes, reason: err.message });
    return { accepted: false, reason: err.message };
  }
}

function register(agent, type, handler) {
  if (!HANDLERS[agent]) throw new Error(`agente "${agent}" non registrato`);
  HANDLERS[agent].set(type, handler);
}

function unregisterAll(agent) {
  if (HANDLERS[agent]) HANDLERS[agent].clear();
}

function recent(n = 20) {
  return comms.slice(0, n);
}

function count() {
  return comms.length;
}

module.exports = { send, register, unregisterAll, recent, count, anchorRegistry, currentAnchor };
