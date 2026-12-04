const crypto = require('crypto');
const config = require('../config');
const persist = require('../persist/stateStore');

// CONFERME UMANE — MACCHINA A STATI ESPLICITA (Fase 14).
// Stati: pending -> approved -> consumed; rami terminali: rejected, expired.
//
//   pending  : richiesta creata da un'identità (di solito operator), in attesa.
//   approved : approvata da un amministratore, autorizzazione NON ancora usata.
//   consumed : autorizzazione utilizzata con successo (una sola volta).
//   rejected : rifiutata esplicitamente da un amministratore.
//   expired  : scaduta prima dell'approvazione o dell'uso.
//
// Transizioni consentite (nessuna transizione inversa):
//   pending -> approved | rejected | expired
//   approved -> consumed | expired
//
// Separazione delle responsabilità:
//   request() : crea la richiesta (id non prevedibile), NON autorizza nulla.
//   approve()/confirm() : SOLO un amministratore approva; NON consuma, NON esegue.
//   consume() : usa l'autorizzazione una sola volta, atomicamente, verificando
//               che tool, argomenti e richiedente corrispondano alla richiesta.

const pending = new Map(); // id -> entry (stati pending/approved)
const history = []; // audit delle transizioni (cap 50)
// Cap RIGOROSO ANCHE A RUNTIME (Fase 18): prima il limite 500 era applicato
// solo al ripristino; la creazione poteva far crescere la mappa senza tetto.
const MAX_PENDING = 500;

// Pulizia delle richieste scadute (pending E approved): le approvate scadute
// non sono piu' utilizzabili e non devono accumularsi in memoria.
function purgeExpired() {
  const scadute = [];
  for (const [id, entry] of pending) {
    if (isExpired(entry)) scadute.push([id, entry]);
  }
  for (const [id, entry] of scadute) transitionToTerminal(id, entry, 'expired', { by: 'sistema (pulizia)' });
  return scadute.length;
}

let cleanupTimer = null;

// Timer periodico di pulizia (avviato dal bootstrap): la pulizia non dipende
// solo da list()/consume().
function startCleanup() {
  if (cleanupTimer) return;
  cleanupTimer = setInterval(() => purgeExpired(), 30000);
  if (cleanupTimer.unref) cleanupTimer.unref();
}

function now() {
  return new Date();
}

function pushHistory(entry) {
  history.unshift(entry);
  if (history.length > 50) history.pop();
}

function isValidIdentity(identity) {
  return Boolean(identity) && typeof identity === 'object' && typeof identity.id === 'string' && identity.id.length > 0;
}

function isAdmin(identity) {
  return isValidIdentity(identity) && identity.role === 'admin';
}

// A. request(): crea la richiesta in stato pending. Non autorizza l'esecuzione.
function request(tool, args, identity) {
  // Saturazione (Fase 18): prima la pulizia delle scadute, poi l'eviction delle
  // richieste PENDING piu' vecchie (MAI delle 'approved', che sono
  // autorizzazioni reali gia' concesse). Se restano solo approved e la mappa e'
  // piena -> rifiuto fail-closed della nuova richiesta.
  purgeExpired();
  if (pending.size >= MAX_PENDING) {
    const pendingIds = [...pending.entries()]
      .filter(([, e]) => e.state === 'pending')
      .sort((a, b) => Date.parse(a[1].createdAt) - Date.parse(b[1].createdAt));
    const daRimuovere = pending.size - MAX_PENDING + 1;
    for (let i = 0; i < Math.min(daRimuovere, pendingIds.length); i += 1) {
      transitionToTerminal(pendingIds[i][0], pendingIds[i][1], 'expired', { by: 'sistema (saturazione)' });
    }
    if (pending.size >= MAX_PENDING) {
      pushHistory({ ts: now().toISOString(), type: 'request_refused_saturated', tool: String(tool) });
      return { error: "sistema di conferme saturo: riprovare piu' tardi" };
    }
  }
  const id = crypto.randomUUID(); // identificativo non prevedibile
  pending.set(id, {
    id,
    tool: String(tool),
    args: args || {},
    requester: isValidIdentity(identity) ? String(identity.id).slice(0, 50) : 'anonimo',
    state: 'pending',
    createdAt: now().toISOString(),
    expiresAt: new Date(Date.now() + config.tools.confirmationTtlMs).toISOString(),
    approvedBy: null,
    approvedAt: null,
    consumedAt: null
  });
  pushHistory({
    ts: now().toISOString(),
    type: 'requested',
    id,
    tool: String(tool),
    by: isValidIdentity(identity) ? String(identity.id).slice(0, 50) : 'anonimo'
  });
  persist.saveSoon();
  return {
    confirmationId: id,
    state: 'pending',
    expiresAt: pending.get(id).expiresAt,
    message:
      'operazione ad alto impatto: richiede approvazione esplicita di un amministratore prima dell\u2019esecuzione'
  };
}

function transitionToTerminal(id, entry, state, extra = {}) {
  entry.state = state;
  pending.delete(id);
  pushHistory({ ts: now().toISOString(), type: state, id, tool: entry.tool, ...extra });
  persist.saveSoon();
}

function isExpired(entry) {
  return Date.parse(entry.expiresAt) < Date.now();
}

// Confronto canonico dei parametri: indipendente dall'ORDINE delle proprieta
// JSON e resistente a manipolazioni (chiavi ordinate ricorsivamente, tipi
// rigorosi, undefined -> null). Due oggetti con lo stesso contenuto ma chiavi
// in ordine diverso sono UGUALI; contenuti diversi restano DIVERSI.
function canonicalJson(value) {
  if (value === undefined || value === null) return 'null';
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k] === undefined ? null : value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// B. approve() (alias confirm): richiede identità admin; pending -> approved.
// NON consuma la richiesta e NON esegue il tool.
function approve(id, identity) {
  // Controllo DI SERVIZIO (non solo HTTP): solo un'amministratore può approvare.
  // Fail-closed e prima della verifica di esistenza, per non rivelare nulla a chi
  // non è autorizzato.
  if (!isAdmin(identity)) {
    pushHistory({
      ts: now().toISOString(),
      type: 'approve_denied',
      id: String(id || ''),
      by: identity && identity.id ? String(identity.id).slice(0, 50) : 'anonimo'
    });
    persist.saveSoon();
    return { ok: false, reason: 'approvazione consentita solo a un amministratore' };
  }
  const key = String(id);
  const entry = pending.get(key);
  if (!entry) return { ok: false, reason: 'richiesta di conferma inesistente' };
  if (entry.state !== 'pending') {
    return {
      ok: false,
      reason: `richiesta in stato "${entry.state}": solo una richiesta "pending" può essere approvata`
    };
  }
  if (isExpired(entry)) {
    transitionToTerminal(key, entry, 'expired', { by: identity.id });
    return { ok: false, reason: 'richiesta di conferma scaduta' };
  }
  entry.state = 'approved';
  entry.approvedBy = String(identity.id).slice(0, 50);
  entry.approvedAt = now().toISOString();
  pushHistory({ ts: entry.approvedAt, type: 'approved', id: key, tool: entry.tool, by: entry.approvedBy });
  persist.saveSoon();
  return {
    ok: true,
    state: 'approved',
    confirmationId: key,
    tool: entry.tool,
    approvedAt: entry.approvedAt,
    expiresAt: entry.expiresAt,
    message: 'richiesta approvata: l\u2019esecuzione avverrà al prossimo consumo da parte del richiedente'
  };
}

// C. claim(): ciclo di vita ATOMICO (Fase 18.1).
//
//   pending -> approved -> claimed (-> esecuzione avviata)
//
// Il claim usa l'autorizzazione UNA SOLA VOLTA, in un unico blocco sincrono
// (single-threaded, NESSUN await tra verifica e mutazione): le precondizioni
// (stato, scadenza, tool, richiedente, payload canonico + callback 'verify'
// del chiamante, es. kill switch/permessi/tool abilitato) sono TUTTE
// verificate PRIMA di marcare 'claimed'; due richieste concorrenti non
// possono entrambe superare la verifica. Se una precondizione fallisce,
// l'approvazione NON viene consumata (niente sprechi di autorizzazioni
// valide). Dopo il claim, un errore successivo dell'esecuzione NON rende
// riutilizzabile l'autorizzazione (fail-safe, niente replay).
function claim(id, { tool, args, identity, verify } = {}) {
  const key = String(id);
  const entry = pending.get(key);
  if (!entry) return { ok: false, reason: 'richiesta di conferma inesistente o già utilizzata' };
  if (entry.state !== 'approved') {
    // pending: non ancora approvata; claimed/rejected/expired: non riutilizzabile.
    return {
      ok: false,
      reason:
        entry.state === 'pending'
          ? 'richiesta di conferma non ancora approvata'
          : `richiesta in stato "${entry.state}": non riutilizzabile`
    };
  }
  if (isExpired(entry)) {
    transitionToTerminal(key, entry, 'expired', {
      by: isValidIdentity(identity) ? String(identity.id).slice(0, 50) : 'anonimo'
    });
    return { ok: false, reason: 'richiesta di conferma scaduta' };
  }
  if (String(tool) !== entry.tool) {
    return { ok: false, reason: 'tool non corrispondente alla richiesta approvata' };
  }
  const requester = isValidIdentity(identity) ? String(identity.id).slice(0, 50) : 'anonimo';
  if (requester !== entry.requester) {
    return { ok: false, reason: 'richiedente non corrispondente alla richiesta approvata' };
  }
  if (canonicalJson(args || {}) !== canonicalJson(entry.args || {})) {
    return { ok: false, reason: 'parametri non corrispondenti alla richiesta approvata' };
  }
  // Precondizioni finali del chiamante (kill switch, tool abilitato,
  // permessi, registri): eseguite qui, nello STESSO blocco sincrono, PRIMA di
  // mutare lo stato. Un fallimento qui NON consuma l'approvazione.
  if (typeof verify === 'function') {
    let verdict;
    try {
      verdict = verify();
    } catch (err) {
      return { ok: false, reason: `precondizioni non verificate: ${err && err.message}` };
    }
    if (!verdict || (typeof verdict === 'object' && verdict.ok === false)) {
      const motivo = (verdict && verdict.reason) || 'precondizioni di esecuzione non soddisfatte';
      pushHistory({
        ts: now().toISOString(),
        type: 'claim_refused',
        id: key,
        tool: entry.tool,
        by: requester,
        reason: String(motivo).slice(0, 200)
      });
      persist.saveSoon();
      return { ok: false, reason: motivo };
    }
  }
  // CLAIM ATOMICO: stato -> claimed PRIMA di restituire il controllo. Eventuale
  // fallimento del tool dopo il claim non riapre l'autorizzazione (fail-safe).
  entry.state = 'claimed';
  entry.claimedAt = now().toISOString();
  pending.delete(key);
  pushHistory({
    ts: entry.claimedAt,
    type: 'claimed',
    id: key,
    tool: entry.tool,
    by: requester,
    approvedBy: entry.approvedBy
  });
  persist.saveSoon();
  return {
    ok: true,
    state: 'claimed',
    tool: entry.tool,
    args: entry.args,
    approvedBy: entry.approvedBy,
    claimedAt: entry.claimedAt
  };
}

// Rifiuto esplicito: richiede admin; pending -> rejected.
function reject(id, identity) {
  if (!isAdmin(identity)) {
    pushHistory({
      ts: now().toISOString(),
      type: 'reject_denied',
      id: String(id || ''),
      by: identity && identity.id ? String(identity.id).slice(0, 50) : 'anonimo'
    });
    persist.saveSoon();
    return { ok: false, reason: 'rifiuto consentito solo a un amministratore' };
  }
  const key = String(id);
  const entry = pending.get(key);
  if (!entry) return { ok: false, reason: 'richiesta di conferma inesistente' };
  if (entry.state !== 'pending') {
    return {
      ok: false,
      reason: `richiesta in stato "${entry.state}": solo una richiesta "pending" può essere rifiutata`
    };
  }
  transitionToTerminal(key, entry, 'rejected', { by: identity.id });
  return { ok: true, state: 'rejected' };
}

function list() {
  const out = [];
  for (const [id, entry] of pending) {
    if (entry.state === 'pending' && isExpired(entry)) {
      transitionToTerminal(id, entry, 'expired', { by: 'sistema' });
      continue;
    }
    out.push({
      id,
      state: entry.state,
      tool: entry.tool,
      requestedBy: entry.requester,
      approvedBy: entry.approvedBy,
      createdAt: entry.createdAt,
      approvedAt: entry.approvedAt,
      expiresAt: entry.expiresAt
    });
  }
  return out;
}

function getState(id) {
  const entry = pending.get(String(id));
  return entry ? entry.state : null;
}

function snapshot() {
  const states = { pending: 0, approved: 0 };
  for (const entry of pending.values()) {
    if (states[entry.state] !== undefined) states[entry.state] += 1;
  }
  return { states, history: history.slice(0, 15), ttlMs: config.tools.confirmationTtlMs };
}

function collect() {
  // Persistenza: solo richieste ancora utilizzabili (pending/approved), con stato.
  const live = [];
  for (const entry of pending.values()) {
    if (entry.state === 'pending' || entry.state === 'approved') {
      live.push({
        id: entry.id,
        tool: entry.tool,
        args: entry.args,
        requester: entry.requester,
        state: entry.state,
        createdAt: entry.createdAt,
        expiresAt: entry.expiresAt,
        approvedBy: entry.approvedBy,
        approvedAt: entry.approvedAt
      });
    }
  }
  return { history: history.slice(0, 50), pending: live };
}

const VALID_STATES = new Set(['pending', 'approved']);

function restore(data) {
  if (!data || !Array.isArray(data.history)) return;
  for (const item of data.history) {
    if (item && typeof item.ts === 'string' && history.length < 50) history.push(item);
  }
  if (Array.isArray(data.pending)) {
    for (const item of data.pending) {
      if (
        item &&
        typeof item.id === 'string' &&
        typeof item.tool === 'string' &&
        VALID_STATES.has(item.state) &&
        !pending.has(item.id) &&
        pending.size < 500
      ) {
        pending.set(item.id, {
          id: item.id,
          tool: item.tool,
          args: item.args && typeof item.args === 'object' ? item.args : {},
          requester: typeof item.requester === 'string' ? item.requester : 'anonimo',
          state: item.state,
          createdAt: typeof item.createdAt === 'string' ? item.createdAt : now().toISOString(),
          expiresAt:
            typeof item.expiresAt === 'string'
              ? item.expiresAt
              : new Date(Date.now() + config.tools.confirmationTtlMs).toISOString(),
          approvedBy: typeof item.approvedBy === 'string' ? item.approvedBy : null,
          approvedAt: typeof item.approvedAt === 'string' ? item.approvedAt : null,
          consumedAt: null
        });
      }
    }
    // Le richieste già scadute al momento del ripristino passano a expired.
    for (const [id, entry] of pending) {
      if (isExpired(entry)) transitionToTerminal(id, entry, 'expired', { by: 'sistema (ripristo)' });
    }
  }
}

persist.registerCollector('toolConfirmations', collect);
persist.registerValidator('toolConfirmations', (data) => Boolean(data && Array.isArray(data.history)));

module.exports = {
  request,
  approve,
  confirm: approve,
  claim,
  consume: claim,
  reject,
  list,
  getState,
  snapshot,
  collect,
  restore,
  purgeExpired,
  startCleanup,
  MAX_PENDING
};
