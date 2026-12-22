// ============================================================
// FASE 4.7 (SSE-1): REGISTRO STREAM SSE ↔ SESSIONE.
// Ogni stream aperto con autenticazione a sessione viene registrato qui
// (chiave: id pubblico mascherato, MAI il token o l'hash). La revoca della
// sessione (notifica immediata da auth/session.js) chiude SOLO gli stream
// della sessione interessata; il fallback periodico (heartbeat) copre
// scadenze naturali ed evictions. Le voci sono rimosse al cleanup: nessun
// leak, nessuna connessione orfana.
// ============================================================

// FASE 4.8: la chiave e' la credenziale INTERNA completa (idHash sessione o
// keyHash api key, 64 hex): nessuna collisione da prefisso troncato e nessun
// presupposto sul formato. Il valore non e' mai loggato ne' esposto.
const bySession = new Map(); // credenziale interna (hash) -> Set<{ close() }>

function register(key, entry) {
  if (typeof key !== 'string' || key === '') return;
  let set = bySession.get(key);
  if (!set) {
    set = new Set();
    bySession.set(key, set);
  }
  set.add(entry);
}

function unregister(key, entry) {
  const set = bySession.get(key);
  if (!set) return;
  set.delete(entry);
  if (set.size === 0) bySession.delete(key);
}

// Chiude in modo idempotente tutti gli stream della sessione (e solo di
// quella). Ritorna il numero di stream chiusi.
function closeForSession(key) {
  const set = bySession.get(key);
  if (!set) return 0;
  const entries = [...set];
  bySession.delete(key);
  let closedCount = 0;
  for (const entry of entries) {
    try {
      entry.close();
      closedCount += 1;
    } catch (err) {
      // cleanup() del client è idempotente: un errore qui non lascia orfani
      // (il safety-net heartbeat verificherebbe comunque la sessione).
    }
  }
  return closedCount;
}

function countForSession(key) {
  const set = bySession.get(key);
  return set ? set.size : 0;
}

function count() {
  let total = 0;
  for (const set of bySession.values()) total += set.size;
  return total;
}

module.exports = { register, unregister, closeForSession, countForSession, count };
