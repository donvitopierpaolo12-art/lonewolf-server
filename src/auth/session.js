const crypto = require('crypto');
const config = require('../config');
const security = require('../security/security');

// ============================================================
// SESSIONI WEB (Fase 3.1): autenticazione a cookie per il Control Center
// (LONEWOLF WEB / DESKTOP). Regole vincolanti (Fase 2.1):
//  - SOLO MEMORIA: nessuna persistenza; il riavvio del server invalida
//    globalmente tutte le sessioni (nessuna sessione sopravvive al riavvio);
//  - ID da 32 byte CSPRNG (base64url); nella mappa resta SOLO l'hash SHA-256
//    del token (stessa filosofia delle chiavi API: il valore in chiaro non
//    e' conservato da nessuna parte);
//  - TTL assoluto (default 12h) e TTL di inattivita' (default 30min);
//  - massimo SESSION_MAX sessioni: alla creazione oltre il limite viene
//    rimossa la sessione meno recentemente utilizzata (evict deterministico);
//  - revoca individuale e globale; invalidazione automatica delle sessioni
//    associate a una chiave API revocata o rimossa dal set attivo
//    (il collegamento e' realizzato in src/auth/auth.js);
//  - MAI il token in log, eventi o risposte: negli audit compare solo l'id
//    pubblico mascherato (prefisso dell'hash), come per le chiavi API.
// ============================================================

const ID_BYTES = 32;
const sessions = new Map(); // hash del token -> { idHash, role, keyHash, createdAt, lastSeen }

function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

// Identificativo pubblico (sicuro da loggare/restituire): mai il token.
function maskedId(idHash) {
  return `sess-${idHash.slice(0, 12)}`;
}

function evictOldest(motivo) {
  let oldest = null;
  for (const session of sessions.values()) {
    if (!oldest || session.lastSeen < oldest.lastSeen) oldest = session;
  }
  if (!oldest) return;
  sessions.delete(oldest.idHash);
  security.noteSystemEvent('web_session_evict', `${maskedId(oldest.idHash)} (${motivo})`);
}

// Crea una sessione. `keyHash` e' l'hash della chiave API usata al login
// (null per login con ADMIN_TOKEN): serve all'invalidazione a catena quando
// la chiave viene revocata.
function create({ role, keyHash }) {
  if (sessions.size >= config.session.maxSessions) {
    evictOldest('limite di sessioni raggiunto');
  }
  let token = crypto.randomBytes(ID_BYTES).toString('base64url');
  let hash = hashToken(token);
  // Collisione (praticamente impossibile): rigenerazione, mai sovrascrittura.
  while (sessions.has(hash)) {
    token = crypto.randomBytes(ID_BYTES).toString('base64url');
    hash = hashToken(token);
  }
  const now = Date.now();
  // SEGRETO DI SESSIONE (Fase 3.2): 32 byte casuali indipendenti dall'ID,
  // usati per l'HMAC del token CSRF (src/auth/csrf.js). Solo memoria: muore
  // con la sessione, mai persistito, mai loggato, mai restituito.
  sessions.set(hash, {
    idHash: hash,
    role,
    keyHash: keyHash || null,
    createdAt: now,
    lastSeen: now,
    secret: crypto.randomBytes(32)
  });
  security.noteSystemEvent('web_session_creata', `${maskedId(hash)} ruolo ${role}`);
  return { token, idHash: hash, role, createdAt: now, expiresAt: now + config.session.ttlMs };
}

// Risolve un token di sessione: verifica esistenza, TTL assoluto e TTL di
// inattivita'; al primo uso valido aggiorna lastSeen. Il token non valido,
// scaduto o inattivo NON esiste piu' (rimozione immediata, nessun limite di
// tentativi necessario: il token e' un segreto a 256 bit, non una password).
function resolve(token) {
  if (typeof token !== 'string' || token === '') return null;
  const hash = hashToken(token);
  const session = sessions.get(hash);
  if (!session) return null;
  const now = Date.now();
  if (now - session.createdAt >= config.session.ttlMs) {
    sessions.delete(hash);
    security.noteSystemEvent('web_session_scaduta', maskedId(hash));
    return null;
  }
  if (now - session.lastSeen >= config.session.idleTtlMs) {
    sessions.delete(hash);
    security.noteSystemEvent('web_session_inattiva', maskedId(hash));
    return null;
  }
  session.lastSeen = now;
  return session;
}

function revokeByIdHash(idHash) {
  return sessions.delete(idHash);
}

function revokeByToken(token) {
  if (typeof token !== 'string' || token === '') return false;
  return sessions.delete(hashToken(token));
}

// Revoca per id pubblico (endpoint admin): match esatto sull'id mascherato.
function revokeByMaskedId(masked) {
  if (typeof masked !== 'string' || !/^sess-[0-9a-f]{12}$/.test(masked)) {
    return { ok: false, reason: 'id sessione non valido (formato atteso: sess-<12 caratteri>)' };
  }
  for (const session of sessions.values()) {
    if (maskedId(session.idHash) === masked) {
      sessions.delete(session.idHash);
      security.noteSystemEvent('web_session_revocata', masked);
      return { ok: true, id: masked };
    }
  }
  return { ok: false, reason: 'sessione non trovata o gia\u2019 scaduta' };
}

// REVOCA GLOBALE (equivale al logout forzato di tutti gli utenti web).
function revokeAll() {
  const count = sessions.size;
  sessions.clear();
  if (count > 0) {
    security.noteSystemEvent('web_session_revoca_globale', `${count} sessioni revocate`);
  }
  return count;
}

// INVALIDAZIONE A CATENA (Fase 3.1): chiamata da auth.revokeKey quando una
// chiave API viene revocata. Tutte le sessioni autenticate con quella chiave
// vengono revocate immediatamente.
function revokeForKeyHash(keyHash) {
  if (!keyHash) return 0;
  let count = 0;
  for (const session of sessions.values()) {
    if (session.keyHash === keyHash) {
      sessions.delete(session.idHash);
      count += 1;
    }
  }
  if (count > 0) {
    security.noteSystemEvent(
      'web_session_invalidazione_chiave',
      `${count} sessioni revocate per key-${String(keyHash).slice(0, 12)}`
    );
  }
  return count;
}

// Chiamata da auth.reloadKeys: le sessioni legate a chiavi NON PIU' ATTIVE
// (rimosse dall'ambiente senza revoca esplicita) vengono invalidate
// (fail-closed: se la chiave non esiste piu', la sessione non puo' sopravvivere).
function revokeForInactiveKeys(activeHashes) {
  let count = 0;
  for (const session of sessions.values()) {
    if (session.keyHash && !activeHashes.has(session.keyHash)) {
      sessions.delete(session.idHash);
      count += 1;
    }
  }
  if (count > 0) {
    security.noteSystemEvent('web_session_invalidazione_reload', `${count} sessioni revocate (chiavi non piu' attive)`);
  }
  return count;
}

// Snapshot per l'endpoint admin: SOLO id mascherati e metadati. Nessun token.
function snapshot() {
  return {
    active: sessions.size,
    maxSessions: config.session.maxSessions,
    sessions: [...sessions.values()]
      .sort((a, b) => a.createdAt - b.createdAt)
      .map((s) => ({
        id: maskedId(s.idHash),
        role: s.role,
        keyId: s.keyHash ? `key-${s.keyHash.slice(0, 12)}` : 'admin_token',
        createdAt: new Date(s.createdAt).toISOString(),
        lastSeen: new Date(s.lastSeen).toISOString()
      }))
  };
}

// Cookie di sessione: HttpOnly (inaccessibile a JavaScript), SameSite=Strict
// (mai inviato in contesti cross-site), Path=/, Secure SOLO in modalita'
// remota HTTPS (config.session.secure, default false in locale).
function cookieHeader(token, opzioni) {
  const clear = Boolean(opzioni && opzioni.clear);
  const secure = config.session.secure ? '; Secure' : '';
  if (clear) {
    return `${config.session.cookieName}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`;
  }
  const maxAgeSec = Math.floor(config.session.ttlMs / 1000);
  return `${config.session.cookieName}=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure}`;
}

// Parser cookie minimale (nessuna dipendenza esterna): legge solo il nome
// del cookie di sessione; valori malformati vengono ignorati senza errori.
function fromRequest(req) {
  // Robustezza: la richiesta puo' essere un mock parziale (test/strumenti)
  // senza headers: in quel caso semplicemente nessuna sessione.
  const header = req && req.headers ? req.headers.cookie : undefined;
  if (typeof header !== 'string' || header === '') return null;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    if (name !== config.session.cookieName) continue;
    let value = part.slice(idx + 1).trim();
    try {
      value = decodeURIComponent(value);
    } catch (err) {
      return null;
    }
    return resolve(value);
  }
  return null;
}

module.exports = {
  create,
  resolve,
  revokeByIdHash,
  revokeByToken,
  revokeByMaskedId,
  revokeAll,
  revokeForKeyHash,
  revokeForInactiveKeys,
  snapshot,
  maskedId,
  cookieHeader,
  fromRequest
};
