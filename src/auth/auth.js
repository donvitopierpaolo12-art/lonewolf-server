const config = require('../config');
const security = require('../security/security');
const persist = require('../persist/stateStore');
const webSessions = require('./session');
const crypto = require('crypto');
const { EventEmitter } = require('events');
const { isValidIp } = require('../utils/netip');

// FASE 4.8 (F-4.7-02): notifica interna di revoca chiave. La revoca di una
// chiave API (o la sua scomparsa da LONEWOLF_API_KEYS via reloadKeys) emette
// l'hash COMPLETO della chiave: il modulo SSE chiude gli stream aperti con
// quella chiave (registro dedicato) e il safety-net su heartbeat copre i
// percorsi non notificati. hashKey e' un valore interno: mai loggato.
const keyRevocationEvents = new EventEmitter();
keyRevocationEvents.setMaxListeners(0);
function notifyKeyRevoked(keyHash) {
  try {
    keyRevocationEvents.emit('key_revoked', keyHash);
  } catch (err) {
    // La notifica non deve mai rompere il percorso di revoca. Diagnostica
    // senza identificativi (FASE 4.9): l'errore non resta silenzioso.
    console.warn('[sse] notifica revoca chiave: listener in errore:', err && err.message);
  }
}
function onKeyRevocation(listener) {
  keyRevocationEvents.on('key_revoked', listener);
}
// Viva solo se attiva e non revocata (il reload che rimuove la chiave la fa
// sparire da keys -> safety-net la chiude al heartbeat successivo).
function isKeyAlive(keyHash) {
  if (typeof keyHash !== 'string') return false;
  return keys.has(keyHash) && !revoked.has(keyHash);
}

// RUOLI: viewer < operator < admin. Le chiavi API vengono lette da env al require,
// conservate solo come hash SHA-256 in memoria e mai loggate né restituite.
const ROLE_LEVELS = { viewer: 1, operator: 2, admin: 3 };

const keys = new Map(); // hash -> ruolo
const keyUsage = new Map(); // hash -> { count, lastAt }
const revoked = new Set(); // hash revocati a runtime (persistiti nello stato)
// CHIAVI CREATE A RUNTIME (Fase 20): generate dal server (32 byte CSPRNG),
// conservate SOLO come hash SHA-256; il valore in chiaro viene restituito UNA
// sola volta nella risposta di creazione e non viene mai loggato. Sono
// persistite nello stato (hash + ruolo, mai il valore) e sopravvivono al
// riavvio e ai reload dell'ambiente.
const customKeys = new Map(); // hash -> { role, createdAt }
let keysVersion = 0;
const REVOKED_CAP = 1000;
const CUSTOM_CAP = 100;
const CUSTOM_KEY_BYTES = 32;

function hashKey(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex');
}

function idDaHash(hash) {
  return `key-${hash.slice(0, 12)}`;
}

function loadKeys(sorgente) {
  const raw = sorgente !== undefined ? sorgente : config.auth.apiKeys;
  if (!raw || raw.__invalid) return;
  for (const [key, role] of Object.entries(raw)) {
    if (typeof key !== 'string' || key.length < 8) continue;
    if (!ROLE_LEVELS[role]) continue;
    keys.set(hashKey(key), role);
  }
}

// Le chiavi create a runtime sopravvivono a keys.clear() (reload/restore):
// vengono riapplicate dopo ogni ricostruzione del set attivo, sempre rispettando
// la revoca (una chiave revocata non torna mai attiva).
function applicaChiaviCustom() {
  for (const [hash, meta] of customKeys) {
    if (!revoked.has(hash)) keys.set(hash, meta.role);
  }
}

// CREAZIONE CONTROLLATA DI CHIAVI (Fase 20): ruolo obbligatorio, valore
// generato dal server con CSPRNG (mai fornito dal client), conservato solo
// come hash. L'evento di audit contiene solo l'id pubblico.
function createKey(role) {
  if (typeof role !== 'string' || !ROLE_LEVELS[role]) {
    return { ok: false, reason: `ruolo non valido (attesi: ${Object.keys(ROLE_LEVELS).join(', ')})` };
  }
  if (customKeys.size >= CUSTOM_CAP) {
    return { ok: false, reason: 'limite di chiavi create a runtime raggiunto' };
  }
  const raw = crypto.randomBytes(CUSTOM_KEY_BYTES).toString('base64url');
  const hash = hashKey(raw);
  if (keys.has(hash) || revoked.has(hash) || customKeys.has(hash)) {
    return { ok: false, reason: 'collisione di chiave: ripetere l\u2019operazione' };
  }
  customKeys.set(hash, { role, createdAt: new Date().toISOString() });
  keys.set(hash, role);
  keysVersion += 1;
  security.noteSystemEvent('auth_key_creata', idDaHash(hash));
  return { ok: true, id: idDaHash(hash), role, key: raw };
}

// ============================================================
// GESTIONE RUNTIME DELLE CHIAVI (Fase 19): revoca immediata e aggiornamento
// senza riavvio. Le chiavi restano SEMPRE solo come hash SHA-256; la revoca
// vince su qualsiasi ri-configurazione (una chiave revocata non torna valida
// finche' non viene rimossa dalla lista con revokeKey(id, { ripristina }))
// e viene PERSISTITA nello stato: dopo un riavvio resta revocata (default
// sicuro). Nessun segreto negli eventi: solo l'id pubblico (prefisso hash).
// Le operazioni sono sincrone su Map/Set: atomiche rispetto al ciclo di
// eventi Node, nessuna richiesta puo' leggere uno stato intermedio.
// ============================================================
function revokeKey(idOrRaw, opzioni) {
  const ripristina = Boolean(opzioni && opzioni.ripristina);
  let hash = null;
  if (typeof idOrRaw !== 'string' || idOrRaw.trim() === '') {
    return { ok: false, reason: 'id mancante o non valido' };
  }
  const input = idOrRaw.trim();
  if (/^key-[0-9a-f]{12}$/.test(input)) {
    const prefisso = input.slice(4);
    for (const h of keys.keys()) {
      if (h.startsWith(prefisso)) {
        hash = h;
        break;
      }
    }
    if (!hash) {
      for (const h of revoked) {
        if (h.startsWith(prefisso)) {
          hash = h;
          break;
        }
      }
    }
    if (!hash) return { ok: false, reason: 'chiave non trovata' };
  } else if (/^[0-9a-f]{64}$/.test(input)) {
    hash = input;
  } else {
    hash = hashKey(input);
  }
  if (ripristina) {
    if (!revoked.delete(hash)) return { ok: false, reason: 'chiave non revocata' };
    keysVersion += 1;
    security.noteSystemEvent('auth_key_ripristinata', idDaHash(hash));
    return { ok: true, id: idDaHash(hash), ripristinata: true };
  }
  if (revoked.has(hash)) return { ok: true, id: idDaHash(hash), giaRevocata: true };
  if (revoked.size >= REVOKED_CAP) {
    return { ok: false, reason: 'lista di revoca satura' };
  }
  revoked.add(hash);
  keyUsage.delete(hash);
  keysVersion += 1;
  security.noteSystemEvent('auth_key_revocata', idDaHash(hash));
  // FASE 4.8 (F-4.7-02): notifica SSE — gli stream header-auth aperti con
  // questa chiave vengono chiusi (registro dedicato + safety-net heartbeat).
  notifyKeyRevoked(hash);
  // INVALIDAZIONE DELLE SESSIONI WEB (Fase 3.1): la revoca di una chiave
  // invalida immediatamente le sessioni web autenticate con quella chiave.
  webSessions.revokeForKeyHash(hash);
  return { ok: true, id: idDaHash(hash) };
}

// Aggiorna il set attivo LEGGENDO DI NUOVO l'ambiente (rotazione senza
// riavvio): le hash revocati restano revocati (la revoca vince sempre).
function reloadKeys() {
  let parsed = null;
  const raw = process.env.LONEWOLF_API_KEYS;
  if (raw) {
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      return { ok: false, reason: 'LONEWOLF_API_KEYS non e JSON valido' };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { ok: false, reason: 'LONEWOLF_API_KEYS non e un oggetto' };
    }
  }
  const precedenti = new Set(keys.keys());
  keys.clear();
  loadKeys(parsed);
  applicaChiaviCustom();
  keysVersion += 1;
  // Fail-closed (Fase 3.1): le sessioni web legate a chiavi non piu' attive
  // dopo il reload vengono invalidate (una chiave scomparsa dall'ambiente non
  // mantiene vive le sue sessioni).
  webSessions.revokeForInactiveKeys(new Set(keys.keys()));
  // FASE 4.8 (F-4.7-02): notifica SSE per le chiavi scomparse dal reload:
  // gli stream header-auth aperti con quelle chiavi vengono chiusi.
  for (const h of precedenti) {
    if (!keys.has(h)) notifyKeyRevoked(h);
  }
  security.noteSystemEvent('auth_keys_reload', `attive: ${keys.size}`);
  return { ok: true, version: keysVersion, active: keys.size };
}

function keysSnapshot() {
  return {
    version: keysVersion,
    active: [...keys.entries()].map(([hash, role]) => ({ id: idDaHash(hash), role })),
    revoked: [...revoked].map((hash) => idDaHash(hash))
  };
}

// PERSISTENZA DELLE REVOCHE (Fase 19): la lista delle hash revocati entra
// nello stato (sezione 'auth') e viene ripristinata all'avvio: una chiave
// revocata resta tale anche dopo un riavvio. Vecchi stati senza sezione 'auth'
// restano perfettamente compatibili (nessuna sezione -> nessun ripristino).
function collect() {
  return {
    revoked: [...revoked],
    custom: [...customKeys.entries()].map(([hash, meta]) => ({ hash, role: meta.role, createdAt: meta.createdAt })),
    version: keysVersion
  };
}

function restore(data) {
  if (!data || (!Array.isArray(data.revoked) && !Array.isArray(data.custom))) return false;
  revoked.clear();
  for (const hash of data.revoked || []) {
    if (typeof hash === 'string' && /^[0-9a-f]{64}$/.test(hash) && revoked.size < REVOKED_CAP) {
      revoked.add(hash);
    }
  }
  // Chiavi create a runtime (Fase 20): solo hash + ruolo + data, MAI il valore
  // in chiaro (che non esiste piu' da nessuna parte). Gli elementi non validi
  // vengono scartati singolarmente, senza rifiutare tutto lo stato.
  if (Array.isArray(data.custom)) {
    for (const entry of data.custom) {
      if (!entry || typeof entry !== 'object') continue;
      const hash = typeof entry.hash === 'string' ? entry.hash : '';
      if (!/^[0-9a-f]{64}$/.test(hash) || !ROLE_LEVELS[entry.role]) continue;
      if (customKeys.size >= CUSTOM_CAP) break;
      customKeys.set(hash, {
        role: entry.role,
        createdAt: typeof entry.createdAt === 'string' ? entry.createdAt : new Date().toISOString()
      });
    }
  }
  applicaChiaviCustom();
  keysVersion += 1;
  return true;
}

// LOGIN WEB (Fase 3.1): verifica di una credenziale "grezza" (chiave API o
// ADMIN_TOKEN) per l'apertura di una sessione web. Restituisce ruolo + hash
// della chiave (null per il token admin) oppure null. Il valore in chiaro non
// viene mai loggato ne' conservato.
function authenticateRaw(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') return null;
  const value = raw.trim();
  const hash = hashKey(value);
  if (revoked.has(hash)) return null;
  const role = keys.get(hash);
  if (role) return { role, keyHash: hash, via: 'api_key' };
  if (config.adminToken && timingSafe(value, String(config.adminToken))) {
    return { role: 'admin', keyHash: null, via: 'admin_token' };
  }
  return null;
}

function identityFromRequest(req, options = {}) {
  const trackUsage = options.trackUsage !== false;
  const adminHeader = String(req.get(config.auth.adminHeader) || '');
  if (adminHeader) {
    const adminValid = Boolean(config.adminToken) && timingSafe(adminHeader, String(config.adminToken));
    if (!adminValid) return { role: null, via: 'admin_token_invalid', id: null };
    return { role: 'admin', via: 'admin_token', id: 'admin' };
  }

  const keyHeader = String(req.get(config.auth.keyHeader) || '');
  if (keyHeader) {
    const hash = hashKey(keyHeader);
    // Revoca (Fase 19): verificata a OGNI richiesta, prima di qualunque uso:
    // una chiave revocata non viene mai piu' accettata, nemmeno dopo un
    // reload o un riavvio (la revoca e' persistita).
    if (revoked.has(hash)) {
      security.noteSystemEvent('auth_key_rivocata_usata', idDaHash(hash));
      return { role: null, via: 'api_key_revocata', id: null };
    }
    const role = keys.get(hash);
    if (!role) return { role: null, via: 'api_key_invalid', id: null };
    if (trackUsage) {
      const usage = keyUsage.get(hash) || { count: 0, lastAt: 0 };
      usage.count += 1;
      usage.lastAt = Date.now();
      keyUsage.set(hash, usage);
    }
    // FASE 4.8: keyHash completo incluso come campo INTERNO dell'identita'
    // (mai loggato, mai in risposte): serve al registro SSE per associare lo
    // stream alla credenziale header e chiuderla alla revoca (F-4.7-02).
    return { role, via: 'api_key', id: `key-${hash.slice(0, 12)}`, keyHash: hash };
  }
  // SESSIONE WEB (Fase 3.1): consultata SOLO in assenza di header di
  // autenticazione (regola esplicita: l'autenticazione via header esclude
  // quella via cookie). La sessione valida fornisce il ruolo fissato al
  // momento del login; l'inattivita'/scadenza sono verificate in resolve().
  const session = webSessions.fromRequest(req);
  if (session) {
    // FASE 4.8: idHash completo come campo INTERNO (chiave esatta del registro
    // SSE, nessuna collisione da prefisso troncato a 48 bit).
    return { role: session.role, via: 'session', id: webSessions.maskedId(session.idHash), idHash: session.idHash };
  }
  return { role: null, via: 'anonimo', id: null };
}

function timingSafe(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireRole(minimumRole) {
  const required = ROLE_LEVELS[minimumRole] || 3;
  return (req, res, next) => {
    const identity = identityFromRequest(req);
    req.identity = identity;
    if (!identity.role) {
      return res.status(401).json({
        success: false,
        error: `Autenticazione richiesta per questa operazione (ruolo minimo: ${minimumRole})`
      });
    }
    if (ROLE_LEVELS[identity.role] < required) {
      security.noteSystemEvent('auth_denied', `ruolo ${identity.role} insufficiente per ${req.method} ${req.path}`);
      return res.status(403).json({
        success: false,
        error: `Permesso negato: ruolo "${identity.role}" insufficiente (richiesto: ${minimumRole})`
      });
    }
    // rate limit per identità sulle operazioni in scrittura
    if (req.method !== 'GET') {
      const verdict = security.mutationLimit(identity.id, config.auth.mutationWindowMs, config.auth.mutationMax);
      if (!verdict.allowed) {
        return res.status(429).json({
          success: false,
          error: 'Troppe operazioni amministrative per questa identità',
          retryAfterMs: verdict.retryAfterMs
        });
      }
    }
    next();
  };
}

function isValidKeyConfig() {
  return Boolean(config.auth.apiKeys) && !config.auth.apiKeys.__invalid;
}

function snapshot() {
  return {
    keysConfigured: keys.size,
    keyConfigValid: isValidKeyConfig(),
    adminTokenEnabled: Boolean(config.adminToken),
    roles: Object.keys(ROLE_LEVELS),
    usage: [...keyUsage.entries()].map(([hash, u]) => ({ key: `key-${hash.slice(0, 12)}`, ...u }))
  };
}

loadKeys();

persist.registerCollector('auth', collect);
persist.registerValidator('auth', (data) =>
  Boolean(
    data &&
    Array.isArray(data.revoked) &&
    data.revoked.length <= REVOKED_CAP &&
    data.revoked.every((h) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h)) &&
    (data.custom === undefined ||
      (Array.isArray(data.custom) &&
        data.custom.length <= CUSTOM_CAP &&
        data.custom.every(
          (k) =>
            k &&
            typeof k === 'object' &&
            typeof k.hash === 'string' &&
            /^[0-9a-f]{64}$/.test(k.hash) &&
            Boolean(ROLE_LEVELS[k.role])
        )))
  )
);

// Re-export di isValidIp (implementazione in src/utils/netip.js) per compatibilità con l'API pubblica.
module.exports = {
  requireRole,
  identityFromRequest,
  authenticateRaw,
  snapshot,
  isValidIp,
  ROLE_LEVELS,
  revokeKey,
  reloadKeys,
  createKey,
  keysSnapshot,
  restore,
  onKeyRevocation,
  isKeyAlive
};
