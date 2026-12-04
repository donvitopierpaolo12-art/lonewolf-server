const config = require('../config');
const eventBus = require('../events/eventBus');
const persist = require('../persist/stateStore');
const { canonicalIp } = require('../utils/netip');

const counters = {
  blockedRequests: 0,
  suspiciousAttempts: 0,
  anomaliesDetected: 0,
  blocksIssued: 0,
  blocksUntracked: 0,
  adminAuthFailures: 0,
  adminAuthBlocked: 0,
  adminAuthUntracked: 0,
  adminAuthOverflowBlocks: 0,
  restoreDiscardedBlocks: 0
};

const log = [];
const hits = new Map();
const suspicious = new Map();
const blocked = new Map();
const lastLoggedAt = new Map();
const mutations = new Map(); // identità -> { count, windowStart } per il limite di operazioni amministrative

// ============================================================
// LIMITI DI MEMORIA DELLE STRUTTURE DI SICUREZZA (Fase 18)
// Sotto attacco distribuito (decine di migliaia di sorgenti fittizie) nessuna
// mappa puo' crescere senza tetto: ogni struttura ha un CAP e un'eviction a
// tempo di INSERIMENTO, oltre al cleanup periodico (che non e' l'unica
// protezione). Priorita' di eviction: 1) voci con finestra/blocco SCADUTO;
// 2) voci piu' vecchie. Le voci PROTETTE (blocchi attivi) non vengono MAI
// eliminate per fare spazio. Complessita': scansione O(n) SOLO quando la
// mappa e' piena, nessun ordinamento sulle richieste normali.
// ============================================================
const SECURITY_MAP_CAP = 10000;

function ensureMapCapacity(map, cap, now, isExpiredAt, getTs, isProtected) {
  if (map.size < cap) return true;
  const scadute = [];
  const vecchie = [];
  for (const [key, value] of map) {
    if (isExpiredAt(value, now)) scadute.push([key, getTs(value)]);
    else if (!isProtected || !isProtected(value, now)) vecchie.push([key, getTs(value)]);
  }
  scadute.sort((a, b) => a[1] - b[1]);
  for (const [key] of scadute) {
    map.delete(key);
    if (map.size < cap) return true;
  }
  vecchie.sort((a, b) => a[1] - b[1]);
  for (const [key] of vecchie) {
    map.delete(key);
    if (map.size < cap) return true;
  }
  return map.size < cap;
}

// ============================================================
// LIMITER DEDICATO ALL'AUTENTICAZIONE DI /api/security/unblock
// (Fase 17.2 — correzione brute force del token amministratore)
// L'eccezione adminEscape nel guard è necessaria perché un IP bloccato possa
// comunque richiedere lo sblocco, ma bypassa il rate limiting generale E il
// controllo dei blocchi: senza un limite dedicato, tentativi ripetuti con
// token errato restano possibili senza tetto (il blocco "sospetto" generato
// da noteInvalidPayload viene a sua volta bypassato da adminEscape).
// Regole:
//   - contatore FALLIMENTI di autenticazione per IP NORMALIZZATO;
//   - superata la soglia -> la sorgente è bloccata temporaneamente (HTTP 429)
//     INDIPENDENTEMENTE dal token fornito (anche corretto, finché scade);
//   - autenticazione VALIDA -> contatore della sorgente azzerato;
//   - la mappa è limitata (cap + eviction) e ripulita dal timer di cleanup;
//   - il token NON è mai incluso in log o eventi (solo il numero di tentativi).
// ============================================================
const adminAuthFailures = new Map(); // ip normalizzato -> { count, windowStart, blockedUntil }
const ADMIN_AUTH_TRACKED_MAX = 10000; // cap: la mappa non può crescere senza limiti

// Libera spazio nella mappa rispettando le PRIORITA' DI EVICTION (Fase 17.2):
//   1. prima le voci con blocco GIA' SCADUTO (inattive);
//   2. poi le voci MAI bloccate, dalle piu' vecchie;
//   3. MAI le voci con blocco ATTIVO (blockedUntil > now).
// Ritorna true se c'e' spazio dopo l'eviction; false se tutte le voci
// rimanenti hanno un blocco attivo e il cap e' esaurito (fail-safe: la nuova
// sorgente NON viene tracciata, il limite resta comunque rispettato).
function liberaSpazioAdminAuth(now) {
  if (adminAuthFailures.size < ADMIN_AUTH_TRACKED_MAX) return true;
  const scadute = [];
  for (const [key, entry] of adminAuthFailures) {
    if (entry.blockedUntil && entry.blockedUntil <= now) scadute.push([key, entry.windowStart]);
  }
  scadute.sort((a, b) => a[1] - b[1]);
  for (const [key] of scadute) {
    adminAuthFailures.delete(key);
    if (adminAuthFailures.size < ADMIN_AUTH_TRACKED_MAX) return true;
  }
  const maiBloccate = [];
  for (const [key, entry] of adminAuthFailures) {
    if (!entry.blockedUntil) maiBloccate.push([key, entry.windowStart]);
  }
  maiBloccate.sort((a, b) => a[1] - b[1]);
  for (const [key] of maiBloccate) {
    adminAuthFailures.delete(key);
    if (adminAuthFailures.size < ADMIN_AUTH_TRACKED_MAX) return true;
  }
  return false;
}

// FAIL-CLOSED IN SATURAZIONE (Fase 18): se tutte le voci tracciabili hanno un
// blocco ATTIVO, una sorgente nuova NON resta senza limiti. Un limiter di
// overflow GLOBALE (contatore e finestra indipendenti) porta al rifiuto 429
// delle sorgenti NON tracciabili PRIMA del confronto del token (via
// adminAuthGate). I blocchi attivi esistenti non vengono mai toccati; le
// sorgenti tracciate continuano a seguire la propria finestra individuale.
const adminAuthOverflow = { count: 0, windowStart: 0, blockedUntil: 0 };

// Verifica se la sorgente è attualmente bloccata per fallimenti di
// autenticazione amministrativa. Un blocco scaduto rimette la sorgente pulita.
function adminAuthGate(ip) {
  const key = normalizeIp(ip);
  const now = Date.now();
  const entry = adminAuthFailures.get(key);
  if (!entry) {
    // Fail-closed (Fase 18): a saturazione del limiter le sorgenti NON
    // tracciate vengono rifiutate PRIMA del confronto del token: nessun IP
    // sconosciuto puo' tentare l'autenticazione senza limite.
    if (adminAuthOverflow.blockedUntil > now) {
      return { blocked: true, retryAfterMs: adminAuthOverflow.blockedUntil - now, reason: 'saturazione_limiter' };
    }
    return { blocked: false };
  }
  if (entry.blockedUntil > now) {
    return { blocked: true, retryAfterMs: entry.blockedUntil - now };
  }
  if (entry.blockedUntil && entry.blockedUntil <= now) {
    adminAuthFailures.delete(key);
  }
  return { blocked: false };
}

// Registra un fallimento di autenticazione amministrativa per la sorgente.
function noteAdminAuthFailure(ip) {
  const key = normalizeIp(ip);
  const now = Date.now();
  counters.adminAuthFailures += 1;
  let entry = adminAuthFailures.get(key);
  if (entry) {
    if (now - entry.windowStart >= config.security.adminAuthWindowMs) {
      entry = { count: 0, windowStart: now, blockedUntil: 0 };
      adminAuthFailures.set(key, entry);
    }
  } else if (adminAuthFailures.size >= ADMIN_AUTH_TRACKED_MAX && !liberaSpazioAdminAuth(now)) {
    // Fail-safe FAIL-CLOSED (Fase 18): capacita' esaurita e tutte le voci
    // hanno un blocco attivo. Il fallimento non e' tracciabile per-IP, ma NON
    // resta senza limiti: alimenta il limiter di overflow globale che, superata
    // la soglia, attiva il rifiuto temporaneo delle sorgenti non tracciabili.
    counters.adminAuthUntracked += 1;
    recordEvent(
      'admin_auth_untracked',
      ip,
      'Limite di tracciamento autenticazione amministrativa esaurito: fallimento non tracciato'
    );
    if (adminAuthOverflow.blockedUntil <= now) {
      if (!adminAuthOverflow.windowStart || now - adminAuthOverflow.windowStart >= config.security.adminAuthWindowMs) {
        adminAuthOverflow.count = 0;
        adminAuthOverflow.windowStart = now;
      }
      adminAuthOverflow.count += 1;
      if (adminAuthOverflow.count > config.security.adminAuthOverflowMax) {
        adminAuthOverflow.blockedUntil = now + config.security.adminAuthBlockMs;
        adminAuthOverflow.count = 0;
        adminAuthOverflow.windowStart = now;
        counters.adminAuthOverflowBlocks += 1;
        recordEvent(
          'admin_auth_overflow',
          ip,
          'Saturazione del limiter: sorgenti non tracciabili rifiutate temporaneamente (fail-closed)'
        );
      }
    }
    return { blocked: false, tracked: false, overflowActive: adminAuthOverflow.blockedUntil > now, attempts: 0 };
  } else {
    entry = { count: 0, windowStart: now, blockedUntil: 0 };
    adminAuthFailures.set(key, entry);
  }
  entry.count += 1;
  if (entry.count >= config.security.adminMaxFailures) {
    entry.blockedUntil = now + config.security.adminAuthBlockMs;
    counters.adminAuthBlocked += 1;
    recordEvent(
      'admin_auth_blocked',
      ip,
      `Autenticazione amministrativa: troppi tentativi falliti (${entry.count}) · blocco temporaneo`
    );
    return { blocked: true, retryAfterMs: config.security.adminAuthBlockMs, attempts: entry.count };
  }
  return { blocked: false, attempts: entry.count };
}

// Autenticazione valida: azzera il contatore dei fallimenti della sorgente.
function resetAdminAuthFailures(ip) {
  adminAuthFailures.delete(normalizeIp(ip));
}

const ANOMALY_PATTERNS = [
  { name: 'path_traversal', regex: /(?:^|[?&=/])\.\.(?:\/|\\|%2f|%5c)/i },
  { name: 'xss', regex: /<script|javascript:|onerror\s*=/i },
  { name: 'sql_injection', regex: /('|%27)\s*(or|union|select)\s|union\s+select|;\s*drop\s+table/i },
  // eslint-disable-next-line no-control-regex -- la regex rileva INTENZIONALMENTE caratteri di controllo C0 (esclusi \t\n\r) come payload anomalo
  { name: 'control_chars', regex: /[\x00-\x08\x0b\x0c\x0e-\x1f]/ }
];

// Decodifica progressiva (max 3 passaggi) per intercettare double-encoding tipo %252e%252e
function decodeCandidates(rawUrl) {
  const candidates = [rawUrl];
  for (let i = 0; i < 3; i += 1) {
    const last = candidates[candidates.length - 1];
    let decoded;
    try {
      decoded = decodeURIComponent(last);
    } catch (err) {
      return candidates;
    }
    if (decoded === last) return candidates;
    candidates.push(decoded);
  }
  return candidates;
}

let cleanupTimer = null;

// Canonicalizzazione delle identita' di rete (Fase 18): rappresentazioni
// diverse dello stesso indirizzo devono coincidere, altrimenti rate limit,
// blocchi e limiter admin possono essere aggirati ruotando la forma dell'IP
// (es. '10.0.0.1' vs '010.0.0.1' vs '::ffff:10.0.0.1' vs 'fe80::1%eth0').
//   - trim + lowercase;
//   - scope id IPv6 rimosso (fe80::1%eth0 === fe80::1);
//   - prefisso IPv4-mapped '::ffff:' rimosso;
//   - IPv4 accettato SOLO in forma canonica (niente zeri iniziali: '010.0.0.1'
//     e' ambiguo e NON coincide con '10.0.0.1');
//   - IPv4/IPv6 malformati -> bucket condiviso 'invalida' (fail-closed: tutte
//     le rappresentazioni non valide finiscono nello stesso contatore e
//     subiscono gli stessi blocchi, nessuna via di evasione);
//   - etichette interne non-IP (es. 'sistema') restano invariate.
function normalizeIp(ip) {
  const value = canonicalIp(String(ip || ''));
  if (!value) return 'invalida';
  if (value === '::1') return '127.0.0.1';
  // IPv4-mapped ridotto all'IPv4 puro: '::ffff:10.0.0.1' === '10.0.0.1'.
  if (value.startsWith('::ffff:')) return value.slice(7);
  return value;
}

function maskIp(ip) {
  const normalized = normalizeIp(ip);
  const parts = normalized.split('.');
  if (parts.length === 4 && parts.every((p) => /^\d+$/.test(p))) {
    return `${parts[0]}.${parts[1]}.xxx`;
  }
  if (normalized.includes(':')) {
    // IPv6 (audit): MAI in chiaro, nemmeno le forme brevi (es. 'fe80::1')
    // che prima sfuggivano al taglio a 10 caratteri. Vengono conservati i
    // primi 4 caratteri (fino a 16 bit, analogo ai 2 ottetti dell'IPv4)
    // piu' ellissi: nessun indirizzo completo nel registro eventi.
    return `${normalized.slice(0, 4)}…`;
  }
  return normalized.length > 10 ? `${normalized.slice(0, 10)}…` : normalized;
}

function recordEvent(type, ip, detail) {
  const key = `${type}:${normalizeIp(ip)}`;
  const now = Date.now();
  const lastAt = lastLoggedAt.get(key) || 0;
  const throttled = now - lastAt < 500;
  if (!lastLoggedAt.has(key)) {
    // Cap memoria (Fase 18): la mappa di throttling non cresce senza tetto.
    ensureMapCapacity(
      lastLoggedAt,
      SECURITY_MAP_CAP,
      now,
      (v, n) => n - v >= config.security.windowMs,
      (v) => v
    );
  }
  lastLoggedAt.set(key, now);
  if (throttled) return;

  log.unshift({ ts: new Date().toISOString(), type, source: maskIp(ip), detail });
  if (log.length > 100) log.pop();

  eventBus.publish('security', {
    type,
    source: maskIp(ip),
    detail,
    counters: countSnapshot(),
    activeBlocks: blocked.size
  });
}

function block(ip, reason, now) {
  const key = normalizeIp(ip);
  if (!blocked.has(key)) {
    // Cap memoria (Fase 18): mai oltre SECURITY_MAP_CAP blocchi registrati;
    // l'eviction non tocca MAI i blocchi attivi. Se la capacita' e' esaurita
    // con soli blocchi attivi, il nuovo blocco non e' registrabile (fail-safe
    // documentato): la richiesta corrente resta comunque rifiutata dal
    // percorso che ha invocato block().
    const spazio = ensureMapCapacity(
      blocked,
      SECURITY_MAP_CAP,
      now,
      (v) => v.until <= now,
      (v) => v.until,
      (v, n) => v.until > n
    );
    if (!spazio) {
      counters.blocksUntracked += 1;
      // Saturazione fail-closed (Fase 18.2): la mappa e' piena di blocchi
      // ATTIVI, il nuovo blocco non e' registrabile. Nessun blocco attivo
      // viene eliminato; le sorgenti NON tracciabili vengono rifiutate dal
      // guard finche' dura la saturazione (come l'overflow del limiter
      // admin della Fase 18): niente evasione dei blocchi tramite sorgenti
      // non registrate.
      attivaSaturazioneBlocchi(now);
      recordEvent('block_untracked', ip, 'Limite di blocchi attivi raggiunto: blocco non registrabile');
      return false;
    }
  }
  blocked.set(key, {
    until: now + config.security.blockDurationMs,
    reason,
    at: now
  });
  counters.blocksIssued += 1;
  recordEvent('security_block', ip, `${reason} · blocco temporaneo ${config.security.blockDurationMs / 1000}s`);
  return true;
}

// SATURAZIONE DELLA MAPPA DEI BLOCCHI (Fase 18.2): stato fail-closed
// esplicito e documentato. Si attiva SOLO quando blocchi attivi > cap (al
// restore o a runtime) e comporta il rifiuto 429 delle sorgenti NON presenti
// nella mappa finche' non scade: la saturazione NON deve trasformarsi in
// evasione di blocchi o del limiter (stessa filosofia dell'overflow del
// limiter admin della Fase 18).
const blockedOverflow = { activeUntil: 0 };

function attivaSaturazioneBlocchi(now, until) {
  const nuovoUntil = until || now + config.security.blockDurationMs;
  if (nuovoUntil > blockedOverflow.activeUntil) {
    blockedOverflow.activeUntil = nuovoUntil;
    recordEvent(
      'blocked_overflow_saturated',
      'sistema',
      `Saturazione della mappa dei blocchi (cap ${SECURITY_MAP_CAP}): sorgenti non tracciate rifiutate finche' dura la saturazione`
    );
  }
  return blockedOverflow.activeUntil;
}

function observe(type, ip, detail) {
  eventBus.publish('security_observation', {
    type,
    source: maskIp(ip),
    detail
  });
}

function registerSuspicious(ip, detail) {
  const normalized = normalizeIp(ip);
  const now = Date.now();
  counters.suspiciousAttempts += 1;
  observe('suspicious', ip, detail);

  const entry = suspicious.get(normalized);
  const inWindow = entry && now - entry.windowStart < config.security.windowMs;
  const count = inWindow ? entry.count + 1 : 1;
  if (!inWindow) {
    // Cap memoria (Fase 18): eviction a tempo di inserimento di una nuova finestra.
    ensureMapCapacity(
      suspicious,
      SECURITY_MAP_CAP,
      now,
      (v, n) => n - v.windowStart >= config.security.windowMs,
      (v) => v.windowStart
    );
  }
  suspicious.set(normalized, {
    count,
    windowStart: inWindow ? entry.windowStart : now
  });

  recordEvent('suspicious', ip, detail);

  if (count >= config.security.suspiciousThreshold && !blocked.get(normalized)) {
    block(ip, `Attività sospetta ripetuta (${count} tentativi)`, now);
  }
}

function guard(req, res, next) {
  const ip = normalizeIp(req.ip);
  const now = Date.now();

  const adminEscape = req.path === '/api/security/unblock';

  const activeBlock = !adminEscape ? blocked.get(ip) : null;
  if (activeBlock) {
    if (activeBlock.until <= now) {
      blocked.delete(ip);
      recordEvent('block_expired', ip, 'Blocco scaduto, sorgente riabilitata');
    } else {
      counters.blockedRequests += 1;
      recordEvent('blocked_request', ip, `Richiesta rifiutata · motivo: ${activeBlock.reason}`);
      observe('blocked_request', ip, activeBlock.reason);
      return res.status(429).json({
        success: false,
        error: 'Too Many Requests',
        retryAfterMs: activeBlock.until - now
      });
    }
  }

  // Saturazione fail-closed (Fase 18.2): se la mappa dei blocchi e' satura di
  // blocchi ATTIVI (overflow attivo) e questa sorgente NON ha un blocco
  // tracciato, la richiesta viene rifiutata PRIMA di ogni altro controllo:
  // nessuna sorgente non tracciabile puo' operare liberamente mentre la
  // saturazione persiste (coerente prima/durante/dopo il restore).
  if (!adminEscape && !blocked.get(ip) && blockedOverflow.activeUntil > now) {
    counters.blockedRequests += 1;
    recordEvent(
      'blocked_request',
      ip,
      'Richiesta rifiutata: saturazione della mappa dei blocchi (sorgente non tracciata)'
    );
    return res.status(429).json({
      success: false,
      error: 'Too Many Requests',
      reason: 'saturazione_blocchi',
      retryAfterMs: blockedOverflow.activeUntil - now
    });
  }

  // Analisi anomalia su tutte le forme decodificate (anti double-encoding)
  const candidates = decodeCandidates(req.originalUrl).map((candidate) => `${req.method} ${candidate}`);
  const anomaly = ANOMALY_PATTERNS.find((p) => candidates.some((candidate) => p.regex.test(candidate)));
  if (anomaly) {
    counters.anomaliesDetected += 1;
    registerSuspicious(ip, `Pattern anomalo rilevato: ${anomaly.name}`);
    observe('anomaly', ip, `${anomaly.name} su ${req.originalUrl}`);
    return res.status(400).json({
      success: false,
      error: 'Richiesta bloccata: pattern anomalo rilevato'
    });
  }

  if (!adminEscape) {
    const window = hits.get(ip);
    if (!window || now - window.windowStart >= config.security.windowMs) {
      // Cap memoria (Fase 18): eviction a tempo di inserimento (prima le
      // finestre scadute, poi le piu' vecchie). Limitazione documentata: con
      // piu' di SECURITY_MAP_CAP sorgenti DISTINTE nella stessa finestra la
      // piu' vecchia perde il proprio contatore per fare posto.
      ensureMapCapacity(
        hits,
        SECURITY_MAP_CAP,
        now,
        (v, n) => n - v.windowStart >= config.security.windowMs,
        (v) => v.windowStart
      );
      hits.set(ip, { count: 1, windowStart: now });
    } else {
      window.count += 1;
      if (window.count > config.security.maxRequests) {
        const bloccoRegistrato = block(
          ip,
          `Rate limit: oltre ${config.security.maxRequests} richieste in ${config.security.windowMs / 1000}s`,
          now
        );
        counters.blockedRequests += 1;
        recordEvent('blocked_request', ip, 'Richiesta rifiutata: superato il rate limit');
        observe('rate_limit_block', ip, 'Richiesta rifiutata: superato il rate limit');
        const bloccoAttivo = bloccoRegistrato ? blocked.get(ip) : null;
        return res.status(429).json({
          success: false,
          error: 'Too Many Requests',
          retryAfterMs: bloccoAttivo ? bloccoAttivo.until - now : config.security.blockDurationMs
        });
      }
    }
  }

  next();
}

// Limite di operazioni amministrative per identità (chiave API o admin token)
function mutationLimit(identityId, windowMs, max) {
  if (!identityId) return { allowed: true };
  const now = Date.now();
  const entry = mutations.get(identityId);
  if (!entry || now - entry.windowStart >= windowMs) {
    if (!entry) {
      // Cap memoria (Fase 18): la mappa delle identita' non cresce senza tetto.
      ensureMapCapacity(
        mutations,
        SECURITY_MAP_CAP,
        now,
        (v, n) => n - v.windowStart >= config.auth.mutationWindowMs,
        (v) => v.windowStart
      );
    }
    mutations.set(identityId, { count: 1, windowStart: now });
    return { allowed: true };
  }
  entry.count += 1;
  if (entry.count > max) {
    return { allowed: false, retryAfterMs: entry.windowStart + windowMs - now };
  }
  return { allowed: true };
}

function noteNotFound(req) {
  registerSuspicious(req.ip, `404 su ${req.method} ${req.originalUrl}`);
}

function noteInvalidPayload(req) {
  counters.anomaliesDetected += 1;
  registerSuspicious(req.ip, 'Payload non valido o JSON malformato');
}

function countSnapshot() {
  return {
    ...counters,
    activeBlocks: blocked.size
  };
}

function snapshot() {
  const now = Date.now();
  for (const [ip, entry] of blocked) {
    if (entry.until <= now) {
      blocked.delete(ip);
      recordEvent('block_expired', ip, 'Blocco scaduto, sorgente riabilitata');
    }
  }

  return {
    protections: {
      helmet: true,
      rateLimit: true,
      inputValidation: true,
      anomalyDetection: true,
      ipBlocking: true,
      adminToken: Boolean(config.adminToken),
      doubleEncodingProtection: true
    },
    configuration: {
      corsConfigured: Boolean(config.security.corsOrigin),
      trustProxy: Boolean(config.security.trustProxy)
    },
    limits: {
      windowSec: config.security.windowMs / 1000,
      maxRequests: config.security.maxRequests,
      blockDurationSec: config.security.blockDurationMs / 1000,
      suspiciousThreshold: config.security.suspiciousThreshold,
      mutationMax: config.auth.mutationMax,
      adminMaxFailures: config.security.adminMaxFailures,
      adminAuthBlockSec: config.security.adminAuthBlockMs / 1000,
      adminAuthOverflowMax: config.security.adminAuthOverflowMax
    },
    counters: countSnapshot(),
    // Sorgenti attualmente tracciate dal limiter di autenticazione amministrativa
    // (osservabilità del limite in memoria: mai contenuti dei token).
    adminAuthTracked: adminAuthFailures.size,
    // Fail-closed (Fase 18): stato del limiter di overflow in saturazione.
    adminAuthOverflowActive: adminAuthOverflow.blockedUntil > Date.now(),
    // Fail-closed (Fase 18.2): saturazione della mappa dei blocchi.
    blockedSaturated: blockedOverflow.activeUntil > Date.now(),
    blockedSources: Array.from(blocked.entries()).map(([ip, entry]) => ({
      source: maskIp(ip),
      reason: entry.reason,
      until: new Date(entry.until).toISOString()
    })),
    events: log.slice(0, 20)
  };
}

function unblock(ipInput) {
  const normalized = normalizeIp(ipInput);
  const removed = blocked.delete(normalized);
  hits.delete(normalized);
  suspicious.delete(normalized);
  // Lo sblocco manuale azzerar anche il contatore dei fallimenti di
  // autenticazione amministrativa della sorgente (Fase 17.2).
  adminAuthFailures.delete(normalized);
  if (removed) {
    recordEvent('manual_unblock', normalized, 'Sblocco manuale eseguito da amministratore');
  }
  return removed;
}

function requestContainment(source, requestedBy) {
  const normalized = normalizeIp(source);
  const now = Date.now();

  const activeBlock = blocked.get(normalized);
  if (activeBlock && activeBlock.until > now) {
    recordEvent('containment_reviewed', source, `${requestedBy}: sorgente già contenuta dal sistema di sicurezza`);
    return { decision: 'sorgente già bloccata', enforced: true };
  }

  const window = hits.get(normalized);
  const overLimit = window && window.count > config.security.maxRequests;

  if (overLimit) {
    block(normalized, `Contenimento richiesto da ${requestedBy}`, now);
    return { decision: 'blocco applicato secondo le soglie esistenti', enforced: true };
  }

  recordEvent('containment_refused', source, `${requestedBy}: soglie di sicurezza non raggiunte, nessun blocco`);
  return { decision: 'richiesta rifiutata: soglie di sicurezza non raggiunte', enforced: false };
}

// VALIDAZIONE TIMESTAMP (Fase 18.3-A): accetta SOLO numeri finiti o stringhe
// di sole cifre (tolleranza per stati salvati da versioni con serializzazione
// differente). Ogni altro valore (assente, NaN, Infinity, negativo, decimale
// con testo, oggetto, booleano) e' SCARTATO: nessuna eccezione, nessun
// fallback silenzioso a valori inventati.
function parseTimestamp(value) {
  if (typeof value === 'number' && Number.isFinite(value)) {
    const intero = Math.floor(value);
    return intero > 0 ? intero : null;
  }
  if (typeof value === 'string' && /^\d+$/.test(value)) {
    return Number(value);
  }
  return null;
}

function collect() {
  return {
    counters: { ...counters },
    blocked: Array.from(blocked.entries()).map(([ip, entry]) => ({
      ip,
      until: entry.until,
      reason: entry.reason,
      at: entry.at
    })),
    // Fase 18.3-A: la saturazione fail-closed della mappa dei blocchi e'
    // parte dello stato di protezione. Senza persistenza, un salvataggio e un
    // riavvio cancellano il rifiuto delle sorgenti non tracciate (perdita di
    // protezione). activeUntil 0 = nessuna saturazione.
    blockedOverflow: {
      activeUntil: blockedOverflow.activeUntil
    },
    log: log.slice(0, 100)
  };
}

function restore(data) {
  if (!data) return;
  if (data.counters && typeof data.counters === 'object') {
    for (const key of Object.keys(counters)) {
      const value = Number(data.counters[key]);
      if (Number.isFinite(value) && value > counters[key]) counters[key] = Math.floor(value);
    }
  }
  if (Array.isArray(data.blocked)) {
    const now = Date.now();
    // RIPRISTINO SICURO (Fase 18.1): gli stessi limiti e le stesse regole di
    // normalizzazione degli inserimenti runtime sono applicati AL RESTORE:
    //   1. chiavi IP canonizzate (nessuna identita' duplicata per forma testuale);
    //   2. record malformati e blocchi SCADUTI scartati;
    //   3. duplicati dopo canonizzazione uniti (prevale il blocco con 'until'
    //      piu' lontano: nessuna autorita' persistita puo' ACCORCIARE un blocco);
    //   4. cap SECURITY_MAP_CAP rispettato con priorita' DETERMINISTICA: si
    //      conservano i blocchi ATTIVI con scadenza piu' lontana; l'eventuale
    //      scarto e' registrato nel contatore, NON e' un bypass.
    const ripristinati = new Map();
    for (const entry of data.blocked) {
      if (!entry || typeof entry.ip !== 'string' || !Number.isFinite(entry.until)) continue;
      const key = normalizeIp(entry.ip);
      if (key === 'invalida' || key === 'sconosciuta') continue;
      if (entry.until <= now) continue;
      const prev = ripristinati.get(key);
      if (!prev || prev.until < entry.until) {
        ripristinati.set(key, {
          until: entry.until,
          reason: String(entry.reason || 'blocco ripristinato dallo stato salvato').slice(0, 200),
          at: Number.isFinite(entry.at) ? entry.at : now
        });
      }
    }
    for (const [key, entry] of ripristinati) {
      const existing = blocked.get(key);
      if (!existing || existing.until < entry.until) blocked.set(key, entry);
    }
    // Cap GLOBALE post-merge: il limite vale sull'intera mappa (blocchi
    // ripristinati + blocchi runtime), non per singolo batch. Se anche dopo il
    // merge si supera il cap, politica deterministica fail-safe: si conservano
    // i blocchi ATTIVI con scadenza piu' lontana e si scartano dalla scadenza
    // piu' vicina (meno protezione perdita possibile, nessun bypass: il
    // ripristino non puo' trasformare la saturazione in evasione dei blocchi).
    if (blocked.size > SECURITY_MAP_CAP) {
      const ordinati = [...blocked.entries()].sort((a, b) => a[1].until - b[1].until);
      const daScartare = blocked.size - SECURITY_MAP_CAP;
      const nowTrunc = Date.now();
      let attiviScartati = 0;
      let ultimaScadenzaScartata = 0;
      for (let i = 0; i < daScartare; i += 1) {
        const scartato = ordinati[i][1];
        if (scartato.until > nowTrunc) {
          attiviScartati += 1;
          if (scartato.until > ultimaScadenzaScartata) ultimaScadenzaScartata = scartato.until;
        }
        blocked.delete(ordinati[i][0]);
      }
      counters.restoreDiscardedBlocks += daScartare;
      recordEvent(
        'restore_blocks_truncated',
        'sistema',
        `Ripristino oltre il cap (${SECURITY_MAP_CAP}): ${daScartare} blocchi scartati (conservati quelli con scadenza piu' lontana)`
      );
      // CASO CRITICO fail-safe (Fase 18.2): se anche solo uno dei blocchi
      // scartati era ancora ATTIVO, la saturazione NON deve permettere la
      // riammissione silenziosa di quelle sorgenti: si attiva il rifiuto
      // delle sorgenti non tracciate finche' l'ultimo blocco scartato sarebbe
      // rimasto attivo (niente bypass di limiter o autenticazione).
      if (attiviScartati > 0) {
        attivaSaturazioneBlocchi(nowTrunc, ultimaScadenzaScartata);
      }
    }
  }
  if (Array.isArray(data.log) && log.length === 0) {
    for (const entry of data.log.slice(0, 100)) {
      if (entry && typeof entry.type === 'string' && typeof entry.ts === 'string') log.push(entry);
    }
  }
  // RIPRISTINO DELLA SATURAZIONE (Fase 18.3-A/18.3.1): gli snapshot piu' vecchi
  // non contengono la sezione (compatibilita' totale: nessun comportamento
  // nuovo per dati assenti); dati malformati o timestamp non validi sono
  // scartati; saturazioni GIA' SCADUTE non vengono ripristinate. Il limite
  // now + blockDurationMs vale sul CANDIDATO persistito (un dato corrotto non
  // puo' creare protezioni permanenti arbitrarie), ma la scadenza assegnata e'
  // SEMPRE almeno pari alla protezione runtime gia' attiva, che puo' essere
  // oltre il limite (ad es. attivata dal troncamento dei blocchi ripristinati,
  // Fase 18.2): il ripristino non puo' MAI accorciarla.
  // La sezione e' elaborata DOPO il log: l'evento 'blocked_overflow_restored'
  // entra nel log corrente senza impedire il ripristino del log persistito.
  if (data.blockedOverflow !== undefined) {
    const sezione = data.blockedOverflow;
    if (sezione && typeof sezione === 'object' && !Array.isArray(sezione)) {
      const ripristinato = parseTimestamp(sezione.activeUntil);
      const nowRestore = Date.now();
      if (ripristinato !== null && ripristinato > nowRestore) {
        const limiteLegittimo = nowRestore + config.security.blockDurationMs;
        const candidato = Math.min(ripristinato, limiteLegittimo);
        // Fase 18.3.1: solo un candidato SUPERIORE alla scadenza runtime
        // esistente puo' essere assegnato (mai un valore inferiore).
        if (candidato > blockedOverflow.activeUntil) {
          blockedOverflow.activeUntil = candidato;
          recordEvent(
            'blocked_overflow_restored',
            'sistema',
            `Saturazione della mappa dei blocchi ripristinata dallo stato salvato (fino a ${new Date(
              blockedOverflow.activeUntil
            ).toISOString()})`
          );
        }
      }
    }
  }
}

function noteSystemEvent(type, detail) {
  recordEvent(type, 'sistema', detail);
}

function startCleanup() {
  if (cleanupTimer) return;
  cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [ip, entry] of blocked) {
      if (entry.until <= now) {
        blocked.delete(ip);
        recordEvent('block_expired', ip, 'Blocco scaduto, sorgente riabilitata');
      }
    }
    for (const [ip, entry] of hits) {
      if (now - entry.windowStart >= config.security.windowMs) hits.delete(ip);
    }
    for (const [ip, entry] of suspicious) {
      if (now - entry.windowStart >= config.security.windowMs) suspicious.delete(ip);
    }
    for (const [key, at] of lastLoggedAt) {
      if (now - at >= config.security.windowMs) lastLoggedAt.delete(key);
    }
    for (const [id, entry] of mutations) {
      if (now - entry.windowStart >= config.auth.mutationWindowMs) mutations.delete(id);
    }
    for (const [ip, entry] of adminAuthFailures) {
      const bloccoScaduto = !entry.blockedUntil || entry.blockedUntil <= now;
      if (bloccoScaduto && now - entry.windowStart >= config.security.adminAuthWindowMs) {
        adminAuthFailures.delete(ip);
      }
    }
    // Finestra del limiter di overflow: scaduta la finestra il contatore riparte.
    if (
      (!adminAuthOverflow.blockedUntil || adminAuthOverflow.blockedUntil <= now) &&
      adminAuthOverflow.windowStart &&
      now - adminAuthOverflow.windowStart >= config.security.adminAuthWindowMs
    ) {
      adminAuthOverflow.count = 0;
      adminAuthOverflow.windowStart = now;
    }
    // Saturazione dei blocchi (Fase 18.2): scaduta, si torna al funzionamento normale.
    if (blockedOverflow.activeUntil && blockedOverflow.activeUntil <= now) {
      blockedOverflow.activeUntil = 0;
    }
  }, 30000);
  if (cleanupTimer.unref) cleanupTimer.unref();
}

persist.registerCollector('security', collect);
persist.registerValidator('security', (data) =>
  Boolean(data && (data.counters || data.blocked || Array.isArray(data.log)))
);

module.exports = {
  guard,
  noteNotFound,
  noteInvalidPayload,
  snapshot,
  unblock,
  requestContainment,
  startCleanup,
  collect,
  restore,
  noteSystemEvent,
  mutationLimit,
  decodeCandidates,
  adminAuthGate,
  noteAdminAuthFailure,
  resetAdminAuthFailures,
  // Osservabilita' e test (Fase 18.3-A): scadenza corrente della saturazione
  // della mappa dei blocchi (0 = nessuna saturazione attiva).
  blockedOverflowUntil: () => blockedOverflow.activeUntil
};
