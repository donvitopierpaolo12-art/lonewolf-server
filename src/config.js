const path = require('path');
const net = require('net');

// ============================================================
// PARSER RIGOROSI (Fase 17) — nessun `Number(x) || default`.
// Regole comuni:
//   - variabile assente o vuota (anche solo spazi) -> default;
//   - il valore esplicito è SEMPRE rispettato, incluso 0;
//   - solo interi nel range [min, max] (niente segni, decimali,
//     notazione esponenziale, spazi interne);
//   - valore non valido -> ERRORE fail-fast con messaggio chiaro,
//     nessun fallback silenzioso a valori potenzialmente pericolosi.
// ============================================================

function strictInt(name, raw, { def, min, max }) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return def;
  const text = String(raw).trim();
  if (!/^[0-9]+$/.test(text)) {
    throw new Error(`${name} non valido: "${raw}" non è un numero intero (attesi interi da ${min} a ${max})`);
  }
  const value = Number(text);
  if (!Number.isSafeInteger(value)) {
    throw new Error(`${name} non valido: "${raw}" è fuori dall'intervallo rappresentabile`);
  }
  if (value < min || value > max) {
    throw new Error(`${name} non valido: ${value} fuori dal range consentito (${min}-${max})`);
  }
  return value;
}

// VALIDAZIONE RIGOROSA DI AI_MAX_SESSIONS (Fase 14, problema 2).
// Default 200; minimo 1; massimo 10000; fail-fast se impostata ma non valida.
const AI_MAX_SESSIONS_DEFAULT = 200;
const AI_MAX_SESSIONS_MIN = 1;
const AI_MAX_SESSIONS_MAX = 10000;

function parseMaxSessions(raw) {
  if (raw === undefined || raw === null || raw === '') {
    return { ok: true, value: AI_MAX_SESSIONS_DEFAULT };
  }
  if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) {
    return { ok: false, value: null, reason: `AI_MAX_SESSIONS non valido: "${raw}" non è un numero intero positivo` };
  }
  const value = Number(raw);
  if (!Number.isSafeInteger(value)) {
    return {
      ok: false,
      value: null,
      reason: `AI_MAX_SESSIONS non valido: "${raw}" è fuori dall'intervallo rappresentabile`
    };
  }
  if (value < AI_MAX_SESSIONS_MIN) {
    return {
      ok: false,
      value: null,
      reason: `AI_MAX_SESSIONS non valido: ${value} è inferiore al minimo consentito (${AI_MAX_SESSIONS_MIN})`
    };
  }
  if (value > AI_MAX_SESSIONS_MAX) {
    return {
      ok: false,
      value: null,
      reason: `AI_MAX_SESSIONS non valido: ${value} supera il massimo consentito (${AI_MAX_SESSIONS_MAX})`
    };
  }
  return { ok: true, value };
}

// AI_MAX_RETRIES (Fase 16.1/17): tentativi AGGIUNTIVI dopo il primo.
// Il valore 0 esplicito DEVE restare 0 (una sola chiamata): il vecchio
// `Number(env) || 2` lo trasformava silenziosamente nel default.
function parseMaxRetriesEnv(raw) {
  return strictInt('AI_MAX_RETRIES', raw, { def: 2, min: 0, max: 10 });
}

const parsedMaxSessions = parseMaxSessions(process.env.AI_MAX_SESSIONS);
if (!parsedMaxSessions.ok) {
  throw new Error(
    `${parsedMaxSessions.reason} — valori ammessi: interi da ${AI_MAX_SESSIONS_MIN} a ${AI_MAX_SESSIONS_MAX}; se non impostata: ${AI_MAX_SESSIONS_DEFAULT}`
  );
}

function envJson(name) {
  const raw = process.env[name];
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch (err) {
    return { __invalid: true, name };
  }
}

// CHIAVE HMAC DELLA PERSISTENZA (Fase 19): PERSIST_HMAC_KEY abilita
// l'autenticazione crittografica dello stato salvato (HMAC-SHA256 con chiave
// ESTERNA al file, mai persistita ne' loggata). Regole:
//   - assente/vuota -> { value: null } (funzionamento legacy a checksum);
//   - presente ma troppo corta (< 32 caratteri) -> ERRORE fail-fast: una
//     chiave debole NON viene degradata silenziosamente a checksum semplice
//     (nessuna accettazione silenziosa di dati non autenticati);
//   - PERSIST_HMAC_KEY_PREVIOUS: chiave precedente per la ROTAZIONE (accetta
//     gli stati ancora firmati con la vecchia chiave e completa la rotazione
//     al primo salvataggio con la nuova).
const HMAC_KEY_MIN_LENGTH = 32;
function parseHmacKey(name, raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { value: null, invalid: null };
  }
  const value = String(raw);
  if (value.length < HMAC_KEY_MIN_LENGTH) {
    throw new Error(
      `${name} non valida: lunghezza ${value.length} inferiore al minimo di ${HMAC_KEY_MIN_LENGTH} caratteri`
    );
  }
  return { value, invalid: null };
}

function parseHmacRequired(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return false;
  const value = String(raw).trim().toLowerCase();
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error(`PERSIST_HMAC_REQUIRED non valido: "${raw}" (valori ammessi: true, false)`);
}

// SESSION_SECURE (Fase 3.1): attributo Secure del cookie di sessione web.
// In modalità locale (http://127.0.0.1) il cookie Secure NON viene inviato dal
// browser su http: default false. Quando sarà configurata la modalità remota
// HTTPS (Fase 8) andrà impostata a true. Valori ammessi: true, false.
function parseSessionSecure(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return false;
  const value = String(raw).trim().toLowerCase();
  if (value === 'true') return true;
  if (value === 'false') return false;
  throw new Error(`SESSION_SECURE non valido: "${raw}" (valori ammessi: true, false)`);
}

function parseHmacMigrate(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  const value = String(raw).trim().toLowerCase();
  if (value === 'legacy') return 'legacy';
  throw new Error(`PERSIST_HMAC_MIGRATE non valido: "${raw}" (unico valore ammesso: legacy)`);
}

// ============================================================
// VALIDAZIONE RIGOROSA DI AI_PROVIDERS (Fase 17.1).
// Prima: JSON malformato -> oggetto sentinella {__invalid} -> di fatto
// "nessun provider", senza alcun errore esplicito (configurazione errata
// trasformata silenziosamente in assenza di provider).
// Ora: se AI_PROVIDERS e' impostata DEVE essere rigorosamente valida,
// altrimenti l'avvio viene INTERROTTO (fail-fast) con messaggio chiaro.
// Regole:
//   - assente/vuota -> [] (nessun provider: modalita' deterministica);
//   - JSON valido, array, ogni elemento oggetto;
//   - campi obbligatori: name, baseUrl, model (stringhe non vuote);
//   - nomi provider UNIVOCI;
//   - baseUrl: URL valido con protocollo http o https;
//   - campi opzionali tipizzati: type/apiKeyEnv stringhe, enabled booleano,
//     timeoutMs intero in [100, 600000], maxRetries intero in [0, 10],
//     costPer1kInput/Output numeri finiti >= 0;
//   - NESSUN segreto nei messaggi d'errore: vengono citati solo il nome del
//     provider e i valori dei campi non sensibili (mai il valore delle
//     variabili d'ambiente referenziate da apiKeyEnv, mai il contenuto degli
//     header di autenticazione).
// ============================================================
const PROVIDER_TIMEOUT_MIN = 100;
const PROVIDER_TIMEOUT_MAX = 600000;
const PROVIDER_MAX_RETRIES_LIMIT = 10; // sincronizzato con MAX_RETRIES_LIMIT di providerManager

function descriviValore(value) {
  if (typeof value === 'string') return `"${value}"`;
  if (typeof value === 'number' && !Number.isFinite(value)) return String(value);
  return JSON.stringify(value);
}

function validaCostoProvider(field, value, providerName) {
  if (value === undefined) return;
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new Error(
      `AI_PROVIDERS non valida: provider "${providerName}": ${field} deve essere un numero finito >= 0 (ricevuto ${descriviValore(value)})`
    );
  }
}

function parseProvidersEnv(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return [];
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`AI_PROVIDERS non valida: JSON malformato (${err.message})`);
  }
  if (!Array.isArray(parsed)) {
    throw new Error(
      'AI_PROVIDERS non valida: deve essere un array di provider (es. [{"name":"p1","baseUrl":"https://api.esempio.com","model":"m"}])'
    );
  }
  const seen = new Set();
  for (const [index, p] of parsed.entries()) {
    if (!p || typeof p !== 'object' || Array.isArray(p)) {
      throw new Error(`AI_PROVIDERS non valida: elemento ${index} non e' un oggetto provider`);
    }
    const label = typeof p.name === 'string' && p.name.trim() !== '' ? p.name : `elemento ${index}`;
    if (typeof p.name !== 'string' || p.name.trim() === '') {
      throw new Error(`AI_PROVIDERS non valida: ${label}: campo obbligatorio "name" mancante o vuoto`);
    }
    if (seen.has(p.name)) {
      throw new Error(`AI_PROVIDERS non valida: nome provider duplicato "${p.name}"`);
    }
    seen.add(p.name);
    if (typeof p.baseUrl !== 'string' || p.baseUrl.trim() === '') {
      throw new Error(`AI_PROVIDERS non valida: provider "${p.name}": campo obbligatorio "baseUrl" mancante o vuoto`);
    }
    let url;
    try {
      url = new URL(p.baseUrl);
    } catch (err) {
      throw new Error(`AI_PROVIDERS non valida: provider "${p.name}": "baseUrl" non e' un URL valido`);
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(
        `AI_PROVIDERS non valida: provider "${p.name}": "baseUrl" deve usare il protocollo http o https (ricevuto ${url.protocol})`
      );
    }
    if (typeof p.model !== 'string' || p.model.trim() === '') {
      throw new Error(`AI_PROVIDERS non valida: provider "${p.name}": campo obbligatorio "model" mancante o vuoto`);
    }
    if (p.type !== undefined && (typeof p.type !== 'string' || p.type.trim() === '')) {
      throw new Error(`AI_PROVIDERS non valida: provider "${p.name}": "type" deve essere una stringa non vuota`);
    }
    if (p.apiKeyEnv !== undefined && (typeof p.apiKeyEnv !== 'string' || p.apiKeyEnv.trim() === '')) {
      throw new Error(
        `AI_PROVIDERS non valida: provider "${p.name}": "apiKeyEnv" deve essere il NOME di una variabile d'ambiente (stringa non vuota)`
      );
    }
    if (p.enabled !== undefined && typeof p.enabled !== 'boolean') {
      throw new Error(`AI_PROVIDERS non valida: provider "${p.name}": "enabled" deve essere un booleano`);
    }
    if (p.timeoutMs !== undefined) {
      if (
        typeof p.timeoutMs !== 'number' ||
        !Number.isInteger(p.timeoutMs) ||
        p.timeoutMs < PROVIDER_TIMEOUT_MIN ||
        p.timeoutMs > PROVIDER_TIMEOUT_MAX
      ) {
        throw new Error(
          `AI_PROVIDERS non valida: provider "${p.name}": timeoutMs non valido: ${descriviValore(p.timeoutMs)} (atteso intero da ${PROVIDER_TIMEOUT_MIN} a ${PROVIDER_TIMEOUT_MAX}; assente -> timeout globale AI_REQUEST_TIMEOUT_MS)`
        );
      }
    }
    if (p.maxRetries !== undefined) {
      if (
        typeof p.maxRetries !== 'number' ||
        !Number.isInteger(p.maxRetries) ||
        p.maxRetries < 0 ||
        p.maxRetries > PROVIDER_MAX_RETRIES_LIMIT
      ) {
        throw new Error(
          `AI_PROVIDERS non valida: provider "${p.name}": maxRetries non valido: ${descriviValore(p.maxRetries)} (atteso intero da 0 a ${PROVIDER_MAX_RETRIES_LIMIT}; semantica: tentativi AGGIUNTIVI dopo il primo)`
        );
      }
    }
    validaCostoProvider('costPer1kInput', p.costPer1kInput, p.name);
    validaCostoProvider('costPer1kOutput', p.costPer1kOutput, p.name);
  }
  return parsed;
}

// TRUST_PROXY (Fase 17, esteso in 17.1): parsing esplicito e sicuro.
//   'true'  -> 'loopback' (dietro reverse proxy locale);
//   'false' / '0' / vuota / soli spazi -> false (il vecchio codice passava la
//          STRINGA "false" a Express, che la interpretava come subnet);
//   numero di hop ("1", "2") -> numero;
//   'loopback' | 'linklocal' | 'uniquelocal' -> parole chiave Express supportate;
//   lista (separata da virgole) di IP o CIDR IPv4/IPv6 VALIDI -> passthrough;
//   QUALSIASI altro valore -> ERRORE fail-fast: una configurazione non valida
//   non viene piu' passata silenziosamente a Express (prima qualunque stringa
//   arbitraria veniva accettata e interpretata come subnet senza match).
function parseTrustProxy(raw) {
  if (raw === undefined || raw === null) return false;
  const value = String(raw).trim();
  if (value === '' || value === 'false' || value === '0') return false;
  if (value === 'true') return 'loopback';
  if (/^[0-9]+$/.test(value)) return Number(value);
  if (value === 'loopback' || value === 'linklocal' || value === 'uniquelocal') return value;
  // Lista di indirizzi/subnet: ogni token deve essere un IP o CIDR valido IPv4/IPv6.
  const tokens = value
    .split(',')
    .map((t) => t.trim())
    .filter((t) => t.length > 0);
  const tuttiValidi =
    tokens.length > 0 &&
    tokens.every((token) => {
      const slash = token.indexOf('/');
      const addr = slash === -1 ? token : token.slice(0, slash);
      if (slash !== -1) {
        const prefixRaw = token.slice(slash + 1);
        if (!/^[0-9]+$/.test(prefixRaw)) return false;
        const prefix = Number(prefixRaw);
        const isV4 = net.isIPv4(addr);
        const isV6 = net.isIPv6(addr);
        if (isV4 && prefix > 32) return false;
        if (isV6 && prefix > 128) return false;
        return isV4 || isV6;
      }
      return net.isIPv4(addr) || net.isIPv6(addr);
    });
  if (tuttiValidi) return tokens.join(', ');
  throw new Error(
    `TRUST_PROXY non valido: "${raw}" (valori ammessi: true, false, 0, numero di hop, loopback|linklocal|uniquelocal, IP o CIDR IPv4/IPv6 separati da virgola)`
  );
}

// MAX_PAYLOAD_BYTES (Fase 17): prima la configurazione era IGNORATA
// (app.js cablava '100kb'). Ora viene validata e realmente applicata.
const PAYLOAD_RE = /^[0-9]+(b|kb|mb|gb)$/i;
function parseMaxPayloadBytes(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return '100kb';
  const value = String(raw).trim();
  if (!PAYLOAD_RE.test(value)) {
    throw new Error(`MAX_PAYLOAD_BYTES non valido: "${raw}" (formati ammessi: es. 100kb, 1mb, 524288b)`);
  }
  return value.toLowerCase();
}

const config = {
  env: process.env.NODE_ENV || 'development',
  port: strictInt('PORT', process.env.PORT, { def: 3000, min: 1, max: 65535 }),
  // BIND SICURO DI DEFAULT (Fase 1-bis): senza configurazione esplicita il
  // server ascolta SOLO su loopback (127.0.0.1) e NON e' raggiungibile dalla
  // rete locale. Un binding su tutte le interfacce richiede HOST esplicito.
  host: process.env.HOST || '127.0.0.1',
  startedAt: new Date().toISOString(),
  metricsIntervalMs: strictInt('METRICS_INTERVAL_MS', process.env.METRICS_INTERVAL_MS, {
    def: 2000,
    min: 100,
    max: 600000
  }),
  adminToken: process.env.ADMIN_TOKEN || null,
  security: {
    windowMs: strictInt('RATE_WINDOW_MS', process.env.RATE_WINDOW_MS, { def: 60000, min: 1000, max: 3600000 }),
    maxRequests: strictInt('RATE_LIMIT_MAX', process.env.RATE_LIMIT_MAX, { def: 120, min: 1, max: 100000 }),
    blockDurationMs: strictInt('BLOCK_DURATION_MS', process.env.BLOCK_DURATION_MS, {
      def: 300000,
      min: 1000,
      max: 86400000
    }),
    suspiciousThreshold: strictInt('SUSPICIOUS_THRESHOLD', process.env.SUSPICIOUS_THRESHOLD, {
      def: 8,
      min: 1,
      max: 1000
    }),
    // Limiter dedicato all'autenticazione di /api/security/unblock (Fase 17.2):
    // l'eccezione adminEscape bypassa rate limiting e blocchi generali, quindi
    // i FALLIMENTI di autenticazione su questo endpoint hanno un proprio
    // contatore per IP, una propria finestra e un proprio blocco temporaneo.
    adminMaxFailures: strictInt('AUTH_ADMIN_MAX_FAILURES', process.env.AUTH_ADMIN_MAX_FAILURES, {
      def: 5,
      min: 1,
      max: 100
    }),
    adminAuthWindowMs: strictInt('AUTH_ADMIN_WINDOW_MS', process.env.AUTH_ADMIN_WINDOW_MS, {
      def: 900000,
      min: 1000,
      max: 3600000
    }),
    adminAuthBlockMs: strictInt('AUTH_ADMIN_BLOCK_MS', process.env.AUTH_ADMIN_BLOCK_MS, {
      def: 900000,
      min: 1000,
      max: 3600000
    }),
    // Fase 18 (fail-closed): numero di fallimenti NON tracciabili (saturazione
    // del limiter) entro adminAuthWindowMs che attiva il rifiuto globale 429
    // delle sorgenti non tracciate su /api/security/unblock.
    adminAuthOverflowMax: strictInt('AUTH_ADMIN_OVERFLOW_MAX', process.env.AUTH_ADMIN_OVERFLOW_MAX, {
      def: 100,
      min: 1,
      max: 100000
    }),
    maxPayloadBytes: parseMaxPayloadBytes(process.env.MAX_PAYLOAD_BYTES),
    // Vedi parseTrustProxy: 'true' -> 'loopback'; 'false' -> false; hop -> numero.
    trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
    corsOrigin: process.env.CORS_ORIGIN || null
  },
  // Layer XML (Fase Security Foundation): limiti per richiesta. Il parser non
  // supporta DTD ne' entita' esterne: le uniche entita' processate sono le 5
  // predefinite e i riferimenti numerici, quindi una entity bomb non ha un
  // meccanismo di espansione. I limiti qui sotto difendono profondita' e
  // numero di elementi a monte del parsing.
  xml: {
    maxDepth: strictInt('XML_MAX_DEPTH', process.env.XML_MAX_DEPTH, { def: 32, min: 1, max: 512 }),
    maxElements: strictInt('XML_MAX_ELEMENTS', process.env.XML_MAX_ELEMENTS, {
      def: 10000,
      min: 1,
      max: 1000000
    })
  },
  auth: {
    // LONEWOLF_API_KEYS: JSON {"chiave": "admin|operator|viewer"} — le chiavi non vengono mai loggate
    apiKeys: envJson('LONEWOLF_API_KEYS'),
    keyHeader: 'x-lonewolf-key',
    adminHeader: 'x-lonewolf-admin',
    mutationWindowMs: strictInt('MUTATION_WINDOW_MS', process.env.MUTATION_WINDOW_MS, {
      def: 60000,
      min: 1000,
      max: 3600000
    }),
    mutationMax: strictInt('MUTATION_MAX', process.env.MUTATION_MAX, { def: 30, min: 1, max: 1000 })
  },
  // SESSIONI WEB (Fase 3.1): valori vincolanti decisi in Fase 2.1 (12h,
  // 30min, 100 sessioni) come DEFAULT; overridabili via env entro range
  // sicuri per test e Deployment speciali. Le sessioni sono SOLO IN MEMORIA:
  // nessun flag di persistenza esiste per scelta di sicurezza.
  session: {
    cookieName: 'lw_session',
    // TTL assoluto dalla creazione (default 12 ore).
    ttlMs: strictInt('SESSION_TTL_MS', process.env.SESSION_TTL_MS, {
      def: 12 * 60 * 60 * 1000,
      min: 1000,
      max: 86400000
    }),
    // TTL di inattività: sessioni senza richieste autenticate oltre questa
    // finestra vengono invalidate al primo uso (default 30 minuti).
    idleTtlMs: strictInt('SESSION_IDLE_MS', process.env.SESSION_IDLE_MS, {
      def: 30 * 60 * 1000,
      min: 1000,
      max: 86400000
    }),
    // Numero massimo di sessioni contemporanee: alla creazione oltre il
    // limite viene rimossa la sessione meno recentemente utilizzata.
    maxSessions: strictInt('SESSION_MAX', process.env.SESSION_MAX, { def: 100, min: 1, max: 10000 }),
    // Cookie Secure solo in modalità remota HTTPS (vedi parseSessionSecure).
    secure: parseSessionSecure(process.env.SESSION_SECURE)
  },
  // LOG DI PROCESSO (Fase 3.4): ring buffer in memoria di stdout/stderr con
  // redazione preventiva di segreti. Separati dagli eventi SSE (eventBus):
  // sono la registrazione diagnostica del processo, non il flusso eventi.
  logs: {
    // Capacita' massima del ring buffer (righe conservate).
    bufferMax: strictInt('LOG_BUFFER_MAX', process.env.LOG_BUFFER_MAX, { def: 1000, min: 100, max: 100000 }),
    // Lunghezza massima di una riga conservata (oltre: troncatura).
    maxLineLength: strictInt('LOG_MAX_LINE_LENGTH', process.env.LOG_MAX_LINE_LENGTH, {
      def: 2000,
      min: 100,
      max: 100000
    }),
    // Limite massimo della paginazione GET /api/logs.
    maxLimit: strictInt('LOG_MAX_LIMIT', process.env.LOG_MAX_LIMIT, { def: 500, min: 1, max: 5000 })
  },
  ai: {
    // Quota del campo goal AI (R4, FASE 3.8): lunghezza massima accettata da
    // /api/ai/reason. Override via env per deployment speciali.
    goalMaxChars: strictInt('LONEWOLF_AI_GOAL_MAX_CHARS', process.env.LONEWOLF_AI_GOAL_MAX_CHARS, {
      def: 8000,
      min: 100,
      max: 100000
    }),
    // AI_PROVIDERS: JSON array [{name,type,baseUrl,model,apiKeyEnv,timeoutMs,maxRetries,costPer1kInput,costPer1kOutput}]
    // Validata RIGOROSAMENTE (Fase 17.1): configurazione non valida -> fail-fast all'avvio.
    providers: parseProvidersEnv(process.env.AI_PROVIDERS),
    requestTimeoutMs: strictInt('AI_REQUEST_TIMEOUT_MS', process.env.AI_REQUEST_TIMEOUT_MS, {
      def: 20000,
      min: 100,
      max: 600000
    }),
    // TENTATIVI AGGIUNTIVI dopo il primo (0 -> una sola chiamata). Range 0-10,
    // fail-fast se non valido. La precedenza è: provider specifico > globale > default 2.
    maxRetries: parseMaxRetriesEnv(process.env.AI_MAX_RETRIES),
    maxContextMessages: strictInt('AI_MAX_CONTEXT', process.env.AI_MAX_CONTEXT, { def: 10, min: 1, max: 100 }),
    // Numero massimo di sessioni di contesto conversazionale (eviction LRU).
    // Valore già validato da parseMaxSessions: intero in [1, 10000], default 200.
    maxSessions: parsedMaxSessions.value,
    memoryLimit: strictInt('AI_MEMORY_LIMIT', process.env.AI_MEMORY_LIMIT, { def: 50, min: 1, max: 100000 }),
    // TTL delle voci di memoria (ms): oltre la scadenza non sono più servite.
    // 0 disabilita la scadenza (comportamento esplicito e documentato).
    // Default: 30 giorni.
    memoryTtlMs: strictInt('AI_MEMORY_TTL_MS', process.env.AI_MEMORY_TTL_MS, {
      def: 30 * 24 * 60 * 60 * 1000,
      min: 0,
      max: 31536000000
    }),
    maxOutputBytes: strictInt('AI_MAX_OUTPUT_BYTES', process.env.AI_MAX_OUTPUT_BYTES, {
      def: 262144,
      min: 1024,
      max: 10485760
    })
  },
  agents: {
    coreCheckIntervalMs: strictInt('CORE_CHECK_MS', process.env.CORE_CHECK_MS, { def: 5000, min: 500, max: 600000 }),
    cpuThreshold: strictInt('CORE_CPU_THRESHOLD', process.env.CORE_CPU_THRESHOLD, { def: 90, min: 1, max: 100 }),
    heapThreshold: strictInt('CORE_HEAP_THRESHOLD', process.env.CORE_HEAP_THRESHOLD, { def: 90, min: 1, max: 100 }),
    guardWindowMs: strictInt('GUARD_WINDOW_MS', process.env.GUARD_WINDOW_MS, { def: 60000, min: 1000, max: 3600000 }),
    repeatedThreshold: strictInt('GUARD_REPEATED_THRESHOLD', process.env.GUARD_REPEATED_THRESHOLD, {
      def: 5,
      min: 1,
      max: 1000
    }),
    burstThreshold: strictInt('GUARD_BURST_THRESHOLD', process.env.GUARD_BURST_THRESHOLD, {
      def: 25,
      min: 1,
      max: 10000
    }),
    cautionThreshold: strictInt('GUARD_CAUTION_THRESHOLD', process.env.GUARD_CAUTION_THRESHOLD, {
      def: 5,
      min: 1,
      max: 10000
    }),
    alertThreshold: strictInt('GUARD_ALERT_THRESHOLD', process.env.GUARD_ALERT_THRESHOLD, {
      def: 15,
      min: 1,
      max: 10000
    }),
    digestIntervalMs: strictInt('GUARD_DIGEST_MS', process.env.GUARD_DIGEST_MS, { def: 15000, min: 1000, max: 600000 })
  },
  orchestrator: {
    stepTimeoutMs: strictInt('ORCH_STEP_TIMEOUT_MS', process.env.ORCH_STEP_TIMEOUT_MS, {
      def: 5000,
      min: 100,
      max: 600000
    }),
    maxSteps: strictInt('ORCH_MAX_STEPS', process.env.ORCH_MAX_STEPS, { def: 10, min: 1, max: 100 }),
    // Anche qui: tentativi aggiuntivi (0 ammesso = nessun retry). Coerente
    // con planRunner che calcola maxRetries + 1 iterazioni.
    maxRetries: strictInt('ORCH_MAX_RETRIES', process.env.ORCH_MAX_RETRIES, { def: 1, min: 0, max: 10 }),
    historyLimit: 50
  },
  tools: {
    executionTimeoutMs: strictInt('TOOL_TIMEOUT_MS', process.env.TOOL_TIMEOUT_MS, { def: 5000, min: 100, max: 600000 }),
    maxOutputBytes: strictInt('TOOL_MAX_OUTPUT_BYTES', process.env.TOOL_MAX_OUTPUT_BYTES, {
      def: 262144,
      min: 1024,
      max: 10485760
    }),
    confirmationTtlMs: strictInt('TOOL_CONFIRM_TTL_MS', process.env.TOOL_CONFIRM_TTL_MS, {
      def: 300000,
      // Minimo basso (50ms): TTL corti sono legittimi per ambienti di test
      // (conferme a scadenza rapida). 0 e negativi restano rifiutati.
      min: 50,
      max: 86400000
    }),
    auditLimit: 200
  },
  monitoring: {
    alertsLimit: 50,
    errorRateWindowMs: strictInt('ALERT_ERROR_WINDOW_MS', process.env.ALERT_ERROR_WINDOW_MS, {
      def: 60000,
      min: 1000,
      max: 3600000
    }),
    errorRateThreshold: strictInt('ALERT_ERROR_RATE', process.env.ALERT_ERROR_RATE, { def: 50, min: 1, max: 100000 })
  },
  persist: {
    dir: process.env.DATA_DIR || path.join(__dirname, '..', 'data'),
    saveMs: strictInt('STATE_SAVE_MS', process.env.STATE_SAVE_MS, { def: 10000, min: 100, max: 600000 }),
    shutdownTimeoutMs: strictInt('SHUTDOWN_TIMEOUT_MS', process.env.SHUTDOWN_TIMEOUT_MS, {
      def: 5000,
      min: 100,
      max: 600000
    }),
    // Fase 19: autenticazione HMAC dello stato persistito (chiave mai salvata
    // nel file di stato ne' loggata) + rotazione + migrazione esplicita.
    hmacKey: parseHmacKey('PERSIST_HMAC_KEY', process.env.PERSIST_HMAC_KEY),
    hmacKeyPrevious: parseHmacKey('PERSIST_HMAC_KEY_PREVIOUS', process.env.PERSIST_HMAC_KEY_PREVIOUS),
    // Fail-closed quando HMAC e' obbligatorio: con PERSIST_HMAC_REQUIRED=true
    // e chiave assente, nessuno stato viene ripristinato e nessun salvataggio
    // non autenticato viene scritto (il server resta operativo in degrado).
    hmacRequired: parseHmacRequired(process.env.PERSIST_HMAC_REQUIRED),
    // Migrazione esplicita dei dati legacy (solo checksum, senza HMAC): senza
    // questo flag un file senza HMAC non viene accettato quando una chiave e'
    // configurata (nessun downgrade automatico, nessuna accettazione silenziosa).
    hmacMigrate: parseHmacMigrate(process.env.PERSIST_HMAC_MIGRATE),
    // BACKUP (Fase 3.3): numero massimo di file di backup conservati in
    // <DATA_DIR>/backups (oltre il cap viene rimosso il piu' vecchio).
    backupMax: strictInt('BACKUP_MAX', process.env.BACKUP_MAX, { def: 50, min: 1, max: 1000 })
  }
};

module.exports = config;
// Funzioni pure di validazione esposte per i test (non enumerate: non fanno
// parte della configurazione serializzabile).
Object.defineProperty(module.exports, 'parseMaxSessions', { value: parseMaxSessions, enumerable: false });
Object.defineProperty(module.exports, 'parseMaxRetriesEnv', { value: parseMaxRetriesEnv, enumerable: false });
Object.defineProperty(module.exports, 'strictInt', { value: strictInt, enumerable: false });
Object.defineProperty(module.exports, 'parseTrustProxy', { value: parseTrustProxy, enumerable: false });
Object.defineProperty(module.exports, 'parseMaxPayloadBytes', { value: parseMaxPayloadBytes, enumerable: false });
Object.defineProperty(module.exports, 'parseProvidersEnv', { value: parseProvidersEnv, enumerable: false });
Object.defineProperty(module.exports, 'parseHmacKey', { value: parseHmacKey, enumerable: false });
Object.defineProperty(module.exports, 'HMAC_KEY_MIN_LENGTH', { value: HMAC_KEY_MIN_LENGTH, enumerable: false });
Object.defineProperty(module.exports, 'AI_PROVIDERS_LIMITS', {
  value: Object.freeze({
    timeoutMin: PROVIDER_TIMEOUT_MIN,
    timeoutMax: PROVIDER_TIMEOUT_MAX,
    maxRetriesLimit: PROVIDER_MAX_RETRIES_LIMIT
  }),
  enumerable: false
});
Object.defineProperty(module.exports, 'AI_MAX_SESSIONS_LIMITS', {
  value: Object.freeze({ default: AI_MAX_SESSIONS_DEFAULT, min: AI_MAX_SESSIONS_MIN, max: AI_MAX_SESSIONS_MAX }),
  enumerable: false
});
