const path = require('path');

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

// TRUST_PROXY (Fase 17): parsing esplicito e sicuro.
//   'true'  -> 'loopback' (dietro reverse proxy locale);
//   'false' / '0' / vuota -> false (il vecchio codice passava la STRINGA
//          "false" a Express, che la interpretava come subnet);
//   numero di hop ("1", "2") -> numero;
//   altro -> subnet/CDN stringa passata così com'è (documentato).
function parseTrustProxy(raw) {
  if (raw === undefined || raw === null || raw === '' || raw === 'false' || raw === '0') return false;
  if (raw === 'true') return 'loopback';
  if (/^[0-9]+$/.test(raw)) return Number(raw);
  return raw;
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
  host: process.env.HOST || '0.0.0.0',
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
    maxPayloadBytes: parseMaxPayloadBytes(process.env.MAX_PAYLOAD_BYTES),
    // Vedi parseTrustProxy: 'true' -> 'loopback'; 'false' -> false; hop -> numero.
    trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
    corsOrigin: process.env.CORS_ORIGIN || null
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
  ai: {
    // AI_PROVIDERS: JSON array [{name,type,baseUrl,model,apiKeyEnv,timeoutMs,maxRetries,costPer1kInput,costPer1kOutput}]
    providers: envJson('AI_PROVIDERS') || [],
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
    })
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
Object.defineProperty(module.exports, 'AI_MAX_SESSIONS_LIMITS', {
  value: Object.freeze({ default: AI_MAX_SESSIONS_DEFAULT, min: AI_MAX_SESSIONS_MIN, max: AI_MAX_SESSIONS_MAX }),
  enumerable: false
});
