const path = require('path');

// VALIDAZIONE RIGOROSA DI AI_MAX_SESSIONS (Fase 14, problema 2).
// Regole: default 200; minimo 1; massimo 10000; sono accettate esclusivamente
// stringhe di cifre intere (niente segni, decimali, notazione esponenziale,
// spazi). Se la variabile non è impostata si usa il default; se è impostata ma
// non valida l'avvio viene INTERROTTO con un errore chiaro (fail-fast), senza
// fallback silenziosi a valori potenzialmente pericolosi.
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

// Il valore non valido blocca il caricamento della configurazione (e quindi
// l'avvio del server) PRIMA di qualsiasi uso del limite.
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

const config = {
  env: process.env.NODE_ENV || 'development',
  port: Number(process.env.PORT) || 3000,
  host: process.env.HOST || '0.0.0.0',
  startedAt: new Date().toISOString(),
  metricsIntervalMs: Number(process.env.METRICS_INTERVAL_MS) || 2000,
  adminToken: process.env.ADMIN_TOKEN || null,
  security: {
    windowMs: Number(process.env.RATE_WINDOW_MS) || 60000,
    maxRequests: Number(process.env.RATE_LIMIT_MAX) || 120,
    blockDurationMs: Number(process.env.BLOCK_DURATION_MS) || 300000,
    suspiciousThreshold: Number(process.env.SUSPICIOUS_THRESHOLD) || 8,
    maxPayloadBytes: process.env.MAX_PAYLOAD_BYTES || '100kb',
    // 'true' -> 'loopback' (dietro reverse proxy locale); oppure numero di hop oppure false
    trustProxy: process.env.TRUST_PROXY === 'true' ? 'loopback' : process.env.TRUST_PROXY || false,
    corsOrigin: process.env.CORS_ORIGIN || null
  },
  auth: {
    // LONEWOLF_API_KEYS: JSON {"chiave": "admin|operator|viewer"} — le chiavi non vengono mai loggate
    apiKeys: envJson('LONEWOLF_API_KEYS'),
    keyHeader: 'x-lonewolf-key',
    adminHeader: 'x-lonewolf-admin',
    mutationWindowMs: Number(process.env.MUTATION_WINDOW_MS) || 60000,
    mutationMax: Number(process.env.MUTATION_MAX) || 30
  },
  ai: {
    // AI_PROVIDERS: JSON array [{name,type,baseUrl,model,apiKeyEnv,timeoutMs,maxRetries,costPer1kInput,costPer1kOutput}]
    providers: envJson('AI_PROVIDERS') || [],
    requestTimeoutMs: Number(process.env.AI_REQUEST_TIMEOUT_MS) || 20000,
    maxRetries: Number(process.env.AI_MAX_RETRIES) || 2,
    maxContextMessages: Number(process.env.AI_MAX_CONTEXT) || 10,
    // Numero massimo di sessioni di contesto conversazionale (eviction LRU).
    // Valore già validato da parseMaxSessions: intero in [1, 10000], default 200.
    maxSessions: parsedMaxSessions.value,
    memoryLimit: Number(process.env.AI_MEMORY_LIMIT) || 50,
    // TTL delle voci di memoria (ms): oltre la scadenza non sono piu' servite.
    // 0 disabilita la scadenza. Default: 30 giorni.
    memoryTtlMs:
      process.env.AI_MEMORY_TTL_MS != null && process.env.AI_MEMORY_TTL_MS !== ''
        ? Math.max(0, Math.floor(Number(process.env.AI_MEMORY_TTL_MS) || 0))
        : 30 * 24 * 60 * 60 * 1000,
    maxOutputBytes: Number(process.env.AI_MAX_OUTPUT_BYTES) || 262144
  },
  agents: {
    coreCheckIntervalMs: Number(process.env.CORE_CHECK_MS) || 5000,
    cpuThreshold: Number(process.env.CORE_CPU_THRESHOLD) || 90,
    heapThreshold: Number(process.env.CORE_HEAP_THRESHOLD) || 90,
    guardWindowMs: Number(process.env.GUARD_WINDOW_MS) || 60000,
    repeatedThreshold: Number(process.env.GUARD_REPEATED_THRESHOLD) || 5,
    burstThreshold: Number(process.env.GUARD_BURST_THRESHOLD) || 25,
    cautionThreshold: Number(process.env.GUARD_CAUTION_THRESHOLD) || 5,
    alertThreshold: Number(process.env.GUARD_ALERT_THRESHOLD) || 15,
    digestIntervalMs: Number(process.env.GUARD_DIGEST_MS) || 15000
  },
  orchestrator: {
    stepTimeoutMs: Number(process.env.ORCH_STEP_TIMEOUT_MS) || 5000,
    maxSteps: Number(process.env.ORCH_MAX_STEPS) || 10,
    maxRetries: Number(process.env.ORCH_MAX_RETRIES) || 1,
    historyLimit: 50
  },
  tools: {
    executionTimeoutMs: Number(process.env.TOOL_TIMEOUT_MS) || 5000,
    maxOutputBytes: Number(process.env.TOOL_MAX_OUTPUT_BYTES) || 262144,
    confirmationTtlMs: Number(process.env.TOOL_CONFIRM_TTL_MS) || 300000,
    auditLimit: 200
  },
  monitoring: {
    alertsLimit: 50,
    errorRateWindowMs: Number(process.env.ALERT_ERROR_WINDOW_MS) || 60000,
    errorRateThreshold: Number(process.env.ALERT_ERROR_RATE) || 50
  },
  persist: {
    dir: process.env.DATA_DIR || path.join(__dirname, '..', 'data'),
    saveMs: Number(process.env.STATE_SAVE_MS) || 10000,
    shutdownTimeoutMs: Number(process.env.SHUTDOWN_TIMEOUT_MS) || 5000
  }
};

module.exports = config;
// Funzione pura di validazione esposta per i test (non enumerata: non fa parte
// della configurazione serializzabile).
Object.defineProperty(module.exports, 'parseMaxSessions', { value: parseMaxSessions, enumerable: false });
Object.defineProperty(module.exports, 'AI_MAX_SESSIONS_LIMITS', {
  value: Object.freeze({ default: AI_MAX_SESSIONS_DEFAULT, min: AI_MAX_SESSIONS_MIN, max: AI_MAX_SESSIONS_MAX }),
  enumerable: false
});
