const config = require('../config');
const eventBus = require('../events/eventBus');

// AI PROVIDER MANAGER
// - I provider sono definiti SOLO via env AI_PROVIDERS (nessuna chiave nel codice).
// - Le API key sono lette da process.env[keyEnv] al momento della chiamata.
// - Un provider diventa "operativo" SOLO dopo una chiamata reale andata a buon fine;
//   finché non accade lo stato resta "non_verificato". Non vengono mai simulati risultati.

function parseProviders() {
  const raw = config.ai.providers;
  if (!Array.isArray(raw) || raw.length === 0) return [];
  return raw
    .filter((p) => p && typeof p.name === 'string' && typeof p.baseUrl === 'string' && typeof p.model === 'string')
    .map((p) => ({
      name: p.name,
      type: p.type || 'openai-compatible',
      baseUrl: String(p.baseUrl).replace(/\/+$/, ''),
      model: p.model,
      apiKeyEnv: p.apiKeyEnv || null,
      timeoutMs: Number(p.timeoutMs) || config.ai.requestTimeoutMs,
      // SEMANTICA DI maxRetries (Fase 16.1): numero di TENTATIVI AGGIUNTIVI
      // dopo il primo. maxRetries=0 -> una sola chiamata; maxRetries=1 -> due
      // chiamate totali. Coerente con reasoningEngine (attempt 0..maxRetries).
      maxRetries: parseMaxRetries(p.maxRetries !== undefined ? p.maxRetries : config.ai.maxRetries, p.name),
      costPer1kInput: Number(p.costPer1kInput) || 0,
      costPer1kOutput: Number(p.costPer1kOutput) || 0,
      enabled: p.enabled !== false
    }));
}

// Limite massimo di tentativi aggiuntivi: previene retry di fatto infiniti.
const MAX_RETRIES_LIMIT = 10;

// Valida maxRetries: solo interi da 0 a MAX_RETRIES_LIMIT. Valori negativi,
// decimali o non numerici INTERROMPONO l'avvio con errore chiaro (fail-fast,
// nessun fallback silenzioso a valori potenzialmente pericolosi).
function parseMaxRetries(value, providerName) {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 0 || value > MAX_RETRIES_LIMIT) {
    throw new Error(
      `AI_PROVIDERS: maxRetries non valido per il provider "${providerName}": ${JSON.stringify(value)} (atteso intero da 0 a ${MAX_RETRIES_LIMIT}; semantica: tentativi AGGIUNTIVI dopo il primo)`
    );
  }
  return value;
}

const providers = parseProviders();
const stats = new Map(); // name -> statistiche

for (const p of providers) {
  stats.set(p.name, {
    status: 'non_verificato',
    lastError: null,
    calls: 0,
    failures: 0,
    tokensIn: 0,
    tokensOut: 0,
    costUsd: 0,
    lastLatencyMs: null,
    lastSuccessAt: null
  });
}

function getStats(name) {
  if (!stats.has(name)) {
    stats.set(name, {
      status: 'non_verificato',
      lastError: null,
      calls: 0,
      failures: 0,
      tokensIn: 0,
      tokensOut: 0,
      costUsd: 0,
      lastLatencyMs: null,
      lastSuccessAt: null
    });
  }
  return stats.get(name);
}

function configured() {
  return providers.filter((p) => p.enabled);
}

function hasProviders() {
  return configured().length > 0;
}

function missingKey(provider) {
  return !provider.apiKeyEnv || !process.env[provider.apiKeyEnv];
}

// VALIDAZIONE DELLA RISPOSTA (Fase 16.1): una risposta HTTP 200 NON e'
// automaticamente un successo. Il provider e' utilizzabile SOLO se la risposta
// rispetta il protocollo supportato (openai-compatible /chat/completions,
// unico protocollo attualmente implementato nel progetto).
// Regole:
//   - oggetto JSON valido (non array, non null);
//   - errore applicativo esplicito ({error: ...}) -> rifiuto con motivo;
//   - campo "choices" presente, array NON vuoto;
//   - prima scelta con "message" oggetto e "content" stringa NON vuota;
//   - "usage" opzionale: se presente deve essere un oggetto (i campi mancanti
//     NON generano valori finti: token e costo restano 0).
function validateProviderBody(providerName, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, reason: 'risposta non strutturata (JSON valido ma non un oggetto)' };
  }
  if (body.error) {
    const detail =
      typeof body.error === 'object' && body.error !== null
        ? String(body.error.message || body.error.code || 'errore del provider')
        : String(body.error);
    return { ok: false, reason: `errore applicativo del provider: ${detail.slice(0, 200)}` };
  }
  if (!Array.isArray(body.choices)) {
    return { ok: false, reason: 'campo "choices" assente o di tipo errato' };
  }
  if (body.choices.length === 0) {
    return { ok: false, reason: '"choices" vuoto: nessun contenuto utilizzabile' };
  }
  const first = body.choices[0];
  if (!first || typeof first !== 'object' || Array.isArray(first)) {
    return { ok: false, reason: 'prima scelta assente o di tipo errato' };
  }
  if (!first.message || typeof first.message !== 'object' || Array.isArray(first.message)) {
    return { ok: false, reason: 'campo "message" mancante o di tipo errato nella prima scelta' };
  }
  if (typeof first.message.content !== 'string') {
    return { ok: false, reason: 'campo "content" mancante o di tipo errato' };
  }
  if (first.message.content.length === 0) {
    return { ok: false, reason: 'contenuto vuoto: risposta non utilizzabile' };
  }
  if (
    body.usage !== undefined &&
    body.usage !== null &&
    (typeof body.usage !== 'object' || Array.isArray(body.usage))
  ) {
    return { ok: false, reason: 'campo "usage" presente ma di tipo errato' };
  }
  return { ok: true, content: first.message.content, usage: body.usage || {} };
}

// Pausa tra i tentativi (backoff), interrompibile tramite AbortSignal: un
// annullamento durante l'attesa interrompe il ciclo di retry senza attese residue.
function abortableDelay(ms, signal) {
  if (signal && signal.aborted) {
    return Promise.reject(new Error('richiesta annullata prima del retry'));
  }
  return new Promise((resolve, reject) => {
    const cleanup = () => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    };
    const onAbort = () => {
      cleanup();
      reject(new Error('richiesta annullata durante il backoff'));
    };
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
  });
}

// Backoff esponenziale deterministico (senza jitter, per verify deterministica):
// 500ms, 1000ms, 2000ms... plafoniere a 5s. Documentato in DEVELOPMENT.md.
function backoffMs(attempt) {
  return Math.min(5000, 250 * 2 ** attempt);
}

async function callProvider(provider, messages, options = {}) {
  const stat = getStats(provider.name);
  const apiKey = provider.apiKeyEnv ? process.env[provider.apiKeyEnv] : null;
  if (!apiKey) {
    const err = new Error(`API key non disponibile (variabile ${provider.apiKeyEnv || 'non configurata'})`);
    err.code = 'NO_KEY';
    throw err;
  }

  const controller = new AbortController();
  // Timeout per singolo tentativo + annullamento esterno via AbortSignal.
  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) controller.abort();
    else options.signal.addEventListener('abort', onExternalAbort, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), provider.timeoutMs);
  try {
    const started = Date.now();
    const res = await fetch(`${provider.baseUrl}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`
      },
      body: JSON.stringify({ model: provider.model, messages }),
      signal: controller.signal
    });
    stat.lastLatencyMs = Date.now() - started;

    if (!res.ok) {
      const text = await res.text().catch(() => '');
      const err = new Error(`HTTP ${res.status} dal provider ${provider.name}: ${text.slice(0, 200)}`);
      err.code = 'PROVIDER_HTTP';
      throw err;
    }
    const body = await res.json();
    // VALIDAZIONE PRIMA di qualunque contabilizzazione: risposta 200 con
    // struttura assente/vuota/malformata NON e' un successo e NON marca il
    // provider come operativo (fail-safe, nessun falso positivo).
    const verdict = validateProviderBody(provider.name, body);
    if (!verdict.ok) {
      const err = new Error(`risposta non valida dal provider ${provider.name}: ${verdict.reason}`);
      err.code = 'PROVIDER_RESPONSE';
      throw err;
    }
    const content = verdict.content;
    const usage = verdict.usage;

    stat.calls += 1;
    // Campi usage opzionali: mancanti -> 0, mai valori inventati.
    stat.tokensIn += Number(usage.prompt_tokens) || 0;
    stat.tokensOut += Number(usage.completion_tokens) || 0;
    stat.costUsd =
      Math.round(
        (stat.costUsd +
          ((Number(usage.prompt_tokens) || 0) / 1000) * provider.costPer1kInput +
          ((Number(usage.completion_tokens) || 0) / 1000) * provider.costPer1kOutput) *
          1e6
      ) / 1e6;
    stat.status = 'operativo'; // dichiarato operativo SOLO dopo una risposta VALIDA e utilizzabile
    stat.lastSuccessAt = new Date().toISOString();
    stat.lastError = null;

    eventBus.publish('ai', {
      scope: 'provider_call',
      provider: provider.name,
      ok: true,
      latencyMs: stat.lastLatencyMs
    });
    return { content, usage };
  } finally {
    clearTimeout(timer);
    if (options.signal) options.signal.removeEventListener('abort', onExternalAbort);
  }
}

// Esegue una richiesta con retry per provider e fallback lungo la catena configurata.
async function chat(messages, options = {}) {
  const chain = configured();
  if (chain.length === 0) {
    return {
      ok: false,
      reason: 'nessun provider AI configurato (imposta AI_PROVIDERS e le relative API key)',
      mode: 'nessuno'
    };
  }
  const requested = options.provider ? chain.filter((p) => p.name === options.provider) : chain;
  const errors = [];

  for (const provider of requested) {
    const stat = getStats(provider.name);
    if (missingKey(provider)) {
      errors.push(`${provider.name}: API key assente (${provider.apiKeyEnv})`);
      continue;
    }
    // SEMANTICA (Fase 16.1): maxRetries = tentativi AGGIUNTIVI dopo il primo.
    // Totale chiamate per provider = maxRetries + 1 (maxRetries=0 -> 1 chiamata).
    // Coerente con reasoningEngine. Interruzione con successo al primo esito valido.
    const totalAttempts = provider.maxRetries + 1;
    for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
      try {
        const result = await callProvider(provider, messages, options);
        return { ok: true, content: result.content, provider: provider.name, usage: result.usage, mode: 'provider' };
      } catch (err) {
        stat.failures += 1;
        stat.lastError = err.message;
        errors.push(`${provider.name} (tentativo ${attempt}/${totalAttempts}): ${err.message}`);
        eventBus.publish('ai', { scope: 'provider_error', provider: provider.name, error: err.message });
        if (attempt < totalAttempts) {
          // Backoff esponenziale tra tentativi, interrompibile via options.signal.
          await abortableDelay(backoffMs(attempt), options.signal);
        }
      }
    }
  }
  return { ok: false, reason: errors.join(' | '), mode: 'fallback_esaurito' };
}

function snapshot() {
  return {
    hasProviders: hasProviders(),
    chain: configured().map((p) => p.name),
    providers: [...stats.entries()].map(([name, s]) => ({
      name,
      status: s.status,
      lastError: s.lastError,
      calls: s.calls,
      failures: s.failures,
      tokensIn: s.tokensIn,
      tokensOut: s.tokensOut,
      costUsd: s.costUsd,
      lastLatencyMs: s.lastLatencyMs,
      lastSuccessAt: s.lastSuccessAt
    })),
    totals: {
      tokensIn: [...stats.values()].reduce((a, s) => a + s.tokensIn, 0),
      tokensOut: [...stats.values()].reduce((a, s) => a + s.tokensOut, 0),
      costUsd: Math.round([...stats.values()].reduce((a, s) => a + s.costUsd, 0) * 1e6) / 1e6
    }
  };
}

module.exports = { chat, snapshot, hasProviders, configured, getStats, parseProviders };
