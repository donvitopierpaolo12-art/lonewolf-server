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
      maxRetries: Number(p.maxRetries ?? config.ai.maxRetries),
      costPer1kInput: Number(p.costPer1kInput) || 0,
      costPer1kOutput: Number(p.costPer1kOutput) || 0,
      enabled: p.enabled !== false
    }));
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

async function callProvider(provider, messages) {
  const stat = getStats(provider.name);
  const apiKey = provider.apiKeyEnv ? process.env[provider.apiKeyEnv] : null;
  if (!apiKey) {
    const err = new Error(`API key non disponibile (variabile ${provider.apiKeyEnv || 'non configurata'})`);
    err.code = 'NO_KEY';
    throw err;
  }

  const controller = new AbortController();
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
    const content =
      body && body.choices && body.choices[0] && body.choices[0].message
        ? String(body.choices[0].message.content || '')
        : '';
    const usage = body.usage || {};

    stat.calls += 1;
    stat.tokensIn += Number(usage.prompt_tokens) || 0;
    stat.tokensOut += Number(usage.completion_tokens) || 0;
    stat.costUsd =
      Math.round(
        (stat.costUsd +
          ((Number(usage.prompt_tokens) || 0) / 1000) * provider.costPer1kInput +
          ((Number(usage.completion_tokens) || 0) / 1000) * provider.costPer1kOutput) *
          1e6
      ) / 1e6;
    stat.status = 'operativo'; // dichiarato operativo SOLO dopo una chiamata reale riuscita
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
    for (let attempt = 1; attempt <= Math.max(1, provider.maxRetries); attempt += 1) {
      try {
        const result = await callProvider(provider, messages);
        return { ok: true, content: result.content, provider: provider.name, usage: result.usage, mode: 'provider' };
      } catch (err) {
        stat.failures += 1;
        stat.lastError = err.message;
        errors.push(`${provider.name} (tentativo ${attempt}): ${err.message}`);
        eventBus.publish('ai', { scope: 'provider_error', provider: provider.name, error: err.message });
        if (attempt < provider.maxRetries) {
          await new Promise((resolve) => setTimeout(resolve, Math.min(2000, 250 * 2 ** attempt)));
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
