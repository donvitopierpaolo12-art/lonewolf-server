const config = require('../config');
const persist = require('../persist/stateStore');

// MEMORY MANAGER: memoria controllata di correzioni e lezioni apprese.
// Solo voci validate, non duplicate e prive di segreti vengono conservate;
// il limite e' config.ai.memoryLimit e la scadenza config.ai.memoryTtlMs (0 = senza scadenza).
const memory = [];

// Pattern per il rilevamento accidentale di segreti nelle lezioni.
// Una lezione che contiene un segreto NON viene mai memorizzata (fail-closed).
const SECRET_PATTERNS = [
  { name: 'api_key_assignment', regex: /\b(api[_-]?key|password|secret|token)\b\s*[:=]\s*\S{8,}/i },
  { name: 'openai_style_key', regex: /sk-[A-Za-z0-9_-]{16,}/i },
  { name: 'aws_access_key', regex: /AKIA[0-9A-Z]{16}/ },
  { name: 'github_token', regex: /gh[pousr]_[A-Za-z0-9]{20,}/ },
  { name: 'private_key_block', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'bearer_token', regex: /\bbearer\s+[A-Za-z0-9._-]{20,}/i },
  { name: 'jwt', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/ }
];

function containsSecret(text) {
  if (typeof text !== 'string') return null;
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.regex.test(text)) return pattern.name;
  }
  return null;
}

// Chiave di deduplicazione: testo normalizzato (minuscole, spazi collassati).
function normalizeLesson(text) {
  return text.toLowerCase().replace(/\s+/g, ' ').trim();
}

// Rimuove le voci scadute. Ritorna il numero di voci rimosse.
function pruneExpired() {
  const ttl = config.ai.memoryTtlMs;
  if (!ttl || ttl <= 0) return 0;
  const now = Date.now();
  let removed = 0;
  for (let i = memory.length - 1; i >= 0; i -= 1) {
    const ts = Date.parse(memory[i].ts);
    if (Number.isFinite(ts) && now - ts > ttl) {
      memory.splice(i, 1);
      removed += 1;
    }
  }
  return removed;
}

function remember(entry) {
  if (!entry || typeof entry.lesson !== 'string' || entry.lesson.trim().length === 0)
    return { ok: false, reason: 'lezione non valida' };
  const secret = containsSecret(entry.lesson);
  if (secret) return { ok: false, reason: `lezione rifiutata: possibile segreto (${secret})` };
  const normalized = normalizeLesson(entry.lesson);
  const duplicate = memory.find((m) => m.normalized === normalized);
  if (duplicate) {
    duplicate.timesApplied += 1;
    return { ok: false, reason: 'lezione duplicata', duplicateOf: duplicate.id };
  }
  const item = {
    id: `mem-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`,
    ts: new Date().toISOString(),
    lesson: entry.lesson.trim().slice(0, 1000),
    normalized,
    source: String(entry.source || 'reasoning').slice(0, 50),
    timesApplied: 0
  };
  memory.unshift(item);
  pruneExpired();
  while (memory.length > config.ai.memoryLimit) memory.pop();
  persist.saveSoon();
  return { ok: true, item };
}

function list(limit = 20) {
  pruneExpired();
  return memory.slice(0, limit);
}

function apply(lessonPrefix) {
  pruneExpired();
  const item = memory.find((m) => m.lesson.startsWith(lessonPrefix));
  if (item) item.timesApplied += 1;
  return Boolean(item);
}

function clear() {
  memory.length = 0;
  persist.saveSoon();
}

function collect() {
  return { memory: memory.slice(0, config.ai.memoryLimit) };
}

function restore(data) {
  if (!data || !Array.isArray(data.memory)) return;
  for (const item of data.memory) {
    if (
      item &&
      typeof item.lesson === 'string' &&
      typeof item.ts === 'string' &&
      !containsSecret(item.lesson) &&
      memory.length < config.ai.memoryLimit
    ) {
      memory.push({
        id: String(item.id || `mem-restored-${memory.length}`),
        ts: item.ts,
        lesson: item.lesson.slice(0, 1000),
        normalized: normalizeLesson(item.lesson),
        source: String(item.source || 'restored').slice(0, 50),
        timesApplied: Number(item.timesApplied) || 0
      });
    }
  }
}

persist.registerCollector('aiMemory', collect);
persist.registerValidator('aiMemory', (data) => Boolean(data && Array.isArray(data.memory)));

module.exports = { remember, list, apply, clear, collect, restore, containsSecret };
