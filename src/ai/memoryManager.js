const config = require('../config');
const persist = require('../persist/stateStore');

// MEMORY MANAGER: memoria controllata di correzioni e lezioni apprese.
// Solo voci validate vengono conservate; il limite è config.ai.memoryLimit.
const memory = [];

function remember(entry) {
  if (!entry || typeof entry.lesson !== 'string' || entry.lesson.trim().length === 0)
    return { ok: false, reason: 'lezione non valida' };
  const item = {
    id: `mem-${Date.now().toString(36)}-${Math.floor(Math.random() * 1e6).toString(36)}`,
    ts: new Date().toISOString(),
    lesson: entry.lesson.trim().slice(0, 1000),
    source: String(entry.source || 'reasoning').slice(0, 50),
    timesApplied: 0
  };
  memory.unshift(item);
  while (memory.length > config.ai.memoryLimit) memory.pop();
  persist.saveSoon();
  return { ok: true, item };
}

function list(limit = 20) {
  return memory.slice(0, limit);
}

function apply(lessonPrefix) {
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
      memory.length < config.ai.memoryLimit
    ) {
      memory.push({
        id: String(item.id || `mem-restored-${memory.length}`),
        ts: item.ts,
        lesson: item.lesson.slice(0, 1000),
        source: String(item.source || 'restored').slice(0, 50),
        timesApplied: Number(item.timesApplied) || 0
      });
    }
  }
}

persist.registerCollector('aiMemory', collect);
persist.registerValidator('aiMemory', (data) => Boolean(data && Array.isArray(data.memory)));

module.exports = { remember, list, apply, clear, collect, restore };
