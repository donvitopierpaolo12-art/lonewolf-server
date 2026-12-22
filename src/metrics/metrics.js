const os = require('os');
const config = require('../config');
const eventBus = require('../events/eventBus');
const { uptime } = require('../utils/runtime');
const sseClients = require('../sse/clients');
const persist = require('../persist/stateStore');

const startedAtMs = Date.parse(config.startedAt);

const routes = new Map();
const statusCodes = new Map();
let totalRequests = 0;

// CAP DELLA MAPPA DELLE ROUTE (audit finale): le route NON riconosciute dal
// router (404 su /api/<path> arbitrari) generano una chiave per path distinto;
// senza cap, un flood di path univoci fa crescere la mappa (e lo stato
// persistito da collect/restore) senza tetto. Come nelle strutture di
// sicurezza (Fase 18): eviction deterministica SOLO quando la mappa e' piena
// (O(n) in quel caso, zero costo sulle richieste normali), eliminando
// l'ingresso con conteggio MINORE — le route legittime ad alto traffico
// sopravvivono, il flood a 1 richiesta per path si auto-elimina.
const MAX_ROUTES = 500;

function ensureRoutesCapacity(key) {
  if (routes.size < MAX_ROUTES || routes.has(key)) return;
  let minKey = null;
  let minCount = Infinity;
  for (const [k, v] of routes) {
    if (v.count < minCount) {
      minCount = v.count;
      minKey = k;
    }
  }
  if (minKey !== null) routes.delete(minKey);
}

let lastCpuSnapshot = os.cpus();
let lastProcCpu = process.cpuUsage();
let lastSampleAt = Date.now();
let current = null;
let timer = null;

function round(value, decimals = 1) {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

function cpuSamples() {
  const now = Date.now();
  const cpus = os.cpus();

  let idle = 0;
  let total = 0;
  cpus.forEach((cpu, i) => {
    const prev = lastCpuSnapshot[i] ? lastCpuSnapshot[i].times : cpu.times;
    idle += cpu.times.idle - prev.idle;
    total +=
      cpu.times.user -
      prev.user +
      (cpu.times.nice - prev.nice) +
      (cpu.times.sys - prev.sys) +
      (cpu.times.irq - prev.irq) +
      (cpu.times.idle - prev.idle);
  });
  lastCpuSnapshot = cpus;

  const procDelta = process.cpuUsage(lastProcCpu);
  lastProcCpu = process.cpuUsage();

  const elapsedMs = Math.max(1, now - lastSampleAt);
  lastSampleAt = now;

  const systemPercent = total > 0 ? (1 - idle / total) * 100 : 0;
  const processPercent = ((procDelta.user + procDelta.system) / 1000 / elapsedMs) * 100;

  return { systemPercent, processPercent };
}

function trackRequest(route, method, statusCode, durationMs) {
  totalRequests += 1;
  statusCodes.set(statusCode, (statusCodes.get(statusCode) || 0) + 1);

  const key = `${method} ${route}`;
  ensureRoutesCapacity(key);
  const entry = routes.get(key) || { count: 0, totalMs: 0, errors: 0 };
  entry.count += 1;
  entry.totalMs += durationMs;
  if (statusCode >= 500) entry.errors += 1;
  routes.set(key, entry);
}

function apiStats() {
  return Array.from(routes.entries())
    .map(([endpoint, entry]) => ({
      endpoint,
      calls: entry.count,
      avgMs: round(entry.totalMs / entry.count),
      errors: entry.errors
    }))
    .sort((a, b) => b.calls - a.calls)
    .slice(0, 15);
}

function sample() {
  const { systemPercent, processPercent } = cpuSamples();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const mem = process.memoryUsage();

  current = {
    server: 'LONEWOLF SERVER',
    ts: new Date().toISOString(),
    uptime: uptime(startedAtMs),
    requests: {
      total: totalRequests,
      byStatus: Object.fromEntries([...statusCodes.entries()].sort((a, b) => a[0] - b[0]))
    },
    api: apiStats(),
    system: {
      cpuPercent: round(systemPercent),
      ramPercent: round(((totalMem - freeMem) / totalMem) * 100),
      ramUsedBytes: totalMem - freeMem,
      ramTotalBytes: totalMem,
      loadAvg: os.loadavg().map((v) => round(v, 2))
    },
    process: {
      rssBytes: mem.rss,
      heapUsedBytes: mem.heapUsed,
      heapTotalBytes: mem.heapTotal,
      heapPercent: round((mem.heapUsed / mem.heapTotal) * 100),
      cpuPercent: round(processPercent)
    },
    sseClients: sseClients.count()
  };

  return current;
}

function current_() {
  return current || sample();
}

function start() {
  if (timer) return;
  const snapshot = sample();
  eventBus.publish('metrics', snapshot);
  timer = setInterval(() => {
    const snapshot = sample();
    eventBus.publish('metrics', snapshot);
  }, config.metricsIntervalMs);
}

function stop() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}

function collect() {
  return {
    totalRequests,
    statusCodes: [...statusCodes.entries()],
    routes: [...routes.entries()].slice(0, MAX_ROUTES).map(([key, entry]) => ({ key, ...entry }))
  };
}

function restore(data) {
  if (!data) return;
  const restoredTotal = Number(data.totalRequests);
  if (Number.isFinite(restoredTotal) && restoredTotal > totalRequests) totalRequests = Math.floor(restoredTotal);
  if (Array.isArray(data.statusCodes)) {
    for (const [code, count] of data.statusCodes) {
      const c = Number(code);
      const n = Number(count);
      if (Number.isInteger(c) && Number.isFinite(n) && n > (statusCodes.get(c) || 0)) statusCodes.set(c, Math.floor(n));
    }
  }
  if (Array.isArray(data.routes)) {
    for (const row of data.routes.slice(0, MAX_ROUTES)) {
      if (!row || typeof row.key !== 'string') continue;
      const count = Number(row.count);
      const totalMs = Number(row.totalMs);
      const errors = Number(row.errors);
      if (!Number.isFinite(count) || count <= 0) continue;
      const existing = routes.get(row.key) || { count: 0, totalMs: 0, errors: 0 };
      if (count > existing.count) {
        // Il ripristino rispetta lo stesso cap della raccolta runtime
        // (audit finale): uno stato persistito non puo' re-ingrossare la
        // mappa oltre MAX_ROUTES.
        ensureRoutesCapacity(row.key);
        routes.set(row.key, {
          count: Math.floor(count),
          totalMs: Number.isFinite(totalMs) && totalMs > existing.totalMs ? totalMs : existing.totalMs,
          errors: Number.isFinite(errors) && errors > existing.errors ? Math.floor(errors) : existing.errors
        });
      }
    }
  }
}

persist.registerCollector('metrics', collect);
persist.registerValidator('metrics', (data) =>
  Boolean(data && (Number.isFinite(Number(data.totalRequests)) || Array.isArray(data.routes)))
);

module.exports = { start, stop, sample, current: current_, trackRequest, collect, restore, MAX_ROUTES };
