const config = require('../config');
const eventBus = require('../events/eventBus');
const protocol = require('./protocol');
const persist = require('../persist/stateStore');
const { createSpecialist } = require('./specialistFactory');
const analyst = require('./analyst');
const developer = require('./developer');
const researcher = require('./researcher');
const planner = require('./planner');

// LONEWOLF ORCHESTRATOR: coordinamento reale tra agenti specialisti.
// - Decompone il task (planner), assegna i passi agli specialisti via protocollo,
//   raccoglie i risultati con timeout per passo, retry limitato, prevenzione cicli,
//   verifica reciproca dei risultati (cross-check) e gestione dei conflitti.

const specialists = {
  analyst: createSpecialist('analyst', analyst.analyze),
  developer: createSpecialist('developer', developer.analyze),
  researcher: createSpecialist('researcher', researcher.analyze),
  planner: createSpecialist('planner', planner.analyze)
};

const stats = {
  startedAt: null,
  tasksTotal: 0,
  tasksCompleted: 0,
  tasksFailed: 0,
  stepsDispatched: 0,
  stepsTimedOut: 0,
  conflictsDetected: 0
};

const activeTasks = new Map(); // taskId -> { description, received, startedAt }
const history = []; // risultati recenti
const seenResults = new Map(); // taskId -> Set di chiavi risultato (anti-duplicato / anti-ciclo)

const cfg = config.orchestrator;

function record(taskId, agent, ok, summary) {
  history.unshift({ ts: new Date().toISOString(), taskId, agent, ok, summary });
  if (history.length > cfg.historyLimit) history.pop();
  eventBus.publish('agents', { scope: 'orchestrator', taskId, agent, ok, summary });
}

function onTaskResult(payload) {
  const taskId = payload && payload.taskId;
  const entry = activeTasks.get(taskId);
  if (!entry) {
    record(taskId, payload.agent, false, 'risultato per task sconosciuto o scaduto (possibile ciclo: scartato)');
    return;
  }
  const seen = seenResults.get(taskId) || new Set();
  const dedupeKey = `${payload.agent}:${payload.ok}:${JSON.stringify(payload.result || payload.error || '')}`;
  if (seen.has(dedupeKey)) {
    record(taskId, payload.agent, false, 'risultato duplicato scartato (protezione anti-ciclo)');
    stats.conflictsDetected += 1;
    return;
  }
  seen.add(dedupeKey);
  seenResults.set(taskId, seen);
  entry.received.push(payload);
}

// Verifica reciproca: un risultato è accettato se ben formato e coerente; l'analista
// rileva incoerenze macroscopiche (risultato vuoto quando c'è input, confidence bassa).
function verifyResult(agent, payload, inputLength) {
  if (!payload || payload.ok !== true)
    return { verified: false, reason: (payload && payload.error) || 'agente ha fallito' };
  const result = payload.result;
  if (result === undefined || result === null) return { verified: false, reason: 'risultato assente' };
  const serialized = JSON.stringify(result);
  if (serialized.length < 3) return { verified: false, reason: 'risultato vuoto' };
  if (inputLength > 40 && serialized.length < 12) {
    stats.conflictsDetected += 1;
    return { verified: false, reason: 'risultato sospettamente povero rispetto all\u2019input (conflitto segnalato)' };
  }
  if (agent === 'analyst' && result.confidence !== undefined && result.confidence < 0.2) {
    return { verified: false, reason: 'confidenza analista troppo bassa' };
  }
  return { verified: true };
}

function dispatchStep(taskId, agent, input, description, inputLength) {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => {
      stats.stepsTimedOut += 1;
      record(taskId, agent, false, `timeout dopo ${cfg.stepTimeoutMs}ms`);
      resolve({ agent, ok: false, error: `timeout del passo (${cfg.stepTimeoutMs}ms)` });
    }, cfg.stepTimeoutMs);
    // Nessun unref(): mentre un passo è in volo questi timer sono il meccanismo di
    // esecuzione attiva e devono tenere vivo l'event loop (un unref() fa terminare
    // con codice 0 un processo standalone con la Promise ancora pendente).

    const poll = setInterval(() => {
      const entry = activeTasks.get(taskId);
      if (!entry) {
        clearInterval(poll);
        clearTimeout(timeout);
        resolve({ agent, ok: false, error: 'task cancellato' });
        return;
      }
      const payload = entry.received.find((r) => r.agent === agent && r.taskId === taskId && !r.__consumed);
      if (payload) {
        payload.__consumed = true;
        clearInterval(poll);
        clearTimeout(timeout);
        const verdict = verifyResult(agent, payload, inputLength);
        if (verdict.verified) {
          record(taskId, agent, true, 'risultato verificato');
          resolve({ agent, ok: true, result: payload.result });
        } else {
          record(taskId, agent, false, `verifica fallita: ${verdict.reason}`);
          resolve({ agent, ok: false, error: verdict.reason });
        }
      }
    }, 50);

    const sent = protocol.send('core', agent, 'task_assign', { taskId, input, description });
    stats.stepsDispatched += 1;
    if (!sent.accepted) {
      clearInterval(poll);
      clearTimeout(timeout);
      record(taskId, agent, false, `assegnazione rifiutata dal protocollo: ${sent.reason}`);
      resolve({ agent, ok: false, error: sent.reason });
    }
  });
}

async function run(description) {
  stats.tasksTotal += 1;
  const taskId = `T-${Date.now().toString(36)}-${stats.tasksTotal}`;
  const input = String(description || '').slice(0, 5000);
  if (!input) {
    stats.tasksFailed += 1;
    return { ok: false, error: 'descrizione del task vuota' };
  }

  activeTasks.set(taskId, { description: input, received: [], startedAt: Date.now() });
  seenResults.set(taskId, new Set());

  try {
    // 1) pianificazione
    const plan = await dispatchStep(taskId, 'planner', input, `pianifica: ${input.slice(0, 100)}`, input.length);

    // 2) analisi con retry controllato
    let analysis = await dispatchStep(taskId, 'analyst', input, `analizza: ${input.slice(0, 100)}`, input.length);
    if (!analysis.ok) {
      analysis = await dispatchStep(taskId, 'analyst', input, `analizza (retry): ${input.slice(0, 100)}`, input.length);
    }

    // 3) revisione del codice solo se il task lo richiede
    let devReview = null;
    if (/codice|code|bug|funzione|script/i.test(input)) {
      devReview = await dispatchStep(taskId, 'developer', input, `revisione: ${input.slice(0, 100)}`, input.length);
    }

    // 4) verifica affidabilità se ci sono affermazioni
    let research = null;
    if (/fonte|affidab|verifica|claim|notizia|informaz/i.test(input)) {
      research = await dispatchStep(
        taskId,
        'researcher',
        input,
        `verifica fonti: ${input.slice(0, 100)}`,
        input.length
      );
    }

    const steps = [plan, analysis, devReview, research].filter(Boolean);
    const ok = steps.every((step) => step.ok);
    if (ok) stats.tasksCompleted += 1;
    else stats.tasksFailed += 1;

    return {
      ok,
      taskId,
      steps,
      completed: steps.filter((s) => s.ok).length,
      failed: steps.filter((s) => !s.ok).length
    };
  } finally {
    activeTasks.delete(taskId);
    seenResults.delete(taskId);
  }
}

function start() {
  if (stats.startedAt) return;
  stats.startedAt = new Date().toISOString();
  for (const specialist of Object.values(specialists)) specialist.start();
  protocol.register('core', 'task_result', onTaskResult);
  console.log('[ORCHESTRATORE] Agenti specializzati online: analyst, developer, researcher, planner');
}

function stop() {
  if (!stats.startedAt) return;
  stats.startedAt = null;
  for (const specialist of Object.values(specialists)) specialist.stop();
  protocol.unregisterAll('core');
}

function snapshot() {
  return {
    orchestrator: 'LONEWOLF ORCHESTRATOR',
    startedAt: stats.startedAt,
    online: Boolean(stats.startedAt),
    stats: { ...stats },
    specialists: Object.values(specialists).map((s) => s.snapshot()),
    activeTasks: [...activeTasks.entries()].map(([id, t]) => ({
      id,
      description: t.description.slice(0, 80),
      received: t.received.length
    })),
    history: history.slice(0, 15),
    limits: { stepTimeoutMs: cfg.stepTimeoutMs, maxSteps: cfg.maxSteps, maxRetries: cfg.maxRetries }
  };
}

function collect() {
  return { stats: { ...stats }, history: history.slice(0, 20) };
}

function restore(data) {
  if (!data || typeof data.stats !== 'object') return;
  for (const key of [
    'tasksTotal',
    'tasksCompleted',
    'tasksFailed',
    'stepsDispatched',
    'stepsTimedOut',
    'conflictsDetected'
  ]) {
    const value = Number(data.stats[key]);
    if (Number.isFinite(value) && value > stats[key]) stats[key] = Math.floor(value);
  }
  if (Array.isArray(data.history) && history.length === 0) {
    for (const item of data.history.slice(0, 20)) {
      if (item && typeof item.ts === 'string' && typeof item.taskId === 'string') history.push(item);
    }
  }
}

persist.registerCollector('orchestrator', collect);
persist.registerValidator('orchestrator', (data) => Boolean(data && data.stats));

module.exports = { run, start, stop, snapshot, restore, verifyResult };
