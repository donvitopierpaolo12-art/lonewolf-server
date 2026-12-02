const crypto = require('crypto');
const config = require('../config');
const persist = require('../persist/stateStore');
const eventBus = require('../events/eventBus');

// INTELLIGENT TASK PLANNER (Fase 15.2): pianificazione tracciabile e
// verificabile dei task multi-agente.
//
// - Riceve un obiettivo e lo scompone in sotto-attivita con dipendenze,
//   priorita e agente assegnato (selezione per competenza).
// - Valida il piano: dipendenze sconosciute, task duplicati, DIPENDENZE
//   CICLICHE (algoritmo di Kahn) e descrizioni vuote bloccano il piano.
// - Traccia l'esecuzione: stati pending/running/completed/failed/timeout,
//   retry controllati (cap config.orchestrator.maxRetries), monitoraggio del
//   completamento e delle durate.
// - Recupero dei task interrotti: al ripristino (e on-demand) i task rimasti
//   "running" oltre il timeout tornano pending o failed se i retry sono esauriti.
// - Piani persistiti con ripristino validato.

const TASK_STATES = ['pending', 'running', 'completed', 'failed', 'timeout'];
const AGENT_KEYWORDS = [
  { agent: 'developer', pattern: /codice|code|bug|funzione|script|refactor/i },
  { agent: 'researcher', pattern: /fonte|affidab|verifica|claim|notizia|informaz|ricerca/i },
  { agent: 'planner', pattern: /pianifica|piano|pianificaz|schedul|organizza/i },
  { agent: 'analyst', pattern: /.*/ } // fallback: analista generico
];
const PRIORITY_KEYWORDS = /urgente|critico|subito|priorita|security|sicurezza|immediato/i;

const plans = new Map(); // planId -> plan
const MAX_PLANS = 100;
const PLAN_STATUSES = ['ready', 'completed', 'failed', 'cancelled'];

// Guardia di eviction (Fase 18): i piani attualmente IN ESECUZIONE non vengono
// mai eliminati dalla capacita' massima. La guardia e' registrata dal plan
// runner (isRunning) per evitare dipendenze circolari.
let runningGuard = null;

function setRunningGuard(fn) {
  runningGuard = typeof fn === 'function' ? fn : null;
}

function pianoProtetto(planId) {
  return Boolean(runningGuard && runningGuard(planId));
}

function selectAgent(description) {
  for (const { agent, pattern } of AGENT_KEYWORDS) {
    if (pattern.test(description)) return agent;
  }
  return 'analyst';
}

function newId(prefix) {
  return `${prefix}-${Date.now().toString(36)}-${crypto.randomBytes(4).toString('hex')}`;
}

function makeTask(description, index, deps) {
  return {
    id: `${newId('TSK')}-${index}`,
    order: index,
    description: String(description).slice(0, 300),
    agent: selectAgent(description),
    priority: PRIORITY_KEYWORDS.test(description) ? 'alta' : 'normale',
    dependsOn: deps,
    status: 'pending',
    attempts: 0,
    result: null,
    error: null,
    startedAt: null,
    finishedAt: null,
    durationMs: null
  };
}

// Validazione strutturale del piano (usabile anche su piani esterni).
function validatePlan(plan) {
  if (!plan || !Array.isArray(plan.tasks) || plan.tasks.length === 0) {
    return { ok: false, reason: 'piano vuoto o senza task' };
  }
  if (plan.tasks.length > config.orchestrator.maxSteps) {
    return { ok: false, reason: `piano con troppi task (max ${config.orchestrator.maxSteps})` };
  }
  const ids = new Set();
  for (const task of plan.tasks) {
    if (!task || typeof task.id !== 'string' || task.id.length === 0) {
      return { ok: false, reason: 'task senza identificativo' };
    }
    if (ids.has(task.id)) return { ok: false, reason: `task duplicato "${task.id}"` };
    if (!task.description || String(task.description).trim().length === 0) {
      return { ok: false, reason: `task "${task.id}" senza descrizione` };
    }
    ids.add(task.id);
  }
  for (const task of plan.tasks) {
    for (const dep of task.dependsOn || []) {
      if (!ids.has(dep)) return { ok: false, reason: `task "${task.id}" dipende da "${dep}" inesistente` };
    }
  }
  // Rilevazione dipendenze cicliche (algoritmo di Kahn).
  const indegree = new Map();
  const adjacency = new Map();
  for (const task of plan.tasks) {
    indegree.set(task.id, 0);
    adjacency.set(task.id, []);
  }
  for (const task of plan.tasks) {
    for (const dep of task.dependsOn || []) {
      adjacency.get(dep).push(task.id);
      indegree.set(task.id, indegree.get(task.id) + 1);
    }
  }
  const queue = [...indegree.entries()].filter(([, d]) => d === 0).map(([id]) => id);
  let processed = 0;
  while (queue.length > 0) {
    const node = queue.shift();
    processed += 1;
    for (const next of adjacency.get(node)) {
      const d = indegree.get(next) - 1;
      indegree.set(next, d);
      if (d === 0) queue.push(next);
    }
  }
  if (processed < plan.tasks.length) {
    const cyclic = [...indegree.entries()].filter(([, d]) => d > 0).map(([id]) => id);
    return { ok: false, reason: `dipendenze cicliche tra i task: ${cyclic.join(', ')}` };
  }
  return { ok: true };
}

// Creazione del piano a partire dall'obiettivo: segmenta la descrizione,
// assegna priorita, agente e dipendenze lineari (il passo n dipende da n-1).
function createPlan(goal) {
  const input = String(goal || '')
    .trim()
    .slice(0, 5000);
  if (!input) return { ok: false, reason: 'obiettivo vuoto' };
  const segments = input
    .split(/[,\n;]|\s+(?:poi|quindi|dopo|e\s+poi)\s+/i)
    .map((s) => s.trim())
    .filter((s) => s.length > 2)
    .slice(0, config.orchestrator.maxSteps);
  const segmentsFinal = segments.length > 0 ? segments : [input.slice(0, 300)];
  const tasks = segmentsFinal.map((segment, i) => makeTask(segment, i + 1, []));
  // Dipendenze lineari coerenti con gli id effettivi.
  for (let i = 1; i < tasks.length; i += 1) tasks[i].dependsOn = [tasks[i - 1].id];
  const plan = {
    planId: newId('PLAN'),
    goal: input.slice(0, 500),
    tasks,
    createdAt: new Date().toISOString(),
    status: 'ready',
    stats: { completed: 0, failed: 0, retried: 0 }
  };
  const validation = validatePlan(plan);
  if (!validation.ok) return { ok: false, reason: validation.reason };
  plans.set(plan.planId, plan);
  while (plans.size > MAX_PLANS) {
    // Eviction: salta i piani in esecuzione (guardia) e rimuove il primo
    // piano NON protetto. Solo se TUTTI i piani sono protetti il cap puo'
    // essere superato temporaneamente (limitato dal numero di esecuzioni
    // concorrenti, esso stesso limitato dal lock per piano).
    let rimossa = false;
    for (const id of plans.keys()) {
      if (pianoProtetto(id)) continue;
      plans.delete(id);
      rimossa = true;
      break;
    }
    if (!rimossa) break;
  }
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'planner', action: 'plan_created', planId: plan.planId, tasks: tasks.length });
  return { ok: true, plan };
}

// Aggiornamento di stato di un task con transizioni controllate.
function updateTask(planId, taskId, status, { result = null, error = null } = {}) {
  const plan = plans.get(String(planId || ''));
  if (!plan) return { ok: false, reason: 'piano inesistente' };
  const task = plan.tasks.find((t) => t.id === String(taskId || ''));
  if (!task) return { ok: false, reason: 'task inesistente' };
  if (!TASK_STATES.includes(status)) return { ok: false, reason: `stato "${status}" non valido` };

  if (status === 'running') {
    if (task.status !== 'pending') return { ok: false, reason: `task in stato "${task.status}": non avviabile` };
    const unmet = (task.dependsOn || [])
      .map((depId) => plan.tasks.find((t) => t.id === depId))
      .filter((dep) => dep && dep.status !== 'completed');
    if (unmet.length > 0)
      return { ok: false, reason: `dipendenze non completate: ${unmet.map((d) => d.id).join(', ')}` };
    task.status = 'running';
    task.attempts += 1;
    task.startedAt = new Date().toISOString();
    eventBus.publish('agents', { scope: 'planner', action: 'task_running', planId, taskId });
    return { ok: true, task: { id: task.id, status: task.status, attempts: task.attempts } };
  }

  if (status === 'completed' || status === 'failed' || status === 'timeout') {
    if (task.status !== 'running') return { ok: false, reason: `task in stato "${task.status}": non chiudibile` };
    task.finishedAt = new Date().toISOString();
    task.durationMs = task.startedAt ? Date.parse(task.finishedAt) - Date.parse(task.startedAt) : null;
    const maxRetries = config.orchestrator.maxRetries;
    const canRetry = status !== 'completed' && task.attempts <= maxRetries;
    if (canRetry) {
      // Retry controllato: il task torna pending e sara rilanciato.
      task.status = 'pending';
      task.error = String(error || `esito "${status}"`).slice(0, 300);
      plan.stats.retried += 1;
      eventBus.publish('agents', { scope: 'planner', action: 'task_retry', planId, taskId, attempts: task.attempts });
      return { ok: true, task: { id: task.id, status: task.status, attempts: task.attempts }, retried: true };
    }
    task.status = status;
    task.result = status === 'completed' ? result : null;
    task.error = status === 'completed' ? null : String(error || `esito "${status}"`).slice(0, 300);
    if (status === 'completed') plan.stats.completed += 1;
    else plan.stats.failed += 1;
    if (task.status === 'failed' || task.status === 'timeout') {
      // Cascata del fallimento (Fase 18): i dipendenti diretti e transitivi di
      // un task fallito TERMINALMENTE non possono piu' partire: vengono chiusi
      // come falliti, cosi' il piano raggiunge sempre uno stato concluso e non
      // resta indefinitamente "ready" senza task eseguibili.
      propagaFallimento(plan, task.id);
    }
    const allDone = plan.tasks.every((t) => t.status === 'completed');
    if (allDone) plan.status = 'completed';
    else if (plan.tasks.every((t) => ['completed', 'failed', 'timeout'].includes(t.status))) plan.status = 'failed';
    eventBus.publish('agents', { scope: 'planner', action: 'task_closed', planId, taskId, status });
    persist.saveSoon();
    return { ok: true, task: { id: task.id, status: task.status, durationMs: task.durationMs } };
  }

  return { ok: false, reason: 'transizione non gestita' };
}

// Propagazione del fallimento ai dipendenti (BFS, diretti e transitivi).
function propagaFallimento(plan, failedId) {
  const coda = [failedId];
  const visti = new Set(coda);
  while (coda.length > 0) {
    const id = coda.shift();
    for (const task of plan.tasks) {
      if (task.status !== 'pending' || !(task.dependsOn || []).includes(id)) continue;
      task.status = 'failed';
      task.error = `dipendenza fallita: ${id}`.slice(0, 300);
      task.finishedAt = new Date().toISOString();
      plan.stats.failed += 1;
      eventBus.publish('agents', {
        scope: 'planner',
        action: 'task_skipped',
        planId: plan.planId,
        taskId: task.id,
        reason: 'dipendenza fallita'
      });
      if (!visti.has(task.id)) {
        visti.add(task.id);
        coda.push(task.id);
      }
    }
  }
}

// Cancellazione controllata (Fase 18): il piano passa allo stato TERMINALE
// 'cancelled' e non e' piu' eseguibile. I task ancora 'running' vengono chiusi
// come falliti con motivazione (nessun task resta bloccato in running); i
// pending restano tali ma il piano non ripartira' mai piu'.
function cancelPlan(planId) {
  const plan = plans.get(String(planId || ''));
  if (!plan) return { ok: false, reason: 'piano inesistente' };
  if (plan.status !== 'ready') {
    return { ok: false, reason: `piano in stato "${plan.status}": non cancellabile` };
  }
  let chiusi = 0;
  for (const task of plan.tasks) {
    if (task.status === 'running') {
      task.status = 'failed';
      task.error = "piano cancellato durante l'esecuzione";
      task.finishedAt = new Date().toISOString();
      plan.stats.failed += 1;
      chiusi += 1;
    }
  }
  plan.status = 'cancelled';
  persist.saveSoon();
  eventBus.publish('agents', {
    scope: 'planner',
    action: 'plan_cancelled',
    planId: plan.planId,
    runningClosed: chiusi
  });
  return { ok: true, planId: plan.planId, status: plan.status, runningClosed: chiusi };
}

// Recupero dei task interrotti: i task "running" fermi da piu del timeout
// dichiarato tornano pending (o failed se i retry sono esauriti).
function recoverInterrupted(planId) {
  const targets = planId ? [plans.get(String(planId))].filter(Boolean) : [...plans.values()];
  const timeoutMs = config.orchestrator.stepTimeoutMs;
  const recovered = [];
  for (const plan of targets) {
    for (const task of plan.tasks) {
      if (task.status !== 'running' || !task.startedAt) continue;
      if (Date.now() - Date.parse(task.startedAt) <= timeoutMs) continue;
      task.finishedAt = new Date().toISOString();
      const maxRetries = config.orchestrator.maxRetries;
      if (task.attempts <= maxRetries) {
        task.status = 'pending';
        task.error = 'task interrotto: recuperato automaticamente';
      } else {
        task.status = 'failed';
        task.error = 'task interrotto: retry esauriti';
        plan.stats.failed += 1;
      }
      recovered.push({ planId: plan.planId, taskId: task.id, status: task.status });
    }
  }
  if (recovered.length > 0) persist.saveSoon();
  return recovered;
}

// Prossimi task eseguibili del piano (dipendenze completate, stato pending).
function readyTasks(planId) {
  const plan = plans.get(String(planId || ''));
  if (!plan) return [];
  return plan.tasks.filter(
    (task) =>
      task.status === 'pending' &&
      (task.dependsOn || []).every((depId) => {
        const dep = plan.tasks.find((t) => t.id === depId);
        return dep && dep.status === 'completed';
      })
  );
}

function getPlan(planId) {
  const plan = plans.get(String(planId || ''));
  if (!plan) return null;
  return {
    ...plan,
    tasks: plan.tasks.map((t) => ({ ...t }))
  };
}

function avgDurationMs() {
  const durations = [];
  for (const plan of plans.values()) {
    for (const task of plan.tasks) {
      if (Number.isFinite(task.durationMs) && task.durationMs !== null) durations.push(task.durationMs);
    }
  }
  if (durations.length === 0) return null;
  return Math.round(durations.reduce((a, b) => a + b, 0) / durations.length);
}

function snapshot() {
  const allTasks = [];
  for (const plan of plans.values()) allTasks.push(...plan.tasks);
  return {
    taskPlanner: 'LONEWOLF TASK PLANNER',
    plans: plans.size,
    tasks: allTasks.length,
    byStatus: TASK_STATES.reduce((acc, s) => ({ ...acc, [s]: allTasks.filter((t) => t.status === s).length }), {}),
    completed: allTasks.filter((t) => t.status === 'completed').length,
    failed: allTasks.filter((t) => t.status === 'failed' || t.status === 'timeout').length,
    avgDurationMs: avgDurationMs(),
    limits: {
      maxSteps: config.orchestrator.maxSteps,
      maxRetries: config.orchestrator.maxRetries,
      stepTimeoutMs: config.orchestrator.stepTimeoutMs
    }
  };
}

function collect() {
  return { plans: [...plans.values()].slice(0, MAX_PLANS) };
}

function restore(data) {
  if (!data || !Array.isArray(data.plans)) return;
  for (const item of data.plans.slice(0, MAX_PLANS)) {
    if (!item || typeof item.planId !== 'string' || !Array.isArray(item.tasks) || plans.has(item.planId)) continue;
    const tasks = item.tasks
      .filter((t) => t && typeof t.id === 'string' && TASK_STATES.includes(t.status))
      .slice(0, config.orchestrator.maxSteps);
    if (tasks.length === 0) continue;
    plans.set(item.planId, {
      planId: item.planId,
      goal: String(item.goal || '').slice(0, 500),
      tasks: tasks.map((t) => ({
        ...t,
        description: String(t.description || '').slice(0, 300),
        agent: typeof t.agent === 'string' ? t.agent : 'analyst',
        priority: t.priority === 'alta' ? 'alta' : 'normale',
        dependsOn: Array.isArray(t.dependsOn) ? t.dependsOn.filter((d) => typeof d === 'string') : [],
        attempts: Number(t.attempts) || 0
      })),
      createdAt: typeof item.createdAt === 'string' ? item.createdAt : new Date().toISOString(),
      status: ['ready', 'completed', 'failed', 'cancelled'].includes(item.status) ? item.status : 'ready',
      stats: {
        completed: Number(item.stats && item.stats.completed) || 0,
        failed: Number(item.stats && item.stats.failed) || 0,
        retried: Number(item.stats && item.stats.retried) || 0
      }
    });
  }
  // I task rimasti running durante il fermo tornano disponibili o falliscono.
  recoverInterrupted();
  while (plans.size > MAX_PLANS) {
    let rimossa = false;
    for (const id of plans.keys()) {
      if (pianoProtetto(id)) continue;
      plans.delete(id);
      rimossa = true;
      break;
    }
    if (!rimossa) break;
  }
}

persist.registerCollector('taskPlans', collect);
persist.registerValidator('taskPlans', (data) => Boolean(data && Array.isArray(data.plans)));

module.exports = {
  createPlan,
  validatePlan,
  updateTask,
  cancelPlan,
  setRunningGuard,
  recoverInterrupted,
  readyTasks,
  getPlan,
  snapshot,
  collect,
  restore,
  selectAgent,
  PLAN_STATUSES
};
