const taskPlanner = require('./taskPlanner');
const orchestrator = require('./orchestrator');
const eventBus = require('../events/eventBus');

// PLAN RUNNER (Fase 15.2 — ciclo di esecuzione completo dei piani):
// collega il task planner all'orchestrator.
//
// Flusso per ogni piano: validazione -> selezione dei task pronti (dipendenze
// completate) -> controllo governance dell'agente assegnato -> esecuzione del
// passo via orchestrator/protocollo -> registrazione dell'esito -> passaggio
// ai task successivi -> chiusura del piano.
//
// Garanzie:
// - nessun task parte con dipendenze non completate (taskPlanner.updateTask);
// - nessuna esecuzione duplicata (un task "running" non e riavviabile; il
//   piano in esecuzione e protetto da un lock in-process);
// - retry limitati (cap config.orchestrator.maxRetries in taskPlanner) con
//   backoff esponenziale breve tra i tentativi;
// - nessun ciclo infinito (numero massimo di iterazioni derivato dai task);
// - cancellazione controllata di un piano in esecuzione.

const executing = new Set(); // planId in esecuzione (lock)

function backoffMs(attempts) {
  return Math.min(1000, 50 * Math.pow(2, Math.max(0, attempts - 1)));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function executePlan(planId) {
  const planData = taskPlanner.getPlan(planId);
  if (!planData) return { ok: false, reason: 'piano inesistente' };
  if (planData.status !== 'ready') return { ok: false, reason: `piano in stato "${planData.status}": non eseguibile` };
  if (!orchestrator.snapshot().online) return { ok: false, reason: 'orchestratore non attivo' };
  if (executing.has(planId)) return { ok: false, reason: 'piano gia in esecuzione', conflict: true };
  const validation = taskPlanner.validatePlan(planData);
  if (!validation.ok) return { ok: false, reason: `piano non valido: ${validation.reason}` };

  executing.add(planId);
  eventBus.publish('agents', { scope: 'planRunner', action: 'plan_started', planId });
  try {
    // Nessun ciclo infinito: ogni task puo essere eseguito al piu
    // (maxRetries + 1) volte; il limite e calcolato una sola volta.
    const maxRetries = Math.max(0, Number(orchestrator.snapshot().limits.maxRetries) || 0);
    const maxIterations = planData.tasks.length * (maxRetries + 1) + 2;
    let iterations = 0;

    while (executing.has(planId)) {
      iterations += 1;
      if (iterations > maxIterations) break;
      const ready = taskPlanner.readyTasks(planId);
      if (ready.length === 0) break;
      for (const task of ready) {
        if (!executing.has(planId)) break; // cancellazione controllata
        // Controllo governance: l'agente assegnato deve essere abilitato.
        // Con transizioni valide (running -> failed) il task viene chiuso come
        // fallito, rispettando il cap di retry: non resta bloccato in pending.
        const governance = require('./governance'); // lazy: evita cicli con stateStore
        if (!governance.isEnabled(task.agent)) {
          taskPlanner.updateTask(planId, task.id, 'running');
          taskPlanner.updateTask(planId, task.id, 'failed', {
            error: `agente "${task.agent}" non abilitato in governance`
          });
          continue;
        }
        const started = taskPlanner.updateTask(planId, task.id, 'running');
        if (!started.ok) continue; // dipendenze non soddisfatte o gia avviato
        const stepTaskId = `${planId}:${task.id}`;
        const outcome = await orchestrator.runStep(stepTaskId, task.agent, task.description);
        if (outcome.ok) {
          taskPlanner.updateTask(planId, task.id, 'completed', { result: outcome.result });
        } else {
          taskPlanner.updateTask(planId, task.id, 'failed', { error: String(outcome.error || 'fallimento') });
        }
        // Backoff tra i tentativi: se il task e tornato pending (retry) si
        // attende un tempo crescente prima del prossimo giro.
        const refreshed = taskPlanner.getPlan(planId);
        const refreshedTask = refreshed && refreshed.tasks.find((t) => t.id === task.id);
        if (refreshedTask && refreshedTask.status === 'pending') await sleep(backoffMs(refreshedTask.attempts));
      }
    }

    const final = taskPlanner.getPlan(planId);
    eventBus.publish('agents', {
      scope: 'planRunner',
      action: 'plan_finished',
      planId,
      status: final ? final.status : 'sconosciuto'
    });
    return {
      ok: Boolean(final && final.status === 'completed'),
      planId,
      status: final ? final.status : 'sconosciuto',
      tasks: final ? final.tasks.map((t) => ({ id: t.id, agent: t.agent, status: t.status, error: t.error })) : []
    };
  } finally {
    executing.delete(planId);
  }
}

// Cancellazione controllata: il piano esce dal ciclo di esecuzione e viene
// marcato fallito con motivazione; i task non avviati restano pending.
function cancelPlan(planId) {
  if (!executing.has(planId)) return { ok: false, reason: 'piano non in esecuzione' };
  executing.delete(planId);
  eventBus.publish('agents', { scope: 'planRunner', action: 'plan_cancelled', planId });
  return { ok: true, planId, cancelled: true };
}

function isRunning(planId) {
  return executing.has(String(planId || ''));
}

module.exports = { executePlan, cancelPlan, isRunning, backoffMs };
