// TEST UNITARI INTELLIGENT TASK PLANNER (Fase 15.2): scomposizione, priorita,
// selezione agente, dipendenze, cicli, retry, recupero task interrotti.
let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? ' \u2014 ' + detail : ''}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${name}${detail ? ' \u2014 ' + detail : ''}`);
  }
}

const config = require('../src/config');
const taskPlanner = require('../src/agents/taskPlanner');

async function main() {
  const originalTimeout = config.orchestrator.stepTimeoutMs;
  const originalRetries = config.orchestrator.maxRetries;

  console.log('--- CREAZIONE PIANI ---');
  check('obiettivo vuoto rifiutato', taskPlanner.createPlan('   ').ok === false);
  const plan = taskPlanner.createPlan(
    'analizza i dati di vendita, poi pianifica il lancio urgente, infine verifica le fonti'
  );
  check('piano creato con piu task', plan.ok === true && plan.plan.tasks.length === 3, plan.reason || '');
  check(
    'selezione agente per competenza',
    plan.plan.tasks[0].agent === 'analyst' &&
      plan.plan.tasks[1].agent === 'planner' &&
      plan.plan.tasks[2].agent === 'researcher'
  );
  check('priorita alta su keyword urgente', plan.plan.tasks[1].priority === 'alta');
  check('dipendenze lineari impostate', plan.plan.tasks[2].dependsOn[0] === plan.plan.tasks[1].id);
  const PLAN_ID = plan.plan.planId;
  check('piano valido secondo il validatore', taskPlanner.validatePlan(plan.plan).ok === true);

  console.log('--- VALIDAZIONE: CICLI, DUPLICATI, DIPENDENZE ---');
  const cycle = taskPlanner.validatePlan({
    tasks: [
      { id: 'a', description: 'primo', dependsOn: ['c'] },
      { id: 'b', description: 'secondo', dependsOn: ['a'] },
      { id: 'c', description: 'terzo', dependsOn: ['b'] }
    ]
  });
  check('dipendenza ciclica rilevata', cycle.ok === false && /ciclic/.test(cycle.reason), cycle.reason || '');
  const dup = taskPlanner.validatePlan({
    tasks: [
      { id: 'a', description: 'primo', dependsOn: [] },
      { id: 'a', description: 'duplicato', dependsOn: [] }
    ]
  });
  check('task duplicato rilevato', dup.ok === false && /duplicato/.test(dup.reason));
  const unknown = taskPlanner.validatePlan({
    tasks: [{ id: 'a', description: 'primo', dependsOn: ['fantasma'] }]
  });
  check('dipendenza inesistente rilevata', unknown.ok === false && /inesistente/.test(unknown.reason));
  const emptyDesc = taskPlanner.validatePlan({ tasks: [{ id: 'a', description: '   ', dependsOn: [] }] });
  check('descrizione vuota rifiutata', emptyDesc.ok === false);
  check('piano vuoto rifiutato', taskPlanner.validatePlan({ tasks: [] }).ok === false);

  console.log('--- ESECUZIONE E TRANSIZIONI ---');
  const t0 = plan.plan.tasks[0];
  const t1 = plan.plan.tasks[1];
  const startBlocked = taskPlanner.updateTask(PLAN_ID, t1.id, 'running');
  check(
    'avvio con dipendenze non completate rifiutato',
    startBlocked.ok === false && /dipendenze/.test(startBlocked.reason)
  );
  const closeBlocked = taskPlanner.updateTask(PLAN_ID, t0.id, 'completed');
  check('chiusura di un task non avviato rifiutata', closeBlocked.ok === false);
  const start1 = taskPlanner.updateTask(PLAN_ID, t0.id, 'running');
  check(
    'avvio task libero riuscito',
    start1.ok === true && start1.task.status === 'running' && start1.task.attempts === 1
  );
  const done1 = taskPlanner.updateTask(PLAN_ID, t0.id, 'completed', { result: { ok: true } });
  check(
    'completamento con durata registrata',
    done1.ok === true && done1.task.status === 'completed' && done1.task.durationMs !== null
  );
  check(
    'task pronto dopo il completamento della dipendenza',
    taskPlanner.readyTasks(PLAN_ID).some((t) => t.id === t1.id)
  );
  const stateInvalid = taskPlanner.updateTask(PLAN_ID, t1.id, 'stato-inventato');
  check('stato non valido rifiutato', stateInvalid.ok === false);
  check('piano inesistente rifiutato', taskPlanner.updateTask('PLAN-fantasma', t1.id, 'running').ok === false);

  console.log('--- RETRY CONTROLLATI ---');
  config.orchestrator.maxRetries = 1;
  const retryPlan = taskPlanner.createPlan('analizza primo elemento');
  const RETRY_ID = retryPlan.plan.planId;
  const rt = retryPlan.plan.tasks[0];
  taskPlanner.updateTask(RETRY_ID, rt.id, 'running');
  const firstFail = taskPlanner.updateTask(RETRY_ID, rt.id, 'failed', { error: 'errore temporaneo' });
  check(
    'primo fallimento -> retry (torna pending)',
    firstFail.ok === true && firstFail.retried === true && firstFail.task.status === 'pending'
  );
  taskPlanner.updateTask(RETRY_ID, rt.id, 'running');
  const secondFail = taskPlanner.updateTask(RETRY_ID, rt.id, 'timeout', { error: 'timeout ripetuto' });
  check(
    'fallimento dopo retry esauriti -> definitivo',
    secondFail.ok === true && secondFail.retried === undefined && secondFail.task.status === 'timeout'
  );
  check('piano segnato come fallito', retryPlan.plan.status === 'failed');

  console.log('--- RECUPERO TASK INTERROTTI ---');
  config.orchestrator.stepTimeoutMs = 30; // timeout artificialmente breve
  const recPlan = taskPlanner.createPlan('analizza recupero');
  const REC_ID = recPlan.plan.planId;
  const recTask = recPlan.plan.tasks[0];
  taskPlanner.updateTask(REC_ID, recTask.id, 'running');
  await new Promise((resolve) => setTimeout(resolve, 80));
  const recovered = taskPlanner.recoverInterrupted();
  const recEntry = recovered.find((r) => r.planId === REC_ID);
  check('task running oltre il timeout recuperato', Boolean(recEntry) && recEntry.status === 'pending');
  const again = taskPlanner.updateTask(REC_ID, recTask.id, 'running');
  check('task recuperato riavviabile (attempts incrementato)', again.ok === true && again.task.attempts === 2);
  config.orchestrator.maxRetries = 0;
  taskPlanner.updateTask(REC_ID, recTask.id, 'timeout');
  const recPlan2 = taskPlanner.createPlan('analizza recupero senza retry');
  const REC2_ID = recPlan2.plan.planId;
  const recTask2 = recPlan2.plan.tasks[0];
  taskPlanner.updateTask(REC2_ID, recTask2.id, 'running');
  await new Promise((resolve) => setTimeout(resolve, 80));
  const recovered2 = taskPlanner.recoverInterrupted();
  check(
    'recupero con retry esauriti -> failed',
    recovered2.some((r) => r.planId === REC2_ID && r.status === 'failed')
  );

  console.log('--- PERSISTENZA E RIPRISTINO ---');
  // Ripristino dei valori di default prima dello scenario di riavvio:
  // il task interrotto ha attempts = 1 e deve essere recuperabile come pending.
  config.orchestrator.maxRetries = 1;
  const persisted = taskPlanner.collect();
  const fresh = (() => {
    delete require.cache[require.resolve('../src/agents/taskPlanner')];
    return require('../src/agents/taskPlanner');
  })();
  fresh.restore(persisted);
  const restoredPlan = fresh.getPlan(PLAN_ID);
  check('piano ripristinato con stati corretti', Boolean(restoredPlan) && restoredPlan.tasks[0].status === 'completed');
  const recPlan3 = taskPlanner.createPlan('analizza recupero al riavvio');
  const REC3_ID = recPlan3.plan.planId;
  const recTask3 = recPlan3.plan.tasks[0];
  taskPlanner.updateTask(REC3_ID, recTask3.id, 'running');
  const persistedRunning = taskPlanner.collect();
  const fresh2 = (() => {
    delete require.cache[require.resolve('../src/agents/taskPlanner')];
    return require('../src/agents/taskPlanner');
  })();
  await new Promise((resolve) => setTimeout(resolve, 80));
  fresh2.restore(persistedRunning);
  const afterRestart = fresh2.getPlan(REC3_ID);
  check('task running al riavvio recuperato automaticamente', afterRestart.tasks[0].status === 'pending');

  console.log('--- SNAPSHOT ---');
  config.orchestrator.stepTimeoutMs = originalTimeout;
  config.orchestrator.maxRetries = originalRetries;
  const snap = taskPlanner.snapshot();
  check(
    'snapshot con conteggi e durata media',
    snap.tasks > 0 && snap.byStatus && typeof snap.avgDurationMs === 'number'
  );

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
