// TEST UNITARI PLAN RUNNER (Fase 15.2): ciclo di esecuzione completo
// piano -> orchestrator, con prevenzione doppia esecuzione, controllo
// governance, retry con backoff e cancellazione controllata.
let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? ' — ' + detail : ''}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`);
  }
}

const taskPlanner = require('../src/agents/taskPlanner');
const planRunner = require('../src/agents/planRunner');
const orchestrator = require('../src/agents/orchestrator');
const governance = require('../src/agents/governance');

const ADMIN = { id: 'admin-test', role: 'admin' };

async function main() {
  console.log('--- BACKOFF ---');
  check(
    'backoff crescente e limitato',
    planRunner.backoffMs(1) === 50 && planRunner.backoffMs(2) === 100 && planRunner.backoffMs(10) === 1000
  );

  console.log('--- ESECUZIONE END-TO-END DI UN PIANO ---');
  orchestrator.start();
  check('orchestratore attivo', orchestrator.snapshot().online === true);

  const created = taskPlanner.createPlan(
    'analizza il report vendite, poi verifica le fonti dei dati, quindi pianifica il follow-up'
  );
  check('piano multi-task creato e validato', created.ok === true && created.plan.tasks.length === 3);
  const PLAN_ID = created.plan.planId;

  const result = await planRunner.executePlan(PLAN_ID);
  check(
    'piano eseguito fino al completamento',
    result.ok === true && result.status === 'completed',
    `status=${result.status}`
  );
  check(
    'tutti i task completati',
    result.tasks.every((t) => t.status === 'completed')
  );
  check(
    'nessun task fallito',
    result.tasks.every((t) => !t.error)
  );
  check(
    'agenti assegnati per competenza',
    result.tasks.some((t) => t.agent === 'analyst') &&
      result.tasks.some((t) => t.agent === 'researcher') &&
      result.tasks.some((t) => t.agent === 'planner')
  );

  console.log('--- PREVENZIONE DOPPIA ESECUZIONE ---');
  const again = await planRunner.executePlan(PLAN_ID);
  check(
    'ri-esecuzione di un piano completato rifiutata',
    again.ok === false && /stato/.test(again.reason || ''),
    again.reason || ''
  );
  const ghost = await planRunner.executePlan('PLAN-inesistente');
  check('piano inesistente rifiutato', ghost.ok === false && ghost.reason === 'piano inesistente');

  const parallel = taskPlanner.createPlan('analizza log di sistema');
  const P2 = parallel.plan.planId;
  const p1 = planRunner.executePlan(P2);
  const p2 = planRunner.executePlan(P2);
  const second = await p2;
  await p1;
  check(
    'doppia richiesta di esecuzione in conflitto rifiutata',
    second.ok === false && second.conflict === true,
    second.reason || ''
  );

  console.log('--- CONTROLLO GOVERNANCE SUGLI AGENTI ASSEGNATI ---');
  governance.setEnabled('analyst', false, ADMIN);
  const blocked = taskPlanner.createPlan('analizza anomaly di sicurezza');
  const B_ID = blocked.plan.planId;
  const blockedResult = await planRunner.executePlan(B_ID);
  check(
    'task con agente disabilitato fallisce senza eseguire',
    blockedResult.ok === false &&
      blockedResult.status === 'failed' &&
      blockedResult.tasks.some((t) => /non abilitato in governance/.test(t.error || '')),
    JSON.stringify(blockedResult.tasks.map((t) => t.error))
  );
  governance.setEnabled('analyst', true, ADMIN);

  console.log('--- CANCELLAZIONE CONTROLLATA ---');
  check('cancellazione di un piano non in esecuzione rifiutata', planRunner.cancelPlan('PLAN-fantasma').ok === false);
  const long = taskPlanner.createPlan('analizza trend A, poi analizza trend B, quindi analizza trend C');
  const L_ID = long.plan.planId;
  const pendingRun = planRunner.executePlan(L_ID);
  const cancelled = planRunner.cancelPlan(L_ID);
  const partial = await pendingRun;
  check('piano in esecuzione cancellato', cancelled.ok === true);
  check('piano cancellato NON risulta completato', partial.status !== 'completed', `status=${partial.status}`);

  console.log('--- ORCHESTRATORE NON ATTIVO ---');
  orchestrator.stop();
  const offline = taskPlanner.createPlan('analizza altro');
  const off = await planRunner.executePlan(offline.plan.planId);
  check('esecuzione con orchestratore fermo rifiutata', off.ok === false && /non attivo/.test(off.reason || ''));

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
