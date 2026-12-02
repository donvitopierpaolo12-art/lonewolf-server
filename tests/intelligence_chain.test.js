// TEST END-TO-END CATENA INTEGRATA (Fase 15):
// Task Planner -> Governance -> Protocollo -> Executor -> Cross-Review ->
// Persistenza -> Monitoring.
// Non basta che ogni modulo passi i test singoli: qui si verifica che
// l'intera catena funzioni davvero, in-process, con agenti deterministici.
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
const crossReview = require('../src/agents/crossReview');
const protocol = require('../src/agents/protocol');
const prometheus = require('../src/monitoring/prometheus');

async function main() {
  console.log('--- 1. GOVERNANCE: IDENTITA E PERMESSI REALI ---');
  const core = governance.get('core');
  check(
    'agenti registrati con identita, ruolo e permessi',
    governance.list().length === 6 &&
      core.role === 'supervisor' &&
      core.permissions.includes('assign_tasks') &&
      governance.get('analyst').permissions.includes('reply_to_core')
  );

  console.log('--- 2. TASK PLANNER: PIANO VALIDATO ---');
  const created = taskPlanner.createPlan(
    'analizza il traffico di rete, poi verifica le fonti degli allarmi, quindi pianifica la mitigazione'
  );
  check('piano creato e validato (no cicli, no duplicati)', created.ok === true && created.plan.tasks.length === 3);
  const PLAN_ID = created.plan.planId;
  check(
    'dipendenze sequenziali corrette',
    created.plan.tasks[1].dependsOn[0] === created.plan.tasks[0].id &&
      created.plan.tasks[2].dependsOn[0] === created.plan.tasks[1].id
  );

  console.log('--- 3/4. ESECUZIONE VIA ORCHESTRATOR + PROTOCOLLO ---');
  orchestrator.start();
  const beforeComms = protocol.count();
  const result = await planRunner.executePlan(PLAN_ID);
  check('piano eseguito con successo attraverso orchestrator', result.ok === true && result.status === 'completed');

  console.log('--- GOVERNANCE: HEALTH AGGIORNATO DALLE OPERAZIONI REALI ---');
  check(
    'agenti partecipanti online dopo il lavoro',
    governance.get('analyst').status === 'online' && governance.get('planner').status === 'online',
    `analyst=${governance.get('analyst').status} planner=${governance.get('planner').status}`
  );

  console.log('--- PROTOCOLLO: MESSAGGI REALI SCAMBIATI ---');
  const comms = protocol.recent(50);
  const assignments = comms.filter((c) => c.type === 'task_assign' && c.accepted === true);
  const taskResults = comms.filter((c) => c.type === 'task_result' && c.accepted === true);
  check('task_assign consegnati via protocollo whitelistato', assignments.length >= 3);
  check('task_result restituiti dagli specialisti', taskResults.length >= 3);
  check('nuova attivita registrata dal protocollo', protocol.count() > beforeComms);
  check(
    'buste con messageId tracciate',
    comms.some((c) => c.messageId && c.accepted === true)
  );

  console.log('--- 5. CROSS-REVIEW: REVISIONE INDIPENDENTE REALE ---');
  const reviews = crossReview.snapshot();
  check('revisioni registrate per i passi eseguiti', reviews.totalReviews >= 3, `total=${reviews.totalReviews}`);
  const taskReviewEntries = [];
  for (const task of result.tasks) {
    const stepTaskId = `${PLAN_ID}:${task.id}`;
    const rs = crossReview.reviewsFor(stepTaskId);
    taskReviewEntries.push(...rs);
    if (rs.length > 0) {
      const r = rs[0];
      check(
        `reviewer diverso dall'executor (${task.agent})`,
        r.executorId === task.agent && r.reviewerId !== task.agent,
        `executor=${r.executorId} reviewer=${r.reviewerId}`
      );
      check(
        `classificazione valida con motivazione (${task.agent})`,
        crossReview.CLASSIFICATIONS.includes(r.classification) && r.motivation.length > 0,
        r.classification
      );
    }
  }
  check(
    'evidenze presenti per le revisioni Verified',
    taskReviewEntries.every(
      (r) => r.classification !== 'Verified' || (Array.isArray(r.evidences) && r.evidences.length > 0)
    )
  );
  check(
    'nessun revisore coincidente con l executor nella stessa revisione',
    taskReviewEntries.every((r) => r.executorId !== r.reviewerId)
  );

  console.log('--- 6. PERSISTENZA: RECOVERY DOPO RIAVVIO ---');
  const persistedPlans = taskPlanner.collect();
  const persistedReviews = crossReview.collect();
  const persistedGov = governance.collect();
  const freshPlanner = (() => {
    delete require.cache[require.resolve('../src/agents/taskPlanner')];
    return require('../src/agents/taskPlanner');
  })();
  freshPlanner.restore(persistedPlans);
  const restoredPlan = freshPlanner.getPlan(PLAN_ID);
  check('piano ripristinato completato con esiti', Boolean(restoredPlan) && restoredPlan.status === 'completed');
  const freshReviews = (() => {
    delete require.cache[require.resolve('../src/agents/crossReview')];
    return require('../src/agents/crossReview');
  })();
  freshReviews.restore(persistedReviews);
  check(
    'revisioni ripristinate dopo il riavvio',
    freshReviews.snapshot().totalReviews >= taskReviewEntries.length,
    `dopo=${freshReviews.snapshot().totalReviews}`
  );
  const freshGov = (() => {
    delete require.cache[require.resolve('../src/agents/governance')];
    return require('../src/agents/governance');
  })();
  freshGov.restore(persistedGov);
  check(
    'stato governance ripristinato (health e abilitazioni)',
    freshGov.get('analyst').status === 'online' && freshGov.isEnabled('analyst') === true
  );

  console.log('--- 7. MONITORING: METRICHE REALI AGGIORNATE ---');
  const metrics = prometheus.render();
  check(
    'metrica task completati presente e > 0',
    /lonewolf_task_planner_tasks_completed_total\s+\d+/m.test(metrics) &&
      !/lonewolf_task_planner_tasks_completed_total 0\b/m.test(metrics)
  );
  check('metrica revisioni per classificazione presente', /lonewolf_cross_review_total\{/.test(metrics));
  check('metrica governance presente', /lonewolf_agent_governance_registered\s+6/m.test(metrics));
  check('metrica task pending/running presente', /lonewolf_task_planner_tasks_pending\s+\d+/m.test(metrics));

  orchestrator.stop();
  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
