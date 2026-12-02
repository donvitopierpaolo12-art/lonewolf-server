// TEST UNITARI ORCHESTRATORE (Fase 9): task reale multi-agente con verifica risultati.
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

const orchestrator = require('../src/agents/orchestrator');
const protocol = require('../src/agents/protocol');

async function main() {
  console.log('--- AVVIO ORCHESTRATORE ---');
  orchestrator.start();
  check('orchestratore online', orchestrator.snapshot().online === true);
  check(
    'specialisti online',
    orchestrator.snapshot().specialists.every((s) => s.status === 'ONLINE')
  );

  console.log('--- TASK MULTI-AGENTE REALE ---');
  const result = await orchestrator.run(
    'Pianifica migrazione sicurezza: analizzare i log di accesso, poi rivedere il codice di autenticazione per bug, infine verificare affidabilità delle fonti sulla nuova normativa'
  );
  check('task completato', result.ok === true, `steps=${result.completed} fail=${result.failed}`);
  check(
    'planner ha risposto',
    result.steps.some((s) => s.agent === 'planner' && s.ok)
  );
  check(
    'analyst ha risposto',
    result.steps.some((s) => s.agent === 'analyst' && s.ok)
  );
  check(
    'developer coinvolto da keyword codice',
    result.steps.some((s) => s.agent === 'developer')
  );
  check(
    'researcher coinvolto da keyword fonti',
    result.steps.some((s) => s.agent === 'researcher')
  );
  check(
    'risultati verificati',
    result.steps.filter((s) => s.ok).every((s) => s.result !== undefined && s.result !== null)
  );

  console.log('--- VERIFICA RISULTATI ---');
  const empty = orchestrator.verifyResult('analyst', { ok: true, result: null }, 100);
  check('risultato assente rifiutato', empty.verified === false);
  const poor = orchestrator.verifyResult('analyst', { ok: true, result: 'ok' }, 500);
  check('risultato povero su input lungo rifiutato (cross-check)', poor.verified === false);
  const good = orchestrator.verifyResult('planner', { ok: true, result: { steps: [1, 2, 3] } }, 100);
  check('risultato ben formato accettato', good.verified === true);

  console.log('--- TASK VUOTO ---');
  const emptyTask = await orchestrator.run('');
  check('descrizione vuota rifiutata', emptyTask.ok === false);

  console.log('--- PROTOCOLLO ---');
  const refused = protocol.send('analyst', 'guard', 'threat_report', {});
  check('messaggio fuori whitelist rifiutato', refused.accepted === false);
  const snapshot = orchestrator.snapshot();
  check('statistiche orchestratore aggiornate', snapshot.stats.tasksTotal >= 2);

  orchestrator.stop();
  check('arresto pulito', orchestrator.snapshot().online === false);

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
