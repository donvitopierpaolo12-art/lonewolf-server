// TEST UNITARI CROSS-REVIEW (Fase 15.3): revisione incrociata, classificazioni,
// autoverifica bloccata, evidenze obbligatorie, arbitraggio dei disaccordi.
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

const crossReview = require('../src/agents/crossReview');

async function main() {
  console.log('--- VALIDAZIONE DELLE REVISIONI ---');
  check(
    'classificazione non valida rifiutata',
    crossReview.submitReview({ taskId: 'T1', executorId: 'analyst', reviewerId: 'guard', classification: 'Perfetto' })
      .ok === false
  );
  check(
    'autoverifica bloccata (executor == reviewer)',
    crossReview.submitReview({ taskId: 'T1', executorId: 'analyst', reviewerId: 'analyst', classification: 'Verified' })
      .ok === false
  );
  check(
    'id mancanti rifiutati',
    crossReview.submitReview({ executorId: 'analyst', reviewerId: 'guard', classification: 'Unverified' }).ok === false
  );
  const noEvidence = crossReview.submitReview({
    taskId: 'T1',
    executorId: 'analyst',
    reviewerId: 'guard',
    classification: 'Verified'
  });
  check('Verified SENZA evidenze rifiutato', noEvidence.ok === false && /evidenza/.test(noEvidence.reason));
  check(
    'tentativo di autoverifica tracciato in audit',
    crossReview.snapshot().history.some((h) => h.type === 'review_denied')
  );

  console.log('--- ACCORDO TRA REVIEWER ---');
  const r1 = crossReview.submitReview({
    taskId: 'TASK-AGREE',
    executorId: 'analyst',
    reviewerId: 'guard',
    classification: 'Verified',
    motivation: 'risultato completo e coerente',
    evidences: ['risultato 120 byte, input 80 byte, coerente'],
    resultDigest: '{"steps":3}'
  });
  check('revisione valida con evidenze accettata', r1.ok === true && r1.classification === 'Verified');
  const v1 = crossReview.verdictFor('TASK-AGREE');
  check('verdetto: accordo sulla classificazione', v1.status === 'agreed' && v1.classification === 'Verified');
  const partial = crossReview.submitReview({
    taskId: 'TASK-AGREE',
    executorId: 'developer',
    reviewerId: 'guard',
    classification: 'Partially verified',
    motivation: 'risultato incompleto ma non contraddittorio'
  });
  check('seconda revisione parziale accettata', partial.ok === true);
  const v2 = crossReview.verdictFor('TASK-AGREE');
  check('disaccordo tra classificazioni -> conflict', v2.status === 'conflict' && v2.requiresArbitration === true);

  console.log('--- ARBITRAGGIO ---');
  const badArbiter = crossReview.arbitrate({
    taskId: 'TASK-AGREE',
    arbiterId: 'guard',
    classification: 'Verified',
    motivation: 'decido io'
  });
  check('arbitro coinvolto nel disaccordo rifiutato', badArbiter.ok === false && /arbitro/.test(badArbiter.reason));
  const badClass = crossReview.arbitrate({ taskId: 'TASK-AGREE', arbiterId: 'core', classification: 'Ottimo' });
  check('classificazione arbitro non valida rifiutata', badClass.ok === false);
  const arb = crossReview.arbitrate({
    taskId: 'TASK-AGREE',
    arbiterId: 'core',
    classification: 'Partially verified',
    motivation: 'evidenze parziali valide, risultato incompleto'
  });
  check('arbitraggio da terzo riuscito', arb.ok === true);
  const v3 = crossReview.verdictFor('TASK-AGREE');
  check(
    'verdetto finale: arbitrated',
    v3.status === 'arbitrated' && v3.classification === 'Partially verified' && v3.arbiter === 'core'
  );
  const again = crossReview.arbitrate({ taskId: 'TASK-AGREE', arbiterId: 'core', classification: 'Verified' });
  check('secondo arbitraggio sullo stesso task rifiutato', again.ok === false && /non richiesto/.test(again.reason));

  console.log('--- CLASSIFICAZIONI E STATI ---');
  crossReview.submitReview({
    taskId: 'TASK-REJ',
    executorId: 'analyst',
    reviewerId: 'guard',
    classification: 'Rejected',
    motivation: 'risultato in contraddizione con i dati di input',
    errors: ['input non presente nel risultato']
  });
  check('classificazione Rejected registrata', crossReview.verdictFor('TASK-REJ').classification === 'Rejected');
  crossReview.submitReview({
    taskId: 'TASK-CONTR',
    executorId: 'analyst',
    reviewerId: 'guard',
    classification: 'Contradictory',
    motivation: 'dati incoerenti'
  });
  check(
    'classificazione Contradictory registrata',
    crossReview.verdictFor('TASK-CONTR').classification === 'Contradictory'
  );
  check('task mai revisionato -> unreviewed', crossReview.verdictFor('TASK-MAI-VISTO').status === 'unreviewed');

  console.log('--- SNAPSHOT E PERSISTENZA ---');
  const snap = crossReview.snapshot();
  check(
    'snapshot con conteggi per classificazione',
    snap.totalReviews >= 4 && snap.byClassification.Verified === 1 && snap.openConflicts === 0
  );
  const persisted = crossReview.collect();
  const fresh = (() => {
    delete require.cache[require.resolve('../src/agents/crossReview')];
    return require('../src/agents/crossReview');
  })();
  fresh.restore(persisted);
  check(
    'revisioni ripristinate dopo il riavvio',
    fresh.verdictFor('TASK-AGREE').status === 'arbitrated' && fresh.reviewsFor('TASK-REJ').length === 1
  );
  check('arbitraggi ripristinati', fresh.snapshot().arbitrations >= 1);

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
