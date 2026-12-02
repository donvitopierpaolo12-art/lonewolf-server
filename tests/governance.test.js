// TEST UNITARI AGENT GOVERNANCE E PROTOCOLLO (Fase 15.1 e 15.5).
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

const governance = require('../src/agents/governance');
const protocol = require('../src/agents/protocol');
const ADMIN = { id: 'admin-test', role: 'admin' };

async function main() {
  console.log('--- GOVERNANCE: REGISTRO DI SISTEMA ---');
  check(
    'sei agenti pre-registrati dal sistema',
    governance.list().length === 6,
    governance
      .list()
      .map((a) => a.id)
      .join(',')
  );
  check(
    'core supervisor, guard sentinel, specialisti worker',
    governance.get('core').role === 'supervisor' &&
      governance.get('guard').role === 'sentinel' &&
      governance.get('analyst').role === 'worker'
  );
  check(
    'identità univoca: doppia registrazione rifiutata',
    governance.register({ id: 'core', role: 'supervisor' }, ADMIN).ok === false
  );
  check(
    'registrazione da agente rifiutata (auto-promozione bloccata)',
    governance.register(
      { id: 'fantasma', role: 'supervisor', permissions: ['everything'] },
      { id: 'guard', role: 'sentinel' }
    ).ok === false
  );
  check('ruolo non valido rifiutato', governance.register({ id: 'x1', role: 'divinita' }, ADMIN).ok === false);

  console.log('--- GOVERNANCE: LEAST PRIVILEGE ---');
  check('core ha il permesso di contenimento', governance.assertAllowed('core', 'request_containment').ok === true);
  check(
    'guard NON ha il permesso di contenimento',
    governance.assertAllowed('guard', 'request_containment').ok === false
  );
  check('agente inesistente negato', governance.assertAllowed('fantasma', 'read_metrics').ok === false);
  check(
    'negazioni di permesso tracciate in audit',
    governance.snapshot().activity.some((e) => e.type === 'permission_denied' && e.target === 'guard')
  );

  console.log('--- GOVERNANCE: MUTAZIONI SOLO ADMIN ---');
  check(
    'disable da agente rifiutato',
    governance.setEnabled('core', false, { id: 'guard', role: 'sentinel' }).ok === false
  );
  check('disable da anonimo rifiutato', governance.setEnabled('core', false, null).ok === false);
  check(
    'tentativi non autorizzati tracciati (gov_denied)',
    governance.snapshot().activity.some((e) => e.type === 'gov_denied' && e.action === 'disable')
  );
  const disable = governance.setEnabled('analyst', false, ADMIN);
  check('disable da admin riuscito', disable.ok === true && governance.isEnabled('analyst') === false);
  check('riattivazione di un agente disattivato riuscita', governance.setEnabled('analyst', true, ADMIN).ok === true);
  const revoke = governance.revoke('researcher', ADMIN);
  check('revoca da admin riuscita', revoke.ok === true && governance.get('researcher').revoked === true);
  check('riattivazione di un agente revocato NEGATA', governance.setEnabled('researcher', true, ADMIN).ok === false);
  check(
    'modifica permessi da agente rifiutata',
    governance.setPermissions('guard', ['read_security_events', 'everything'], { id: 'guard', role: 'sentinel' }).ok ===
      false
  );

  console.log('--- GOVERNANCE: HEALTH MONITORING ---');
  check(
    'heartbeat valido',
    governance.heartbeat('core', 'online').ok === true && governance.get('core').status === 'online'
  );
  check(
    'heartbeat con stato non valido -> degraded',
    governance.heartbeat('core', 'stato-inventato').ok === true && governance.get('core').status === 'degraded'
  );
  check('heartbeat su agente inesistente rifiutato', governance.heartbeat('fantasma', 'online').ok === false);

  console.log('--- PROTOCOLLO: MITTENTI AUTENTICATI E ABILITATI ---');
  // Disabilitiamo l'agente destinatario e verifichiamo il rifiuto a monte.
  governance.setEnabled('analyst', false, ADMIN);
  const disabledSend = protocol.send('core', 'analyst', 'task_assign', { taskId: 't' });
  check('messaggio verso agente disabilitato rifiutato', disabledSend.accepted === false, disabledSend.reason || '');
  governance.setEnabled('analyst', true, ADMIN);

  console.log('--- PROTOCOLLO: BUSTA, DEDUPE E LIMITI ---');
  // Handler temporaneo per l'analyst: senza di esso il messaggio supererebbe i
  // controlli ma non avrebbe un gestore attivo per la consegna.
  const inbox = [];
  protocol.register('analyst', 'task_assign', (payload) => inbox.push(payload));
  const res1 = protocol.send(
    'core',
    'analyst',
    'task_assign',
    { taskId: 'dup-test', input: 'x' },
    { messageId: 'MSG-DUP-1', correlationId: 'CORR-9' }
  );
  check('messaggio valido accettato con message id', res1.accepted === true && res1.messageId === 'MSG-DUP-1');
  check('correlation id propagato', res1.correlationId === 'CORR-9');
  const res2 = protocol.send('core', 'analyst', 'task_assign', { taskId: 'dup-test-2' }, { messageId: 'MSG-DUP-1' });
  check('message id duplicato rifiutato (anti-replay)', res2.accepted === false && /duplicato/.test(res2.reason));
  const bigPayload = { blob: 'x'.repeat(10000) };
  const res3 = protocol.send('core', 'analyst', 'task_assign', bigPayload);
  check('payload oltre il limite rifiutato', res3.accepted === false && /troppo grande/.test(res3.reason));
  const res4 = protocol.send('core', 'analyst', 'messaggio_inventato', {});
  check('tipo fuori whitelist rifiutato', res4.accepted === false);
  check(
    'comunicazioni tracciate con messageId e dimensione',
    protocol.recent(10).some((c) => c.messageId === 'MSG-DUP-1' && c.correlationId === 'CORR-9' && c.accepted === true)
  );
  check('payload consegnato al gestore registrato', inbox.length === 1 && inbox[0].taskId === 'dup-test');

  console.log('--- GOVERNANCE: ESCALATION E IMPERSONIFICAZIONE ---');
  // Un agente NON puo mutare il registro (neanche su se stesso).
  check(
    'agente non puo disattivare un altro agente',
    governance.setEnabled('analyst', false, { id: 'guard', role: 'sentinel' }).ok === false
  );
  check(
    'agente non puo auto-elevare i propri permessi',
    governance.setPermissions('analyst', ['assign_tasks', 'reply_to_core'], { id: 'analyst', role: 'worker' }).ok ===
      false
  );
  check(
    'permessi dell agente NON modificati dal tentativo di escalation',
    !governance.get('analyst').permissions.includes('assign_tasks')
  );
  check(
    'agente non puo revocare un altro agente',
    governance.revoke('developer', { id: 'guard', role: 'sentinel' }).ok === false
  );
  check(
    'agente non puo registrare un nuovo agente privilegiato',
    governance.register(
      { id: 'rogue', name: 'rogue', role: 'supervisor', permissions: ['assign_tasks'] },
      { id: 'guard', role: 'sentinel' }
    ).ok === false
  );
  check('nessun agente fantasma registrato', governance.get('rogue') === null);
  // Mittente non registrato: identita non contraffatabile dal client.
  const fake = protocol.send('superadmin', 'core', 'task_result', { taskId: 'x', ok: true });
  check('mittente non registrato rifiutato', fake.accepted === false, fake.reason || '');
  // Permesso mancante per il tipo di messaggio: analyst NON ha 'assign_tasks'.
  const noPerm = protocol.send('analyst', 'guard', 'task_assign', { taskId: 'x' });
  check(
    'messaggio senza permesso granulare rifiutato',
    noPerm.accepted === false && /permesso/.test(noPerm.reason || ''),
    noPerm.reason || ''
  );
  // Il revisore disabilitato non puo firmare revisioni (fail-closed).
  governance.setEnabled('guard', false, ADMIN);
  const crossReview = require('../src/agents/crossReview');
  const reviewBlocked = crossReview.submitReview({
    taskId: 'T-gov-block',
    executorId: 'analyst',
    reviewerId: 'guard',
    classification: 'Unverified',
    motivation: 'tentativo con revisore disabilitato'
  });
  check('revisione con revisore disabilitato rifiutata', reviewBlocked.ok === false);
  governance.setEnabled('guard', true, ADMIN);

  console.log('--- GOVERNANCE: PERSISTENZA E RIPRISTINO ---');
  const persisted = governance.collect();
  const fresh = (() => {
    delete require.cache[require.resolve('../src/agents/governance')];
    return require('../src/agents/governance');
  })();
  // Modifichiamo lo stato della nuova istanza per verificare che il ripristino
  // riporti i valori salvati (planner era abilitato al momento del collect).
  fresh.revoke('planner', ADMIN);
  fresh.restore(persisted);
  check(
    'stato post-ripristino coerente con il salvataggio',
    fresh.get('planner').revoked === false &&
      fresh.get('researcher').revoked === true &&
      fresh.isEnabled('core') === true
  );

  console.log('--- SNAPSHOT ---');
  const snap = governance.snapshot();
  check(
    'snapshot con conteggi coerenti',
    snap.total === 6 && snap.enabled === 5 && snap.revoked === 1,
    `enabled=${snap.enabled} revoked=${snap.revoked}`
  );

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
