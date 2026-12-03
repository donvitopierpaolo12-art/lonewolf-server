// TEST UNITARI TOOLPLUS (Fase 10): registry, validazione, permessi, kill switch, conferme, timeout.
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

const registry = require('../src/tools/registry');
const runner = require('../src/tools/runner');
const killSwitch = require('../src/tools/killSwitch');
const confirmations = require('../src/tools/confirmations');

async function main() {
  console.log('--- TOOL REGISTRY ---');
  const bad = registry.register({ name: 'X!', handler: () => {} });
  check('registrazione con nome invalido rifiutata', bad.ok === false);

  const reg = registry.register({
    name: 'test.echo',
    version: '1.2.0',
    description: 'eco di test',
    args: [{ name: 'text', type: 'string', required: true, maxLength: 100 }],
    permissions: 'viewer',
    dangerLevel: 'low',
    handler: (args) => ({ echoed: args.text })
  });
  check('tool registrato correttamente', reg.ok === true);
  check(
    'tool elencato con versione',
    registry.list().some((t) => t.name === 'test.echo' && t.version === '1.2.0')
  );

  console.log('--- VALIDAZIONE ARGOMENTI ---');
  const missing = await runner.execute('test.echo', {}, { role: 'viewer', id: 't1' });
  check('argomento obbligatorio mancante -> invalid_args', missing.ok === false && missing.outcome === 'invalid_args');

  const tooLong = await runner.execute('test.echo', { text: 'x'.repeat(200) }, { role: 'viewer', id: 't1' });
  check('argomento oltre maxLength -> invalid_args', tooLong.ok === false && tooLong.outcome === 'invalid_args');

  console.log('--- PERMESSI ---');
  registry.register({
    name: 'test.admin_only',
    description: 'tool riservato admin',
    args: [],
    permissions: 'admin',
    dangerLevel: 'medium',
    handler: () => ({ secret: 'ok' })
  });
  const denied = await runner.execute('test.admin_only', {}, { role: 'viewer', id: 't2' });
  check('viewer nega accesso a tool admin', denied.ok === false && denied.outcome === 'denied');
  const allowed = await runner.execute('test.admin_only', {}, { role: 'admin', id: 't3' });
  check('admin esegue tool admin', allowed.ok === true && allowed.result.secret === 'ok');

  console.log('--- DISABILITAZIONE ---');
  registry.setEnabled('test.echo', false);
  const disabled = await runner.execute('test.echo', { text: 'x' }, { role: 'viewer', id: 't4' });
  check('tool disattivato -> disabled', disabled.ok === false && disabled.outcome === 'disabled');
  registry.setEnabled('test.echo', true);

  console.log('--- KILL SWITCH ---');
  killSwitch.engage('test unitario');
  const killed = await runner.execute('test.echo', { text: 'x' }, { role: 'viewer', id: 't5' });
  check('kill switch blocca esecuzione', killed.ok === false && killed.outcome === 'denied');
  check('kill switch attivo nello snapshot', killSwitch.snapshot().active === true);
  killSwitch.release();
  const afterRelease = await runner.execute('test.echo', { text: 'ciao' }, { role: 'viewer', id: 't6' });
  check('dopo rilascio esegue di nuovo', afterRelease.ok === true && afterRelease.result.echoed === 'ciao');

  killSwitch.revokePermission('viewer');
  const revoked = await runner.execute('test.echo', { text: 'x' }, { role: 'viewer', id: 't7' });
  check('permesso revocato blocca esecuzione', revoked.ok === false && revoked.outcome === 'denied');
  killSwitch.grantPermission('viewer');

  console.log('--- TIMEOUT E ERRORI ---');
  registry.register({
    name: 'test.slow',
    description: 'tool lento per testare il timeout',
    args: [],
    dangerLevel: 'low',
    handler: () => new Promise((resolve) => setTimeout(() => resolve({ late: true }), 500))
  });
  const timedOut = await runner.execute('test.slow', {}, { role: 'viewer', id: 't8' }, { timeoutMs: 100 });
  check('tool lento -> timeout', timedOut.ok === false && timedOut.outcome === 'timeout');

  registry.register({
    name: 'test.boom',
    description: 'tool che genera errore',
    args: [],
    dangerLevel: 'low',
    handler: () => {
      throw new Error('errore controllato');
    }
  });
  const boom = await runner.execute('test.boom', {}, { role: 'viewer', id: 't9' });
  check(
    'eccezione catturata -> failed',
    boom.ok === false && boom.outcome === 'failed' && boom.error === 'errore controllato'
  );

  const unknown = await runner.execute('test.inesistente', {}, { role: 'viewer', id: 't10' });
  check('tool inesistente -> not_found', unknown.ok === false && unknown.outcome === 'not_found');

  console.log('--- CONFERME UMANE (MACCHINA A STATI, FASE 14) ---');
  registry.register({
    name: 'test.dangerous',
    description: 'tool ad alto impatto per testare conferme',
    args: [{ name: 'action', type: 'string', required: true }],
    permissions: 'admin',
    dangerLevel: 'high',
    handler: (args) => ({ done: args.action })
  });

  // A. request(): crea la richiesta in stato pending, NON autorizza nulla.
  const request = confirmations.request('test.dangerous', { action: 'x' }, { id: 'op-1', role: 'operator' });
  check(
    'richiesta creata in stato pending',
    Boolean(request.confirmationId) && request.state === 'pending' && Boolean(request.expiresAt)
  );
  check(
    'consume su richiesta pending rifiutato',
    confirmations.consume(request.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'x' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );

  // B. approve(): controllo di ruolo a LIVELLO DI SERVIZIO — solo un admin
  // può approvare, nemmeno chiamando il servizio direttamente.
  check(
    'operator rifiutato (auto-approvazione bloccata)',
    confirmations.approve(request.confirmationId, { id: 'op-1', role: 'operator' }).ok === false
  );
  check('viewer rifiutato', confirmations.approve(request.confirmationId, { id: 'vw-1', role: 'viewer' }).ok === false);
  check('identità mancante rifiutata (fail-closed)', confirmations.approve(request.confirmationId).ok === false);
  check('identità priva di ruolo rifiutata', confirmations.approve(request.confirmationId, { id: 'x' }).ok === false);
  check(
    'conferma inesistente rifiutata',
    confirmations.approve('id-inesistente', { id: 'admin-2', role: 'admin' }).ok === false
  );
  check(
    'rifiuti di approvazione tracciati in audit conferme',
    confirmations.snapshot().history.some((h) => h.type === 'approve_denied' && h.id === request.confirmationId)
  );

  // Dopo i rifiuti la richiesta resta pending: l'admin può ancora approvarla.
  // L'approvazione NON consuma e NON esegue nulla.
  const verdict = confirmations.approve(request.confirmationId, { id: 'admin-2', role: 'admin' });
  check(
    'admin approva -> approved senza consumare',
    verdict.ok === true && verdict.state === 'approved' && confirmations.getState(request.confirmationId) === 'approved'
  );
  check(
    'ri-approvazione di una richiesta approved rifiutata',
    confirmations.approve(request.confirmationId, { id: 'admin-2', role: 'admin' }).ok === false
  );

  // C. consume(): solo il richiedente originale, stesso tool, stessi parametri.
  check(
    'consume da richiedente diverso rifiutato',
    confirmations.consume(request.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'x' },
      identity: { id: 'altro-utente', role: 'operator' }
    }).ok === false
  );
  check(
    'consume con tool diverso rifiutato',
    confirmations.consume(request.confirmationId, {
      tool: 'test.altro',
      args: { action: 'x' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );
  check(
    'consume con parametri modificati rifiutato',
    confirmations.consume(request.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'MODIFICATO' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );
  check(
    'richiesta ancora approved dopo i consumi rifiutati',
    confirmations.getState(request.confirmationId) === 'approved'
  );

  const consumed = confirmations.consume(request.confirmationId, {
    tool: 'test.dangerous',
    args: { action: 'x' },
    identity: { id: 'op-1', role: 'operator' }
  });
  // Fase 18.1: il claim atomico marca l'autorizzazione 'claimed' (una sola
  // volta, non piu' riutilizzabile); semantica invariata, nome dello stato
  // aggiornato al ciclo di vita pending -> approved -> claimed.
  check('consume dal richiedente originale riuscito', consumed.ok === true && consumed.state === 'claimed');
  check(
    'doppio consumo rifiutato',
    confirmations.consume(request.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'x' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );
  check('stato dopo consumo rimosso dalle richieste attive', confirmations.getState(request.confirmationId) === null);

  // D. reject(): solo admin; pending -> rejected; più approvabile né eseguibile.
  const rejReq = confirmations.request('test.dangerous', { action: 'r' }, { id: 'op-2', role: 'operator' });
  check(
    'reject da operator rifiutato',
    confirmations.reject(rejReq.confirmationId, { id: 'op-2', role: 'operator' }).ok === false
  );
  const rejVerdict = confirmations.reject(rejReq.confirmationId, { id: 'admin-2', role: 'admin' });
  check('reject admin -> rejected', rejVerdict.ok === true && confirmations.getState(rejReq.confirmationId) === null);
  check(
    'consume su richiesta rifiutata bloccato',
    confirmations.consume(rejReq.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'r' },
      identity: { id: 'op-2', role: 'operator' }
    }).ok === false
  );
  check(
    'approve su richiesta rifiutata bloccato',
    confirmations.approve(rejReq.confirmationId, { id: 'admin-2', role: 'admin' }).ok === false
  );

  // E. Scadenza. (TTL 0 non basterebbe: expiresAt coinciderebbe col
  // millisecondo corrente, quindi si usa un TTL negativo.)
  const config = require('../src/config');
  const originalTtl = config.tools.confirmationTtlMs;
  config.tools.confirmationTtlMs = -1;
  const expiredReq = confirmations.request('test.dangerous', { action: 'z' }, { id: 'op-1', role: 'operator' });
  config.tools.confirmationTtlMs = originalTtl;
  const expiredApprove = confirmations.approve(expiredReq.confirmationId, { id: 'admin-2', role: 'admin' });
  check(
    'approvazione di richiesta scaduta rifiutata',
    expiredApprove.ok === false && /scaduta/.test(expiredApprove.reason)
  );
  check(
    'consume di richiesta mai approvata bloccato',
    confirmations.consume(expiredReq.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'z' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );

  // E2. approved -> expired: approvata ma consumata dopo la scadenza.
  const lateReq = confirmations.request('test.dangerous', { action: 'e' }, { id: 'op-1', role: 'operator' });
  check(
    'richiesta late approvata',
    confirmations.approve(lateReq.confirmationId, { id: 'admin-2', role: 'admin' }).ok === true
  );
  const realNow = Date.now;
  Date.now = () => realNow() + 10 * 60 * 1000; // 10 minuti nel futuro: la richiesta risulta scaduta
  const lateConsume = confirmations.consume(lateReq.confirmationId, {
    tool: 'test.dangerous',
    args: { action: 'e' },
    identity: { id: 'op-1', role: 'operator' }
  });
  Date.now = realNow;
  check(
    'consume di richiesta approvata ma scaduta rifiutato',
    lateConsume.ok === false && /scaduta/.test(lateConsume.reason)
  );

  // F. ATOMICITÀ: due consumi della stessa autorizzazione non possono
  // entrambi riuscire (claim sincrono, single-threaded).
  const concReq = confirmations.request('test.dangerous', { action: 'c' }, { id: 'op-1', role: 'operator' });
  check(
    'richiesta concorrenza approvata',
    confirmations.approve(concReq.confirmationId, { id: 'admin-2', role: 'admin' }).ok === true
  );
  const consumeOp = () =>
    confirmations.consume(concReq.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'c' },
      identity: { id: 'op-1', role: 'operator' }
    });
  const concResults = [consumeOp(), consumeOp()];
  check('consumi concorrenti: esattamente uno riuscito', concResults.filter((r) => r.ok === true).length === 1);
  check(
    'audit conferme registra il consumo',
    confirmations.snapshot().history.some((h) => h.type === 'claimed' && h.id === concReq.confirmationId)
  );

  // G. Confronto parametri CANONICO: l'ordine delle proprieta JSON non conta.
  const ordReq = confirmations.request(
    'test.dangerous',
    { action: 'o', extra: { a: 1, b: 2 } },
    { id: 'op-1', role: 'operator' }
  );
  check(
    'richiesta ordine-indipendente approvata',
    confirmations.approve(ordReq.confirmationId, { id: 'admin-2', role: 'admin' }).ok === true
  );
  const ordConsume = confirmations.consume(ordReq.confirmationId, {
    tool: 'test.dangerous',
    args: { extra: { b: 2, a: 1 }, action: 'o' },
    identity: { id: 'op-1', role: 'operator' }
  });
  check(
    'consume con proprieta in ordine diverso ma stesso contenuto riuscito',
    ordConsume.ok === true,
    ordConsume.reason || ''
  );

  const nestingReq = confirmations.request(
    'test.dangerous',
    { action: 'n', list: [1, [2, 3]] },
    { id: 'op-1', role: 'operator' }
  );
  confirmations.approve(nestingReq.confirmationId, { id: 'admin-2', role: 'admin' });
  const nestingTampered = confirmations.consume(nestingReq.confirmationId, {
    tool: 'test.dangerous',
    args: { action: 'n', list: [[2, 3], 1] },
    identity: { id: 'op-1', role: 'operator' }
  });
  check('manipolazione annidata (array riordinato) rifiutata', nestingTampered.ok === false);

  // H. RIavvio e recupero: le richieste pending/approved sopravvivono, le
  // scadute passano a expired, quelle terminali non sono ripristinate.
  const persistReq = confirmations.request('test.dangerous', { action: 'p' }, { id: 'op-1', role: 'operator' });
  confirmations.approve(persistReq.confirmationId, { id: 'admin-2', role: 'admin' });
  config.tools.confirmationTtlMs = -1;
  const persistExpired = confirmations.request('test.dangerous', { action: 'x' }, { id: 'op-1', role: 'operator' });
  config.tools.confirmationTtlMs = originalTtl;
  const persisted = confirmations.collect();
  // Simula un riavvio: nuova istanza del modulo (stessa firma di restore).
  const fresh = (() => {
    delete require.cache[require.resolve('../src/tools/confirmations')];
    return require('../src/tools/confirmations');
  })();
  fresh.restore(persisted);
  check('richiesta approved ripristinata dopo il riavvio', fresh.getState(persistReq.confirmationId) === 'approved');
  check(
    'richiesta scaduta al ripristino -> expired (non utilizzabile)',
    fresh.consume(persistExpired.confirmationId, {
      tool: 'test.dangerous',
      args: { action: 'x' },
      identity: { id: 'op-1', role: 'operator' }
    }).ok === false
  );
  const afterRestore = fresh.consume(persistReq.confirmationId, {
    tool: 'test.dangerous',
    args: { action: 'p' },
    identity: { id: 'op-1', role: 'operator' }
  });
  check('consume su richiesta ripristinata riuscito', afterRestore.ok === true);
  check('richiesta scaduta NON ripristinata come attiva', fresh.getState(persistExpired.confirmationId) === null);

  console.log('--- AUDIT ---');
  const audit = registry.auditTail(30);
  check('audit popolato', audit.length > 0);
  check(
    'audit registra esecuzioni e negazioni',
    audit.some((a) => a.outcome === 'executed') && audit.some((a) => a.outcome === 'denied_permissions')
  );

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
