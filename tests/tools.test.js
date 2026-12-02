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

  console.log('--- CONFERME UMANE ---');
  registry.register({
    name: 'test.dangerous',
    description: 'tool ad alto impatto per testare conferme',
    args: [{ name: 'action', type: 'string', required: true }],
    permissions: 'admin',
    dangerLevel: 'high',
    handler: (args) => ({ done: args.action })
  });
  const request = confirmations.request('test.dangerous', { action: 'x' }, { id: 'admin-1' });
  check('richiesta conferma emessa con id', Boolean(request.confirmationId) && Boolean(request.expiresAt));
  const verdict = confirmations.confirm(request.confirmationId, { id: 'admin-2' });
  check('conferma admin valida', verdict.ok === true && verdict.tool === 'test.dangerous');
  const doubleUse = confirmations.confirm(request.confirmationId, { id: 'admin-2' });
  check('conferma non riutilizzabile', doubleUse.ok === false);

  const missingConfirm = confirmations.confirm('id-inesistente', { id: 'admin-1' });
  check('conferma inesistente rifiutata', missingConfirm.ok === false);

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
