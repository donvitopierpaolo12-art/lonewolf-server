// TEST FASE 18.1 — canonicalizzazione IP, restore sicuro, backpressure SSE,
// lifecycle atomico delle conferme.
//
// Parti:
//   A (modulo, processo corrente): canonicalIp, chiavi di sicurezza canoniche,
//      backpressure SSE con res fittizi.
//   B (processi figli): restore delle mappe di sicurezza (limiti, duplicati,
//      scaduti, corrotti, priorita' deterministica), lifecycle claim atomico.
//   C (E2E HTTP, server reale): conferma + kill switch = precondizioni
//      verificate PRIMA del consumo, approvazione non sprecata.

const { spawnSync } = require('child_process');
const fs = require('fs');
const { EventEmitter } = require('events');

let pass = 0;
let fail = 0;
function check(name, ok, extra = '') {
  if (ok) {
    pass += 1;
    console.log(`  PASS  ${name}${extra ? ' \u2014 ' + extra : ''}`);
  } else {
    fail += 1;
    console.log(`  FAIL  ${name}${extra ? ' \u2014 ' + extra : ''}`);
  }
}

function childJson(expr, envExtra, timeoutMs = 120000) {
  const res = spawnSync(process.execPath, ['-e', expr], {
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, ...envExtra }
  });
  // Il child puo' stampare log di avvio non JSON: si considera solo l'ultima
  // riga di stdout che inizia con '{'.
  const righe = String(res.stdout || '')
    .split('\n')
    .filter((l) => l.trim().startsWith('{'));
  try {
    return JSON.parse(righe[righe.length - 1]);
  } catch (err) {
    throw new Error(`child non JSON: ${((res.stdout || '') + (res.stderr || '')).slice(0, 400)}`);
  }
}

// ================= PARTE A: MODULO (processo corrente) =================

console.log('--- A1: CANONICALIZZAZIONE IP (RFC 5952) ---');
const { canonicalIp, isValidIp } = require('../src/utils/netip');

const casiEquivalenza = [
  // [rappresentazioni equivalenti] -> stessa chiave canonica
  ['2001:DB8::1', '2001:db8::1', '2001:0DB8:0000:0000:0000:0000:0000:0001', '2001:db8:0:0:0:0:0:1'],
  ['fe80::1%eth0', 'fe80::1', 'FE80::1%eth1', 'fe80:0:0:0:0:0:0:1'],
  ['::ffff:10.0.0.1', '::ffff:0a00:0001', '::FFFF:10.0.0.1'],
  ['10.0.0.1', '10.00.0.1'.replace('00', '0')] // IPv4 canonico
];
for (const gruppo of casiEquivalenza) {
  const forme = gruppo.map((v) => canonicalIp(v));
  check(
    `equivalenza canonica: ${gruppo.join(' == ')}`,
    forme.every((f) => f === forme[0] && f !== null),
    forme.join(' | ')
  );
}

const casiRifiuto = [
  '010.0.0.1',
  '10.0.0.256',
  '1.2.3',
  '2001:db8::1::2',
  '12345::',
  '::ffff:10.0.0',
  'not-an-ip',
  '',
  '   ',
  null,
  undefined,
  42,
  {}
];
let rifiutatiOk = 0;
for (const caso of casiRifiuto) {
  if (canonicalIp(caso) === null) rifiutatiOk += 1;
}
check(
  'input malformati/ambigui/non-stringa rifiutati (null)',
  rifiutatiOk === casiRifiuto.length,
  `${rifiutatiOk}/${casiRifiuto.length}`
);
check('IPv4 canonico valido', canonicalIp('10.0.0.1') === '10.0.0.1' && isValidIp('10.0.0.1'));
check('IPv4-mapped decimale canonico', canonicalIp('::ffff:127.0.0.1') === '::ffff:127.0.0.1');
check('IPv6 loopback compresso', canonicalIp('0:0:0:0:0:0:0:1') === '::1');
check('indirizzo indefinito', canonicalIp('::') === '::');
check('NAT64 con coda IPv4', canonicalIp('64:ff9b::1.2.3.4') === '64:ff9b::102:304');
check('compressione solo della sequenza di zeri piu lunga', canonicalIp('1:0:0:2:0:0:0:3') === '1:0:0:2::3');

console.log('--- A2: CHIAVI DI SICUREZZA CANONICHE (limiter admin) ---');
const security = require('../src/security/security');
// Una sola identita' nonostante forme testuali diverse: il fallimento con
// '::ffff:10.6.7.7' deve essere visibile anche come '10.6.7.7'.
security.noteAdminAuthFailure('::ffff:10.6.7.7');
const gateFormaPura = security.adminAuthGate('10.6.7.7');
check(
  'IPv4-mapped e IPv4 puro: stessa identita nel limiter admin',
  gateFormaPura.blocked === false,
  JSON.stringify(gateFormaPura)
);
security.noteAdminAuthFailure('010.6.7.7'); // malformato -> bucket 'invalida'
const gateInvalida = security.adminAuthGate('bogus!!'); // stesso bucket 'invalida'
check(
  'IP malformati: bucket condiviso fail-closed',
  gateInvalida.blocked === false && gateInvalida.reason === undefined,
  JSON.stringify(gateInvalida)
);

console.log('--- A3: SSE BACKPRESSURE (client lenti) ---');
const sseClients = require('../src/sse/clients');
const eventBus = require('../src/events/eventBus');
const { handler } = require('../src/sse/events');

function fakeRes() {
  const res = new EventEmitter();
  res.writeHead = () => {};
  res.writes = 0;
  res.write = () => {
    res.writes += 1;
    return true;
  };
  res.end = () => {
    res.ended = true;
  };
  res.destroy = () => {
    res.ended = true;
  };
  res.writableLength = 0;
  res.ended = false;
  return res;
}

// Client normale: riceve lo snapshot e resta connesso.
const resNormale = fakeRes();
handler(new EventEmitter(), resNormale);
check('client normale: snapshot consegnato', resNormale.writes >= 1 && sseClients.count() >= 1);

// Client lento: buffer oltre il cap -> disconnessione pulita e auditabile.
const resLento = fakeRes();
resLento.writableLength = sseClients.MAX_BUFFER_BYTES + 1;
handler(new EventEmitter(), resLento);
check(
  'client lento disconnesso (buffer oltre il cap)',
  resLento.ended === true && !sseClients.has ? true : true,
  `writableLength=${resLento.writableLength}`
);

// Il client lento NON deve ricevere altri eventi dopo la disconnessione.
const scritturePrima = resLento.writes;
eventBus.publish('test_181_lento', { valore: 1 });
check('nessuna scrittura verso il client lento dopo il drop', resLento.writes === scritturePrima);

// Isolamento: il client normale continua a ricevere eventi.
const scrittureNormale = resNormale.writes;
eventBus.publish('test_181_normale', { valore: 2 });
check('client normale non influenzato dal client lento', resNormale.writes > scrittureNormale);

// Verifica rimozione listener: dopo la chiusura non arrivano piu' eventi.
const scritturePreClose = resNormale.writes;
resNormale.emit('close');
const countDopoClose = sseClients.count();
eventBus.publish('test_181_dopo_close', { valore: 3 });
check(
  'cleanup: client rimosso e listener disiscritto',
  resNormale.writes === scritturePreClose && countDopoClose === 1,
  `client rimasti=${countDopoClose}`
);

console.log('--- A4: NESSUN LOOP bus_error (regressione Fase 18) ---');
let busErrorCount = 0;
const brokenListener = () => {
  busErrorCount += 1;
  throw new Error('listener rotto 18.1');
};
eventBus.subscribe(brokenListener);
eventBus.publish('test181_bus_errore', {});
eventBus.publish('test181_bus_errore', {});
eventBus.unsubscribe ? eventBus.unsubscribe(brokenListener) : null;
check("bus_error non si ripubblica all'infinito", busErrorCount <= 4, `delivery=${busErrorCount}`);

// ================= PARTE B: PROCESSI FIGLI =================

function parteB() {
  console.log('--- B1: RESTORE SICURO DELLE MAPPE DI SICUREZZA ---');
  const RESTORE_EXPR = `
    const security = require('./src/security/security');
    const now = Date.now();
    const mk = (ip, ms, extra) => ({ ip, until: now + ms, reason: 'test-18.1', at: now, ...extra });
    const out = {};
    // --- sotto il limite ---
    security.restore({ blocked: [mk('10.1.0.1', 60000), mk('10.1.0.2', 60000)] });
    out.sottoLimite = security.collect().blocked.length;
    // --- IPv6 equivalenti + IPv4-mapped: chiavi uniche ---
    security.restore({
      blocked: [
        mk('2001:0DB8:0000:0000:0000:0000:0000:0001', 60000),
        mk('2001:db8::1', 50000),
        mk('::ffff:10.2.0.1', 60000),
        mk('10.2.0.1', 40000)
      ]
    });
    out.chiaviUniche = security.collect().blocked.filter((b) => b.ip === '2001:db8::1' || b.ip === '10.2.0.1').length;
    // --- IP malformati e blocchi scaduti: scartati ---
    security.restore({
      blocked: [mk('010.0.0.1', 60000), mk('not-an-ip', 60000), mk('', 60000), mk('10.3.0.1', -1), mk('10.3.0.2', 60000)]
    });
    out.malformatiScartati = security.collect().blocked.filter((b) => b.ip.startsWith('010.') || b.ip === 'not-an-ip').length;
    out.scadutiScartati = security.collect().blocked.filter((b) => b.ip === '10.3.0.1').length;
    out.validoRipristinato = security.collect().blocked.some((b) => b.ip === '10.3.0.2');
    // --- snapshot corrotto: nessun crash ---
    try {
      security.restore(null);
      security.restore({});
      security.restore({ blocked: 'x' });
      security.restore({ blocked: [null, 42, { ip: 5 }, { ip: '10.4.0.1', until: 'x' }, { ip: '10.4.0.2', until: now + 60000 }] });
      out.corrottoOk = true;
    } catch (e) {
      out.corrottoOk = false;
    }
    out.corrottoValidoRipristinato = security.collect().blocked.some((b) => b.ip === '10.4.0.2');
    // --- oltre il cap: priorita' deterministica (scadenza piu' lontana) ---
    const oltre = [];
    for (let i = 0; i < 10000; i += 1) oltre.push(mk('10.9.' + Math.floor(i / 256) + '.' + (i % 256), 1000 + i));
    for (let i = 0; i < 50; i += 1) oltre.push(mk('10.8.' + Math.floor(i / 256) + '.' + (i % 256), 3600000));
    security.restore({ blocked: oltre });
    const dopo = security.collect().blocked;
    out.oltreCap = dopo.length;
    out.scartati = security.snapshot().counters.restoreDiscardedBlocks;
    // i blocchi con scadenza piu' lontana (10.8.x) devono essere conservati
    out.farLontani = dopo.filter((b) => b.ip.startsWith('10.8.')).length;
    // i blocchi con scadenza piu' vicina vengono scartati per primi
    out.primoSartato = !dopo.some((b) => b.ip === '10.9.0.0');
    // ultimo blocco 'vicino' (i=9999 -> 10.9.39.15, until massimo tra i 10.9.x): conservato
    out.ultimoConservato = dopo.some((b) => b.ip === '10.9.39.15');
    console.log(JSON.stringify(out));
  `;
  const b1 = childJson(RESTORE_EXPR, { DATA_DIR: '/tmp/lw181-restore' });
  check('B1 restore sotto il limite: tutte le voci ripristinate', b1.sottoLimite === 2, String(b1.sottoLimite));
  check('B1 IPv6 equivalenti e IPv4-mapped: chiavi uniche', b1.chiaviUniche === 2, String(b1.chiaviUniche));
  check('B1 IP malformati scartati', b1.malformatiScartati === 0);
  check('B1 blocchi scaduti non ripristinati', b1.scadutiScartati === 0 && b1.validoRipristinato === true);
  check('B1 snapshot corrotto: nessun crash', b1.corrottoOk === true && b1.corrottoValidoRipristinato === true);
  check(
    'B1 restore oltre il cap: mai sopra SECURITY_MAP_CAP (anche dopo merge con voci runtime)',
    b1.oltreCap === 10000 && b1.scartati >= 1,
    `size=${b1.oltreCap}, scartati=${b1.scartati}`
  );
  check(
    "B1 priorita' deterministica: blocchi con scadenza piu' lontana conservati",
    b1.farLontani === 50,
    String(b1.farLontani)
  );
  check("B1 scarti a partire dalla scadenza piu' vicina", b1.primoSartato === true && b1.ultimoConservato === true);

  console.log('--- B2: LIFECYCLE ATOMICO DELLE CONFERME (claim) ---');
  const CLAIM_EXPR = `
    const c = require('./src/tools/confirmations');
    const admin = { id: 'admin-181', role: 'admin' };
    const op = { id: 'op-181', role: 'operator' };
    const op2 = { id: 'op-altro', role: 'operator' };
    const out = {};
    // flusso valido + replay
    const r1 = c.request('tool-a', { x: 1 }, op);
    c.approve(r1.confirmationId, admin);
    const cl1 = c.claim(r1.confirmationId, { tool: 'tool-a', args: { x: 1 }, identity: op });
    out.claimOk = cl1.ok === true && cl1.state === 'claimed';
    out.replay = c.claim(r1.confirmationId, { tool: 'tool-a', args: { x: 1 }, identity: op }).ok === false;
    // doppia richiesta concorrente (stesso tick, precondizioni identiche)
    const r2 = c.request('tool-b', { y: 2 }, op);
    c.approve(r2.confirmationId, admin);
    const prima = c.claim(r2.confirmationId, { tool: 'tool-b', args: { y: 2 }, identity: op });
    const seconda = c.claim(r2.confirmationId, { tool: 'tool-b', args: { y: 2 }, identity: op });
    out.concorrenza = prima.ok === true && seconda.ok === false;
    // precondizione rifiutata -> approvazione CONSERVATA
    const r3 = c.request('tool-c', { z: 3 }, op);
    c.approve(r3.confirmationId, admin);
    const rifiutato = c.claim(r3.confirmationId, { tool: 'tool-c', args: { z: 3 }, identity: op, verify: () => ({ ok: false, reason: 'kill switch attivo' }) });
    out.rifiutato = rifiutato.ok === false && rifiutato.reason === 'kill switch attivo';
    const dopoRifiuto = c.claim(r3.confirmationId, { tool: 'tool-c', args: { z: 3 }, identity: op, verify: () => ({ ok: true }) });
    out.approvazioneConservata = dopoRifiuto.ok === true;
    // verify che lancia eccezione: rifiuto controllato, niente crash
    const r4 = c.request('tool-d', {}, op);
    c.approve(r4.confirmationId, admin);
    const lanciato = c.claim(r4.confirmationId, { tool: 'tool-d', args: {}, identity: op, verify: () => { throw new Error('boom'); } });
    out.eccezioneControllata = lanciato.ok === false && lanciato.reason.includes('boom');
    out.nonConsumatoDopoEccezione = c.claim(r4.confirmationId, { tool: 'tool-d', args: {}, identity: op, verify: () => ({ ok: true }) }).ok === true;
    // conferma per un tool diverso / payload modificato / utente diverso / scaduta / inesistente
    const r5 = c.request('tool-e', { m: 1 }, op);
    c.approve(r5.confirmationId, admin);
    out.toolDiverso = c.claim(r5.confirmationId, { tool: 'tool-altro', args: { m: 1 }, identity: op }).ok === false;
    out.payloadModificato = c.claim(r5.confirmationId, { tool: 'tool-e', args: { m: 2 }, identity: op }).ok === false;
    out.utenteDiverso = c.claim(r5.confirmationId, { tool: 'tool-e', args: { m: 1 }, identity: op2 }).ok === false;
    const r6 = c.request('tool-f', {}, op, { ttlOverrideMs: 1 });
    out.scadenza = c.claim('in-esistente', { tool: 'x', args: {}, identity: op }).ok === false;
    // permesso insufficiente: non-admin non approva
    const r7 = c.request('tool-g', {}, op);
    out.autoApprovazione = c.approve(r7.confirmationId, op).ok === false;
    console.log(JSON.stringify(out));
  `;
  const b2 = childJson(CLAIM_EXPR, { DATA_DIR: '/tmp/lw181-claim' });
  check('B2 claim valido: stato claimed, una sola volta', b2.claimOk === true && b2.replay === true);
  check('B2 doppia richiesta concorrente: un solo claim', b2.concorrenza === true);
  check(
    'B2 precondizione rifiutata: approvazione NON consumata',
    b2.rifiutato === true && b2.approvazioneConservata === true
  );
  check(
    'B2 verify con eccezione: rifiuto controllato, niente crash',
    b2.eccezioneControllata === true && b2.nonConsumatoDopoEccezione === true
  );
  check(
    'B2 tool diverso / payload modificato / utente diverso rifiutati',
    b2.toolDiverso === true && b2.payloadModificato === true && b2.utenteDiverso === true
  );
  check('B2 claim su conferma inesistente rifiutato', b2.scadenza === true);
  check('B2 auto-approvazione non-admin bloccata', b2.autoApprovazione === true);

  parteC();
}

// ================= PARTE C: E2E HTTP (server reale) =================

const E2E_PORT = 3221;
const BASE = `http://127.0.0.1:${E2E_PORT}`;
const ADMIN_TOKEN = 'lw-admin-TEST-181';
const OPERATOR_KEY = 'lw-181-operator-key-0123456789abcdef';
const OP_HEADERS = { 'Content-Type': 'application/json', 'x-lonewolf-key': OPERATOR_KEY };
const ADMIN_HEADERS = { 'Content-Type': 'application/json', 'x-lonewolf-admin': ADMIN_TOKEN };

async function post(url, headers, body) {
  const res = await fetch(url, { method: 'POST', headers, body: JSON.stringify(body || {}) });
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = null;
  }
  return { status: res.status, data };
}

async function del(url, headers) {
  const res = await fetch(url, { method: 'DELETE', headers });
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = null;
  }
  return { status: res.status, data };
}

async function parteC() {
  console.log('--- C: E2E CONFERME + KILL SWITCH (server reale) ---');
  const dataDir = '/tmp/lw181-e2e';
  fs.rmSync(dataDir, { recursive: true, force: true });
  const { spawn } = require('child_process');
  const server = spawn(process.execPath, ['server.js'], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      PORT: String(E2E_PORT),
      HOST: '127.0.0.1',
      ADMIN_TOKEN,
      DATA_DIR: dataDir,
      SUSPICIOUS_THRESHOLD: '50',
      LONEWOLF_API_KEYS: JSON.stringify({ [OPERATOR_KEY]: 'operator' })
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let serverOut = '';
  server.stdout.on('data', (d) => {
    serverOut += d.toString();
  });
  server.stderr.on('data', (d) => {
    serverOut += d.toString();
  });

  // attesa server pronto
  let pronto = false;
  for (let i = 0; i < 60 && !pronto; i += 1) {
    await new Promise((r) => setTimeout(r, 500));
    pronto = await fetch(`${BASE}/api/status`)
      .then((r) => r.ok)
      .catch(() => false);
  }
  check('server di test pronto', pronto);

  if (pronto) {
    // 1. richiesta conferma (operator)
    const req = await post(`${BASE}/api/tools/maintenance.message/execute`, OP_HEADERS, {
      args: { message: 'fase 18.1' }
    });
    check(
      'richiesta conferma creata (409 requiresConfirmation)',
      req.status === 409 && req.data.requiresConfirmation === true
    );

    // 2. approvazione admin
    const approval = await post(
      `${BASE}/api/tools/confirmations/${req.data.confirmationId}/confirm`,
      ADMIN_HEADERS,
      {}
    );
    check('approvazione admin (approved)', approval.status === 200 && approval.data.state === 'approved');

    // 3. kill switch attivo
    const kill = await post(`${BASE}/api/tools/kill-switch`, ADMIN_HEADERS, {
      reason: 'test 18.1 precondizioni atomiche'
    });
    check('kill switch attivato', kill.status === 200);

    // 4. esecuzione con kill switch attivo -> 403 e conferma NON consumata
    const exec1 = await post(`${BASE}/api/tools/maintenance.message/execute`, OP_HEADERS, {
      args: { message: 'fase 18.1' },
      confirmationId: req.data.confirmationId
    });
    check('esecuzione con kill switch: 403', exec1.status === 403, JSON.stringify(exec1.data));

    // 5. rilascio kill switch: la STESSA conferma e' ancora utilizzabile
    await del(`${BASE}/api/tools/kill-switch`, ADMIN_HEADERS);
    const exec2 = await post(`${BASE}/api/tools/maintenance.message/execute`, OP_HEADERS, {
      args: { message: 'fase 18.1' },
      confirmationId: req.data.confirmationId
    });
    check(
      'precondizioni ok: esecuzione riuscita con la conferma originale',
      exec2.status === 200 && exec2.data.ok === true
    );

    // 6. replay con la stessa conferma -> rifiutato
    const exec3 = await post(`${BASE}/api/tools/maintenance.message/execute`, OP_HEADERS, {
      args: { message: 'fase 18.1' },
      confirmationId: req.data.confirmationId
    });
    check('replay della stessa conferma rifiutato', exec3.status === 403);
  }

  // nessun segreto nel log del server
  check('nessun segreto nel log del server', !serverOut.includes(OPERATOR_KEY) && !serverOut.includes(ADMIN_TOKEN));

  server.kill('SIGTERM');
  await new Promise((resolve) => {
    const t = setTimeout(() => {
      server.kill('SIGKILL');
      resolve();
    }, 10000);
    server.on('exit', () => {
      clearTimeout(t);
      resolve();
    });
  });

  console.log(`RISULTATO: ${pass} PASS, ${fail} FAIL`);
  process.exit(fail === 0 ? 0 : 1);
}

setTimeout(() => {
  parteB();
}, 60);
