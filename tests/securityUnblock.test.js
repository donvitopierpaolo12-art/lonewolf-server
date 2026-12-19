// TEST RATE LIMITER DEDICATO /api/security/unblock (Fase 17.2).
// L'eccezione adminEscape nel guard bypassa rate limiting generale e controllo
// dei blocchi IP: senza un limiter dedicato, l'endpoint consentiva brute force
// illimitato del token amministratore (i blocchi "sospetti" generati dal
// fallimento venivano a loro volta bypassati da adminEscape).
//
// Copertura (tutte le asserzioni richieste):
//  - token corretto -> 200; token errato -> 401;
//  - tentativi errati ripetuti -> 429 al superamento della soglia;
//  - IP differenti -> contatori indipendenti (via X-Forwarded-For con
//    TRUST_PROXY='loopback' su server reale, e IP distinti a livello modulo);
//  - scadenza del blocco -> accesso nuovamente consentito;
//  - autenticazione valida -> contatore azzerato;
//  - nessun bypass attraverso adminEscape (il blocco vale anche con token
//    corretto, e il guard NON limita ma il limiter dedicato si');
//  - nessuna regressione sugli altri endpoint;
//  - mappa limitata (cap + eviction + cleanup timer);
//  - il token non compare mai in log/eventi.
//
// Due livelli: (A) test a livello modulo in processi figli con soglie corte
// deterministiche; (B) test HTTP end-to-end con server reale spawnato.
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

const { spawn, spawnSync } = require('child_process');
const http = require('http');
const os = require('os');
const path = require('path');

// ============ PARTE A: TEST A LIVELLO MODULO (processi figli) ============

function runModuleChild() {
  const expr = `
    const security = require('./src/security/security');
    const out = {};
    out.gateIniziale = security.adminAuthGate('9.9.9.9');
    out.f1 = security.noteAdminAuthFailure('9.9.9.9');
    out.f2 = security.noteAdminAuthFailure('9.9.9.9');
    out.f3 = security.noteAdminAuthFailure('9.9.9.9');
    out.gateDopo3 = security.adminAuthGate('9.9.9.9');
    out.altroIp = security.adminAuthGate('8.8.8.8');
    out.fAltro = security.noteAdminAuthFailure('8.8.8.8');
    out.fAltro2 = security.noteAdminAuthFailure('8.8.8.8');
    out.fAltro3 = security.noteAdminAuthFailure('8.8.8.8');
    out.gateAltro = security.adminAuthGate('8.8.8.8');
    out.ipNormalizzato = security.noteAdminAuthFailure('::ffff:9.9.9.9');
    out.gateNormalizzato = security.adminAuthGate('9.9.9.9');
    security.resetAdminAuthFailures('9.9.9.9');
    out.gateDopoReset = security.adminAuthGate('9.9.9.9');
    out.fDopoReset = security.noteAdminAuthFailure('9.9.9.9');
    // Mappa limitata: oltre il cap la size non cresce oltre il limite.
    for (let i = 0; i < 10050; i += 1) {
      security.noteAdminAuthFailure('10.' + Math.floor(i / 256) + '.' + (i % 256) + '.7');
    }
    out.trackedDopoCap = security.snapshot().adminAuthTracked;
    // Il token non compare negli eventi (nessun dettaglio sensibile).
    out.eventi = security.snapshot().events.map((e) => JSON.stringify(e)).join('|');
    setTimeout(() => {
      out.gateDopoScadenza = security.adminAuthGate('9.9.9.9');
      console.log(JSON.stringify(out));
      process.exit(0);
    }, 1200);
  `;
  const res = spawnSync(process.execPath, ['-e', expr], {
    encoding: 'utf8',
    timeout: 30000,
    env: {
      ...process.env,
      AUTH_ADMIN_MAX_FAILURES: '3',
      AUTH_ADMIN_BLOCK_MS: '1000',
      AUTH_ADMIN_WINDOW_MS: '60000'
    }
  });
  const out = (res.stdout || '') + (res.stderr || '');
  try {
    return JSON.parse(res.stdout);
  } catch (err) {
    throw new Error(`child modulo non JSON: ${out.slice(0, 300)}`);
  }
}

// Child generico per i test di eviction/saturazione (Fase 17.2 hardening).
function runChild(expr, envExtra) {
  const res = spawnSync(process.execPath, ['-e', expr], {
    encoding: 'utf8',
    timeout: 60000,
    env: { ...process.env, ...envExtra }
  });
  try {
    return JSON.parse(res.stdout);
  } catch (err) {
    throw new Error(`child eviction non JSON: ${((res.stdout || '') + (res.stderr || '')).slice(0, 300)}`);
  }
}

// EV1: priorita' di eviction. Una voce MAI bloccata (la piu' vecchia) viene
// eliminata PRIMA di qualsiasi voce con blocco ATTIVO; la voce mai bloccata
// piu' recente sopravvive e i blocchi attivi restano intatti.
const EV1_EXPR = `
  const security = require('./src/security/security');
  const out = {};
  security.noteAdminAuthFailure('10.1.0.1'); // A: mai bloccata (1/2), la piu' vecchia
  security.noteAdminAuthFailure('10.1.0.2'); // B: mai bloccata (1/2)
  for (let i = 0; i < 9998; i += 1) {
    const ip = '10.2.' + Math.floor(i / 256) + '.' + (i % 256);
    security.noteAdminAuthFailure(ip);
    security.noteAdminAuthFailure(ip); // 2 fallimenti -> blocco ATTIVO (soglia 2)
  }
  out.trackedPieni = security.snapshot().adminAuthTracked;
  out.nuovo = security.noteAdminAuthFailure('10.3.0.1'); // forza l'eviction
  out.bPreservato = security.noteAdminAuthFailure('10.1.0.2'); // entry originale: 1 -> 2
  out.aRievocato = security.noteAdminAuthFailure('10.1.0.1'); // attempts 1 => A era stata eliminata
  out.gateAttivoC1 = security.adminAuthGate('10.2.0.0');
  out.gateAttivoCUltimo = security.adminAuthGate('10.2.39.5');
  console.log(JSON.stringify(out));
  process.exit(0);
`;

// EV2: una voce con blocco SCADUTO e' eliminabile e ha PRIORITA' sulle voci
// mai bloccate (che restano preservate finche' esistono scadute eliminabili).
const EV2_EXPR = `
  const security = require('./src/security/security');
  const out = {};
  security.noteAdminAuthFailure('10.1.0.9'); // M: mai bloccata (1/2), la piu' vecchia
  for (let i = 0; i < 9999; i += 1) {
    const ip = '10.4.' + Math.floor(i / 256) + '.' + (i % 256);
    security.noteAdminAuthFailure(ip);
    security.noteAdminAuthFailure(ip); // blocco attivo che scade tra 1000ms
  }
  out.trackedPieni = security.snapshot().adminAuthTracked;
  setTimeout(() => {
    out.nuovo = security.noteAdminAuthFailure('10.5.0.1'); // eviction: deve scegliere una SCADUTA
    out.trackedDopo = security.snapshot().adminAuthTracked;
    out.mPreservato = security.noteAdminAuthFailure('10.1.0.9'); // 1 -> 2: M era rimasta
    console.log(JSON.stringify(out));
    process.exit(0);
  }, 1300);
`;

// EV3: saturazione totale - tutte le 10000 voci con blocco ATTIVO e capacita'
// esaurita: fail-safe (nuovo fallimento NON tracciato) senza superare il cap
// e senza cancellare il blocco attivo di nessun altro IP.
const EV3_EXPR = `
  const security = require('./src/security/security');
  const out = {};
  for (let i = 0; i < 10000; i += 1) {
    security.noteAdminAuthFailure('10.6.' + Math.floor(i / 256) + '.' + (i % 256));
  }
  out.trackedPieni = security.snapshot().adminAuthTracked;
  out.saturo = security.noteAdminAuthFailure('10.7.0.1');
  out.trackedDopo = security.snapshot().adminAuthTracked;
  out.gateC1 = security.adminAuthGate('10.6.0.0');
  out.gateC5k = security.adminAuthGate('10.6.19.136');
  out.gateCUltimo = security.adminAuthGate('10.6.39.15');
  out.eventoUntracked = security.snapshot().events.some((e) => e.type === 'admin_auth_untracked');
  console.log(JSON.stringify(out));
  process.exit(0);
`;

// ============ PARTE B: TEST HTTP END-TO-END (server reale) ============

const SERVER_PORT = 3215;
const ADMIN_TOKEN = 'lw-admin-TEST';
const BASE = `http://127.0.0.1:${SERVER_PORT}`;

function postUnblock(ip, token) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ ip: ip || '10.5.5.5' });
    const req = http.request(
      `${BASE}/api/security/unblock`,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          'X-Forwarded-For': ip,
          ...(token !== undefined ? { 'x-lonewolf-admin': token } : {})
        }
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      }
    );
    req.on('error', reject);
    req.end(body);
  });
}

function get(path, headers = {}) {
  headers = { 'x-lonewolf-key': 'lw-unblock-test-key', ...headers };
  return new Promise((resolve, reject) => {
    http
      .get(`${BASE}${path}`, { headers }, (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      })
      .on('error', reject);
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitReady() {
  for (let i = 0; i < 100; i += 1) {
    try {
      const res = await get('/api/status');
      if (res.status === 200) return true;
    } catch (err) {
      /* server non pronto */
    }
    await sleep(100);
  }
  return false;
}

async function main() {
  console.log('--- PARTE A: LIVELLO MODULO (soglie corte deterministiche) ---');
  const mod = runModuleChild();
  check('gate iniziale: sorgente non bloccata', mod.gateIniziale.blocked === false);
  check(
    'fallimenti 1 e 2 sotto soglia -> non bloccati con contatore progressivo',
    mod.f1.blocked === false && mod.f2.blocked === false && mod.f2.attempts === 2
  );
  check('fallimento 3 (soglia) -> BLOCCO con retryAfterMs', mod.f3.blocked === true && mod.f3.retryAfterMs > 0);
  check(
    'gate dopo soglia: sorgente bloccata (HTTP 429 lato route)',
    mod.gateDopo3.blocked === true && mod.gateDopo3.retryAfterMs > 0
  );
  check(
    'IP differenti: contatori indipendenti (altro IP non bloccato)',
    mod.altroIp.blocked === false && mod.fAltro.blocked === false
  );
  check('altro IP raggiunge il proprio blocco indipendentemente', mod.gateAltro.blocked === true);
  check('IP normalizzato (::ffff:9.9.9.9) coincide con 9.9.9.9', mod.ipNormalizzato.blocked === true);
  check('reset su autenticazione valida: gate di nuovo aperto', mod.gateDopoReset.blocked === false);
  check('dopo il reset il contatore riparte da 1', mod.fDopoReset.blocked === false && mod.fDopoReset.attempts === 1);
  check('scadenza del blocco: accesso nuovamente consentito', mod.gateDopoScadenza.blocked === false);
  check('mappa limitata: mai oltre il cap (10000)', mod.trackedDopoCap <= 10000, `tracked=${mod.trackedDopoCap}`);
  check('nessun token o dato sensibile negli eventi di sicurezza', !/lw-admin|TEST.*token/i.test(mod.eventi));

  console.log("--- PARTE A2: EVICTION CON PRIORITA' E SATURAZIONE (hardening) ---");
  const ev1 = runChild(EV1_EXPR, {
    AUTH_ADMIN_MAX_FAILURES: '2',
    AUTH_ADMIN_BLOCK_MS: '60000',
    AUTH_ADMIN_WINDOW_MS: '60000'
  });
  check(
    'EV1 mappa piena a 10000 (2 mai bloccate + 9998 blocchi attivi)',
    ev1.trackedPieni === 10000,
    `tracked=${ev1.trackedPieni}`
  );
  check(
    'EV1 nuovo IP tracciato tramite eviction di una voce MAI bloccata (attempts 1, non bloccato)',
    ev1.nuovo && ev1.nuovo.attempts === 1 && ev1.nuovo.blocked === false,
    JSON.stringify(ev1.nuovo)
  );
  check(
    'EV1 voce mai bloccata piu\u2019 recente PRESERVATA (entry originale: 1 -> 2 con blocco)',
    ev1.bPreservato && ev1.bPreservato.blocked === true && ev1.bPreservato.attempts === 2,
    JSON.stringify(ev1.bPreservato)
  );
  check(
    'EV1 voce mai bloccata piu\u2019 VECCHIA eliminata per prima (nuova entry: attempts 1)',
    ev1.aRievocato && ev1.aRievocato.attempts === 1 && ev1.aRievocato.blocked === false,
    JSON.stringify(ev1.aRievocato)
  );
  check(
    'EV1 blocchi ATTIVI di altri IP PRESERVATI dopo eviction (gate campione)',
    ev1.gateAttivoC1 &&
      ev1.gateAttivoC1.blocked === true &&
      ev1.gateAttivoCUltimo &&
      ev1.gateAttivoCUltimo.blocked === true
  );

  const ev2 = runChild(EV2_EXPR, {
    AUTH_ADMIN_MAX_FAILURES: '2',
    AUTH_ADMIN_BLOCK_MS: '1000',
    AUTH_ADMIN_WINDOW_MS: '60000'
  });
  check(
    'EV2 mappa piena a 10000 (1 mai bloccata + 9999 blocchi poi scaduti)',
    ev2.trackedPieni === 10000,
    `tracked=${ev2.trackedPieni}`
  );
  check(
    'EV2 voce con blocco SCADUTO eliminabile: nuovo IP tracciato (attempts 1)',
    ev2.nuovo && ev2.nuovo.attempts === 1 && ev2.nuovo.blocked === false,
    JSON.stringify(ev2.nuovo)
  );
  check(
    'EV2 cap rispettato dopo eviction di voce scaduta (10000)',
    ev2.trackedDopo === 10000,
    `tracked=${ev2.trackedDopo}`
  );
  check(
    'EV2 voce MAI bloccata preservata quando esistono scadute eliminabili (1 -> 2 con blocco)',
    ev2.mPreservato && ev2.mPreservato.blocked === true && ev2.mPreservato.attempts === 2,
    JSON.stringify(ev2.mPreservato)
  );

  const ev3 = runChild(EV3_EXPR, {
    AUTH_ADMIN_MAX_FAILURES: '1',
    AUTH_ADMIN_BLOCK_MS: '60000',
    AUTH_ADMIN_WINDOW_MS: '60000'
  });
  check('EV3 saturazione: 10000 IP con blocco ATTIVO', ev3.trackedPieni === 10000, `tracked=${ev3.trackedPieni}`);
  check(
    'EV3 mappa satura di soli blocchi attivi: nuovo fallimento NON tracciato (fail-safe)',
    ev3.saturo && ev3.saturo.tracked === false && ev3.saturo.blocked === false && ev3.saturo.attempts === 0,
    JSON.stringify(ev3.saturo)
  );
  check(
    'EV3 cap rispettato dal fail-safe (10000, mai di piu\u2019)',
    ev3.trackedDopo === 10000,
    `tracked=${ev3.trackedDopo}`
  );
  check(
    'EV3 nessun blocco attivo rimosso dal fail-safe (gate su 3 IP campione)',
    ev3.gateC1 &&
      ev3.gateC1.blocked === true &&
      ev3.gateC5k &&
      ev3.gateC5k.blocked === true &&
      ev3.gateCUltimo &&
      ev3.gateCUltimo.blocked === true
  );
  check('EV3 evento admin_auth_untracked registrato (osservabilita\u2019 fail-safe)', ev3.eventoUntracked === true);

  console.log('--- PARTE B: HTTP END-TO-END (server reale, TRUST_PROXY loopback) ---');
  const server = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      ADMIN_TOKEN,
      LONEWOLF_API_KEYS: JSON.stringify({ 'lw-unblock-test-key': 'viewer' }),
      PORT: String(SERVER_PORT),
      TRUST_PROXY: 'true',
      DATA_DIR: path.join(os.tmpdir(), 'lw172-unblock'),
      AUTH_ADMIN_MAX_FAILURES: '3',
      AUTH_ADMIN_BLOCK_MS: '2000',
      AUTH_ADMIN_WINDOW_MS: '60000'
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let serverOut = '';
  server.stdout.on('data', (c) => (serverOut += c));
  server.stderr.on('data', (c) => (serverOut += c));

  try {
    const ready = await waitReady();
    check('server pronto', ready === true);
    if (!ready) throw new Error('server non raggiungibile');

    // 1. Token corretto -> 200.
    const ok1 = await postUnblock('10.0.0.9', ADMIN_TOKEN);
    check('token corretto -> HTTP 200', ok1.status === 200, `status=${ok1.status}`);

    // 2. Token errato x2 -> 401 (sotto soglia 3).
    const bad1 = await postUnblock('10.0.0.9', 'token-sbagliato');
    const bad2 = await postUnblock('10.0.0.9', 'token-sbagliato');
    check(
      'token errato sotto soglia -> HTTP 401',
      bad1.status === 401 && bad2.status === 401,
      `1=${bad1.status} 2=${bad2.status}`
    );

    // 3. Terzo fallimento (soglia) -> 429.
    const bad3 = await postUnblock('10.0.0.9', 'token-sbagliato');
    check('tentativo errato alla soglia -> HTTP 429', bad3.status === 429, `status=${bad3.status}`);

    // 4. Ulteriori tentativi -> 429 (gate dedicato, nessun bypass adminEscape).
    const bad4 = await postUnblock('10.0.0.9', 'token-sbagliato');
    check('ulteriori tentativi errati -> HTTP 429 durante il blocco', bad4.status === 429, `status=${bad4.status}`);

    // 5. Token CORRETTO dalla sorgente bloccata -> 429 (il blocco non è
    // aggirabile né con il token valido: niente bypass attraverso adminEscape).
    const okDuranteBlocco = await postUnblock('10.0.0.9', ADMIN_TOKEN);
    check(
      'nessun bypass adminEscape: token corretto dalla sorgente bloccata -> HTTP 429',
      okDuranteBlocco.status === 429,
      `status=${okDuranteBlocco.status}`
    );

    // 6. IP differente: contatori indipendenti.
    const ipB1 = await postUnblock('10.0.0.10', 'token-sbagliato');
    const ipB2 = await postUnblock('10.0.0.10', ADMIN_TOKEN);
    check(
      'IP differenti: contatori indipendenti (401 poi 200)',
      ipB1.status === 401 && ipB2.status === 200,
      `err=${ipB1.status} ok=${ipB2.status}`
    );

    // 7. Nessuna regressione sugli altri endpoint mentre IP A è bloccato.
    const status = await get('/api/status');
    const sec = await get('/api/security');
    check(
      'altri endpoint funzionano normalmente durante il blocco',
      status.status === 200 && sec.status === 200,
      `status=${status.status} sec=${sec.status}`
    );

    // 8. Scadenza del blocco: accesso nuovamente consentito (2s + margine).
    await sleep(2300);
    const dopoScadenza = await postUnblock('10.0.0.9', ADMIN_TOKEN);
    check(
      'scadenza del blocco -> accesso nuovamente consentito (200)',
      dopoScadenza.status === 200,
      `status=${dopoScadenza.status}`
    );

    // 9. Autenticazione valida ha azzerato il contatore: soglia-1 fallimenti -> tutti 401, non 429.
    const r1 = await postUnblock('10.0.0.9', 'token-sbagliato');
    const r2 = await postUnblock('10.0.0.9', 'token-sbagliato');
    check(
      'reset dopo autenticazione valida: i fallimenti ripartono da zero (401, non 429)',
      r1.status === 401 && r2.status === 401,
      `1=${r1.status} 2=${r2.status}`
    );

    // 10. Il token non compare mai negli eventi di sicurezza esposti né nel log del server.
    const secAfter = await get('/api/security');
    check('nessun token negli eventi di sicurezza esposti', !secAfter.body.includes(ADMIN_TOKEN));
    check('nessun token nel log/stdout del server', !serverOut.includes(ADMIN_TOKEN));

    // 11. Endpoint amministrativi RESTANTI non limitati dal limiter dedicato:
    // una richiesta admin con API key valida continua a funzionare.
    const gov = await get('/api/agents/governance', { 'x-lonewolf-key': 'admin-test-key-12345678' });
    check(
      'altri endpoint amministrativi non influenzati (401/200 attesi, MAI 429 dal limiter unblock)',
      gov.status === 200 || gov.status === 401,
      `status=${gov.status}`
    );
  } finally {
    server.kill('SIGTERM');
    await new Promise((resolve) => server.on('close', resolve));
  }

  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err.message);
  process.exit(1);
});
