// TEST LOG DI PROCESSO (Fase 3.4): ring buffer stdout/stderr con redazione.
//
// Copertura:
//  A. MODULO (processo corrente):
//     - install() avvolge console.log/info/warn/error e conserva i livelli;
//     - argomenti non stringa formattati (util.format);
//     - ring buffer: oltre la capacita' scarta in FIFO con contatore;
//     - troncatura righe oltre maxLineLength;
//     - REDAZIONE: ADMIN_TOKEN, sk-, ghp_, AKIA, JWT, chiave privata PEM,
//       password/secret/token=valore, cookie di sessione, id sessione
//       mascherato, header x-lonewolf-*;
//     - leggi(): paginazione since/limit, cap su limit;
//     - ripristinaConsole(): console originale restaurata.
//  B. HTTP E2E (server reale):
//     - /api/logs senza autenticazione -> 401;
//     - /api/logs con chiave viewer -> 200 (RBAC: viewer sufficiente);
//     - /api/logs con sessione web admin (cookie, senza header) -> 200;
//     - le voci contengono il banner di avvio e NON contengono ADMIN_TOKEN;
//     - paginazione since/limit end-to-end;
//     - /api/logs distinto da /api/events (SSE).
//
// Nessuna asserzione di segnale: compatibile Ubuntu e Windows.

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

const { spawn } = require('child_process');
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');

process.env.ADMIN_TOKEN = 'lw-admin-DIAGNOSTICO-TEST';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ================= PARTE A: MODULO =================

const config = require('../src/config');
const processLog = require('../src/logs/processLog');

console.log('--- A: MODULO LOG DI PROCESSO ---');

processLog.install();
const TOKEN_DIAG = 'lw-admin-DIAGNOSTICO-TEST';

console.log('riga informativa di prova', { chiave: 'valore' });
console.info('riga info di prova');
console.warn('riga warn di prova');
console.error('riga error di prova');

const primaLettura = processLog.leggi({});
check('A1 install(): voci registrate da console.*', primaLettura.entries.length >= 4);
check(
  'A2 livelli conservati (info, warn, error)',
  primaLettura.entries.some((e) => e.level === 'info') &&
    primaLettura.entries.some((e) => e.level === 'warn') &&
    primaLettura.entries.some((e) => e.level === 'error')
);
check(
  'A3 argomenti oggetto formattati (util.format)',
  primaLettura.entries.some((e) => e.message.includes("{ chiave: 'valore' }"))
);
check(
  'A4 voci con id crescente e timestamp ISO',
  primaLettura.entries.every((e) => e.id > 0 && !Number.isNaN(Date.parse(e.ts)))
);
check('A5 output originale preservato (console non sostituito in modo distruttivo)', typeof console.log === 'function');

// Redazione ADMIN_TOKEN
console.log(`avvio con token ${TOKEN_DIAG} inline`);
const dopoToken = processLog.leggi({});
check('A6 ADMIN_TOKEN MAI presente nel buffer', !dopoToken.entries.some((e) => e.message.includes(TOKEN_DIAG)));
check(
  'A7 ADMIN_TOKEN redatto',
  dopoToken.entries.some((e) => e.message.includes('[REDACTED:admin-token]'))
);

// Redazione pattern noti
processLog.reset();
console.log('chiave provider: sk-abc123def456ghi789');
console.log('token github: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ12');
console.log('access key: AKIAIOSFODNN7EXAMPLE');
console.log('sessione JWT: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c');
console.log('-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----');
console.log('password=topsecret123');
console.log('sessione mascherata sess-0123abcd4567 consultata');
console.log('cookie: lw_session=abc123def456ghi789; Path=/');
const dopoPattern = processLog.leggi({});
const messaggi = dopoPattern.entries.map((e) => e.message).join('\n');
check('A8 sk- redatto', !messaggi.includes('sk-abc123def456') && messaggi.includes('[REDACTED:sk]'));
check('A9 ghp_ redatto', !messaggi.includes('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ12') && messaggi.includes('[REDACTED:ghp]'));
check('A10 AKIA redatto', !messaggi.includes('AKIAIOSFODNN7EXAMPLE') && messaggi.includes('[REDACTED:aws]'));
check('A11 JWT redatto', !messaggi.includes('eyJhbGciOiJIUzI1NiJ9') && messaggi.includes('[REDACTED:jwt]'));
check(
  'A12 chiave privata PEM redatta (blocco completo)',
  !messaggi.includes('MIIEpAIBAAKCAQEA1234') && messaggi.includes('[REDACTED:private-key]')
);
check('A13 password= redatta', !messaggi.includes('topsecret123') && messaggi.includes('password=[REDACTED]'));
check(
  'A14 id sessione mascherato MAI nei log',
  !messaggi.includes('sess-0123abcd4567') && messaggi.includes('sess-[REDACTED]')
);
check(
  'A15 cookie di sessione redatto (valore del token)',
  !messaggi.includes('lw_session=abc123def456ghi789') && messaggi.includes('lw_session=[REDACTED]')
);

// x-lonewolf-key inline
processLog.reset();
console.log('richiesta con x-lonewolf-key: chiave-segreta-987654 in header');
const dopoHeader = processLog.leggi({});
check(
  'A16 header x-lonewolf-key redatto',
  !dopoHeader.entries.some((e) => e.message.includes('chiave-segreta-987654')) &&
    dopoHeader.entries.some((e) => e.message.includes('x-lonewolf-key: [REDACTED]'))
);

// Ring buffer: oltre capacita' scarta in FIFO
processLog.reset();
const capacitaOriginale = config.logs.bufferMax;
config.logs.bufferMax = 5;
for (let i = 0; i < 8; i += 1) console.log(`voce ${i}`);
const dopoWrap = processLog.leggi({});
config.logs.bufferMax = capacitaOriginale;
check('A17 ring buffer: dimensione mai oltre la capacita', dopoWrap.entries.length === 5);
check('A18 ring buffer: FIFO (prime voci scartate)', dopoWrap.entries[0].message.includes('voce 3'));
check('A19 contatore voci scartate aggiornato', dopoWrap.dropped === 3);
check('A20 totale registrato = capacita + scartate', dopoWrap.total === 8);

// Troncatura
processLog.reset();
config.logs.maxLineLength = 50;
console.log('x'.repeat(200));
config.logs.maxLineLength = capacitaOriginale > 0 ? 2000 : 2000;
const dopoTronca = processLog.leggi({});
check(
  'A21 riga oltre maxLineLength troncata',
  dopoTronca.entries.length === 1 && dopoTronca.entries[0].message.includes('...[troncata 200 caratteri]')
);

// Paginazione (le letture AVANTI a qualunque console.log dei check: le righe
// dei check stessi vengono registrate nel buffer condiviso)
processLog.reset();
for (let i = 0; i < 10; i += 1) console.log(`pag ${i}`);
const paginata = processLog.leggi({ limit: 3 });
const daSince = processLog.leggi({ since: paginata.lastId });
check('A22 leggi(limit=3): 3 voci', paginata.entries.length === 3);
check(
  'A23 leggi(since=lastId): solo voci successive',
  daSince.entries.length === 7 && daSince.entries.every((e) => e.id > paginata.lastId)
);
const capLimit = processLog.leggi({ limit: 999999 });
check('A24 leggi(limit enorme): limitata a maxLimit', capLimit.entries.length <= config.logs.maxLimit);

// Snapshot e ripristino console
const snap = processLog.snapshot();
check('A25 snapshot senza segreti', !JSON.stringify(snap).includes(TOKEN_DIAG));
processLog.ripristinaConsole();
const primaRipristino = processLog.snapshot();
console.log('dopo ripristino: non deve essere registrata');
const dopoRipristino = processLog.leggi({ since: primaRipristino.total });
check('A26 ripristinaConsole(): console originale (nessuna nuova registrazione)', dopoRipristino.entries.length === 0);
check('A27 installed=false dopo ripristino', processLog.snapshot().installed === false);

// ================= PARTE B: HTTP E2E =================

function request(port, method, reqPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : JSON.stringify(body);
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        method,
        path: reqPath,
        headers: {
          ...(payload !== null
            ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
            : {}),
          ...headers
        }
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () =>
          resolve({ status: res.statusCode, body: data, setCookie: res.headers['set-cookie'] || [] })
        );
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function dataDirUnico(nome) {
  const dir = path.join(os.tmpdir(), `lw34-${nome}-${process.pid}-${Date.now()}`);
  fs.rmSync(dir, { recursive: true, force: true });
  return dir;
}

async function avviaServer({ port, dataDir, envExtra = {} }) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      LONEWOLF_API_KEYS: JSON.stringify({ 'viewer-key-123456': 'viewer' }),
      ...envExtra
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  child.stderr.on('data', () => {});
  for (let i = 0; i < 100; i += 1) {
    try {
      const res = await request(port, 'GET', '/api/status');
      if (res.status === 200) return child;
    } catch (err) {
      /* non pronto */
    }
    await sleep(100);
  }
  throw new Error(`server non pronto sulla porta ${port}`);
}

function fermaServer(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.on('exit', resolve);
    child.kill('SIGKILL');
    setTimeout(resolve, 2000).unref();
  });
}

async function parteB() {
  const PORTA = 43161;
  console.log('\n--- B: HTTP E2E — GET /api/logs ---');
  const child = await avviaServer({
    port: PORTA,
    dataDir: dataDirUnico('logs-e2e')
  });

  try {
    const anonima = await request(PORTA, 'GET', '/api/logs');
    check('B1 /api/logs senza autenticazione -> 401', anonima.status === 401);

    const viewer = await request(PORTA, 'GET', '/api/logs', { headers: { 'x-lonewolf-key': 'viewer-key-123456' } });
    check('B2 /api/logs con chiave viewer -> 200 (RBAC)', viewer.status === 200);
    const prima = JSON.parse(viewer.body);
    check('B3 voci presenti dopo lavvio', prima.entries.length > 0);
    check(
      'B4 voci contengono il banner di avvio',
      prima.entries.some((e) => e.message.includes('LONEWOLF SERVER'))
    );
    check('B5 ADMIN_TOKEN MAI presente in alcuna voce', !viewer.body.includes('lw-admin-TEST'));
    check('B6 risposta con lastId/dropped/capacity (metadati)', Number.isFinite(prima.lastId) && prima.capacity >= 100);

    const paginata = await request(PORTA, 'GET', '/api/logs?limit=3', {
      headers: { 'x-lonewolf-key': 'viewer-key-123456' }
    });
    const paginataJson = JSON.parse(paginata.body);
    check('B7 paginazione limit=3 -> 3 voci', paginataJson.entries.length === 3);

    const successive = await request(PORTA, 'GET', `/api/logs?since=${paginataJson.lastId}`, {
      headers: { 'x-lonewolf-key': 'viewer-key-123456' }
    });
    const successiveJson = JSON.parse(successive.body);
    check(
      'B8 paginazione since=lastId -> solo voci successive',
      successiveJson.entries.length > 0 && successiveJson.entries.every((e) => e.id > paginataJson.lastId)
    );

    const cap = await request(PORTA, 'GET', '/api/logs?limit=999999', {
      headers: { 'x-lonewolf-key': 'viewer-key-123456' }
    });
    const capJson = JSON.parse(cap.body);
    check('B9 limit oltre il cap -> limitato a maxLimit', capJson.entries.length <= 500);

    // Sessione web: login con chiave -> GET /api/logs via cookie (GET esente CSRF).
    const login = await request(PORTA, 'POST', '/api/auth/login', {
      headers: { Origin: `http://127.0.0.1:${PORTA}` },
      body: { key: 'viewer-key-123456' }
    });
    check('B10 login viewer -> 200 con cookie sessione', login.status === 200 && login.setCookie.length > 0);
    const cookieSessione = login.setCookie.map((c) => c.split(';')[0]).join('; ');
    const viaSessione = await request(PORTA, 'GET', '/api/logs', { headers: { Cookie: cookieSessione } });
    check('B11 /api/logs via sessione web (cookie) -> 200', viaSessione.status === 200);
    check(
      'B12 id di sessione non compare nelle voci di log',
      !JSON.parse(viaSessione.body).entries.some((e) => /sess-[0-9a-f]{12}/.test(e.message))
    );

    // Distinzione da SSE: gli eventi restano su /api/events (flusso infinito:
    // si legge solo lo status e poi si abortisce, senza attendere l'end).
    try {
      const ac = new AbortController();
      const eventi = await fetch(`http://127.0.0.1:${PORTA}/api/events`, {
        signal: ac.signal,
        headers: { 'x-lonewolf-key': 'viewer-key-123456' }
      });
      check('B13 /api/events (SSE) indipendente e operativo', eventi.status === 200);
      ac.abort();
    } catch (err) {
      check('B13 /api/events (SSE) indipendente e operativo', false, err.message);
    }
  } finally {
    await fermaServer(child);
  }
}

// ================= ESECUZIONE =================

(async () => {
  try {
    await parteB();
  } catch (err) {
    check('B0 suite E2E completata senza errori', false, err.message);
  }
  console.log(`\nRISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
