// TEST SHUTDOWN VIA STDIN (Fase 3.6) — compatibile Ubuntu e Windows.
//
// Copertura:
//  A. AGENT_STDIN=1:
//     - riga sconosciuta ignorata: il server resta online;
//     - LONEWOLF_SHUTDOWN -> arresto controllato con exit code 0;
//     - doppia riga LONEWOLF_SHUTDOWN -> uscita comunque pulita (idempotente);
//     - lock istanza rilasciato: un secondo server riparte sullo stesso DATA_DIR;
//     - HTTP NON puo' provocare lo shutdown (POST /api/shutdown -> 404).
//  B. SENZA AGENT_STDIN (default):
//     - LONEWOLF_SHUTDOWN su stdin e' IGNORATO: il server resta online;
//     - chiusura della pipe -> il server resta online (nessun arresto implicito).
//
// Nessuna asserzione su segnali (SIGINT/SIGTERM non affidabili su Windows).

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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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
        res.on('end', () => resolve({ status: res.statusCode, body: data }));
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function dataDirUnico(nome) {
  const dir = path.join(os.tmpdir(), `lw36-${nome}-${process.pid}-${Date.now()}`);
  fs.rmSync(dir, { recursive: true, force: true });
  return dir;
}

function avvia({ port, dataDir, agentStdin }) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      ...(agentStdin ? { AGENT_STDIN: '1' } : {})
    },
    stdio: ['pipe', 'ignore', 'pipe']
  });
  child.stderr.on('data', () => {});
  return child;
}

async function attendiOnline(port) {
  for (let i = 0; i < 100; i += 1) {
    try {
      const res = await request(port, 'GET', '/api/status');
      if (res.status === 200) return true;
    } catch (err) {
      /* non pronto */
    }
    await sleep(100);
  }
  return false;
}

async function attendiUscita(child, ms) {
  const inizio = Date.now();
  while (child.exitCode === null && Date.now() - inizio < ms) {
    await sleep(100);
  }
  return child.exitCode;
}

async function parteA() {
  const PORTA = 43181;
  console.log('--- A: AGENT_STDIN=1 ---');
  const dir = dataDirUnico('stdin-a');
  const child = avvia({ port: PORTA, dataDir: dir, agentStdin: true });
  check('A0 server online', await attendiOnline(PORTA));

  // Riga sconosciuta: nessun effetto
  child.stdin.write('comando-sconosciuto\n');
  await sleep(300);
  let ancora = await request(PORTA, 'GET', '/api/status')
    .then((r) => r.status === 200)
    .catch(() => false);
  check('A1 riga stdin sconosciuta ignorata (server online)', ancora === true);

  // HTTP non puo' provocare shutdown
  const httpShutdown = await request(PORTA, 'POST', '/api/shutdown', { body: {} }).catch((err) => ({
    status: 0,
    body: String(err)
  }));
  check('A2 POST /api/shutdown -> 404 (nessun endpoint di rete)', httpShutdown.status === 404);
  ancora = await request(PORTA, 'GET', '/api/status')
    .then((r) => r.status === 200)
    .catch(() => false);
  check('A3 server ancora online dopo tentativo HTTP', ancora === true);

  // LONEWOLF_SHUTDOWN doppio (idempotenza) -> exit 0 pulito
  child.stdin.write('LONEWOLF_SHUTDOWN\n');
  child.stdin.write('LONEWOLF_SHUTDOWN\n');
  const exitCode = await attendiUscita(child, 15000);
  check('A4 LONEWOLF_SHUTDOWN -> exit code 0 (arresto controllato)', exitCode === 0, `exit=${exitCode}`);

  // Lock rilasciato: un secondo server riparte sullo stesso DATA_DIR
  const child2 = avvia({ port: PORTA, dataDir: dir, agentStdin: true });
  const ripartito = await attendiOnline(PORTA);
  check('A5 lock istanza rilasciato: secondo server sullo stesso DATA_DIR', ripartito === true);
  child2.stdin.write('LONEWOLF_SHUTDOWN\n');
  const exit2 = await attendiUscita(child2, 15000);
  check('A6 secondo server arrestato anch esso con exit 0', exit2 === 0);
}

async function parteB() {
  const PORTA = 43182;
  console.log('\n--- B: DEFAULT (AGENT_STDIN non impostato) ---');
  const child = avvia({ port: PORTA, dataDir: dataDirUnico('stdin-b'), agentStdin: false });
  check('B0 server online', await attendiOnline(PORTA));

  child.stdin.write('LONEWOLF_SHUTDOWN\n');
  await sleep(1000);
  let vivo = child.exitCode === null;
  let online = await request(PORTA, 'GET', '/api/status')
    .then((r) => r.status === 200)
    .catch(() => false);
  check('B1 senza opt-in: LONEWOLF_SHUTDOWN ignorato (server vivo e online)', vivo === true && online === true);

  // Chiusura pipe: NESSUN arresto implicito
  child.stdin.end();
  await sleep(1000);
  vivo = child.exitCode === null;
  online = await request(PORTA, 'GET', '/api/status')
    .then((r) => r.status === 200)
    .catch(() => false);
  check('B2 pipe chiusa: il server resta attivo', vivo === true && online === true);

  child.kill('SIGKILL');
  await attendiUscita(child, 5000);
}

(async () => {
  try {
    await parteA();
    await parteB();
  } catch (err) {
    check('X0 suite completata senza errori', false, err.message);
  }
  console.log(`\nRISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
