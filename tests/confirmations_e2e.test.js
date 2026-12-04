// TEST E2E CONFERME TOOLPLUS (Fase 14): macchina a stati pending -> approved
// -> consumed, con rami rejected/expired, su server dedicato via HTTP.
//
// Scenari:
//   A - flusso valido: operator richiede -> admin approva -> operator esegue una volta sola
//   B - tentativo di auto-approvazione da parte dell'operator (bloccato)
//   C - doppia esecuzione con la stessa autorizzazione (la seconda rifiutata)
//   D - parametri modificati dopo l'approvazione (esecuzione rifiutata)
//   E - richiesta approvata ma scaduta (esecuzione rifiutata)
//   F - concorrenza: due esecuzioni simultanee, una sola autorizzazione consumata
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const PORT = 3950 + (process.pid % 400);
const BASE = `http://127.0.0.1:${PORT}/api/tools`;
const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-confirm-e2e-'));

// Chiavi di test (solo ambiente locale effimero, mai in produzione).
const OPERATOR_KEY = 'lw-e2e-operator-key-0123456789abcdef';
const VIEWER_KEY = 'lw-e2e-viewer-key-0123456789abcdef';
const ADMIN_TOKEN = 'lw-admin-TEST';

const OP_HEADERS = { 'Content-Type': 'application/json', 'x-lonewolf-key': OPERATOR_KEY };
const VIEWER_HEADERS = { 'Content-Type': 'application/json', 'x-lonewolf-key': VIEWER_KEY };
const ADMIN_HEADERS = { 'Content-Type': 'application/json', 'x-lonewolf-admin': ADMIN_TOKEN };

let pass = 0;
let fail = 0;
function check(name, ok, extra = '') {
  if (ok) {
    pass += 1;
    console.log(`  PASS  ${name}${extra ? ' (' + extra + ')' : ''}`);
  } else {
    fail += 1;
    console.log(`  FAIL  ${name}${extra ? ' (' + extra + ')' : ''}`);
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function serverEnv(dataDir, extra = {}) {
  return {
    ...process.env,
    PORT: String(PORT),
    HOST: '127.0.0.1',
    ADMIN_TOKEN,
    DATA_DIR: dataDir,
    SUSPICIOUS_THRESHOLD: '50',
    // Chiavi separate per operator e viewer: il richiedente è identificato in
    // modo deterministico dall'hash della chiave (id "key-<hash12>").
    LONEWOLF_API_KEYS: JSON.stringify({ [OPERATOR_KEY]: 'operator', [VIEWER_KEY]: 'viewer' }),
    ...extra
  };
}

function startServer(dataDir, extra = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: serverEnv(dataDir, extra),
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (d) => {
      output += d.toString();
    });
    child.stderr.on('data', (d) => {
      output += d.toString();
    });
    child.exitedWith = undefined;
    child.on('exit', (code) => {
      child.exitedWith = code;
    });
    const started = Date.now();
    const retry = () => {
      // Fase 18.2: finestra di avvio 60s. Su runner CI freddi l'avvio del
      // server puo' superare i 15s originali (banner ONLINE stampato esattamente
      // alla scadenza nel run 47069101376): il test falliva per timing di
      // infrastruttura, non per difetto del server.
      if (Date.now() - started > 60000) {
        return reject(new Error(`server non raggiungibile\n${output}`));
      }
      setTimeout(poll, 200);
    };
    const poll = () => {
      if (child.exitedWith !== undefined) {
        return reject(new Error(`il server è terminato in anticipo (code=${child.exitedWith})\n${output}`));
      }
      fetch(`http://127.0.0.1:${PORT}/api/status`)
        .then((res) => {
          if (res) return resolve({ child, output: () => output });
          retry();
        })
        .catch(() => {
          // Il server non risponde ancora: si riprova al prossimo tick.
          retry();
        });
    };
    poll();
  });
}

function stopServer(child, signal = 'SIGTERM') {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => child.kill('SIGKILL'), 15000);
    child.on('exit', (code) => {
      clearTimeout(timeout);
      resolve(code);
    });
    child.kill(signal);
  });
}

async function post(url, headers, body) {
  const res = await fetch(url, {
    method: 'POST',
    headers,
    body: JSON.stringify(body || {})
  });
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    // Risposta non JSON: si mantiene data null e si verifica solo lo status.
    data = null;
  }
  return { status: res.status, data };
}

async function get(url, headers) {
  const res = await fetch(url, { headers });
  return { status: res.status, data: await res.json() };
}

// Passi riutilizzabili dei vari scenari.
async function requestConfirmation(args) {
  const res = await post(`${BASE}/maintenance.message/execute`, OP_HEADERS, { args });
  return res;
}

async function adminApprove(id) {
  return post(`${BASE}/confirmations/${id}/confirm`, ADMIN_HEADERS, {});
}

async function operatorExecute(args, confirmationId) {
  const body = { args };
  if (confirmationId) body.confirmationId = confirmationId;
  return post(`${BASE}/maintenance.message/execute`, OP_HEADERS, body);
}

async function scenarioA() {
  console.log('--- SCENARIO A: FLUSSO VALIDO ---');
  const first = await requestConfirmation({ message: 'manutenzione programmata' });
  check(
    'A1 richiesta senza confirmationId -> 409 requiresConfirmation',
    first.status === 409 && first.data.requiresConfirmation === true,
    `status=${first.status}`
  );
  const id = first.data.confirmationId;
  check('A2 confirmationId non prevedibile restituito', typeof id === 'string' && id.length >= 32);

  const confirmByOperator = await post(`${BASE}/confirmations/${id}/confirm`, OP_HEADERS, {});
  check('A2b operator NON può approvare (route admin)', confirmByOperator.status === 403);

  const approval = await adminApprove(id);
  check(
    'A3 admin approva -> 200 con stato approved (non consumata)',
    approval.status === 200 && approval.data.state === 'approved' && approval.data.executed === undefined,
    `status=${approval.status}`
  );

  const exec = await operatorExecute({ message: 'manutenzione programmata' }, id);
  check(
    'A4 operator esegue con autorizzazione approvata -> 200',
    exec.status === 200 && exec.data.ok === true,
    `status=${exec.status}`
  );

  const second = await operatorExecute({ message: 'manutenzione programmata' }, id);
  check('A5 seconda esecuzione con lo stesso id -> 403', second.status === 403, `status=${second.status}`);

  const list = await get(`${BASE}/confirmations`, ADMIN_HEADERS);
  check(
    'A6 la richiesta consumata non è più tra le richieste attive',
    list.status === 200 && !list.data.pending.some((c) => c.id === id)
  );
  return id;
}

async function scenarioB() {
  console.log('--- SCENARIO B: AUTO-APPROVAZIONE BLOCCATA ---');
  const req = await requestConfirmation({ message: 'tentativo auto-approvazione' });
  const id = req.data.confirmationId;
  const byOperator = await post(`${BASE}/confirmations/${id}/confirm`, OP_HEADERS, {});
  check("B1 operator tenta l'approvazione -> 403", byOperator.status === 403, `status=${byOperator.status}`);

  const list = await get(`${BASE}/confirmations`, ADMIN_HEADERS);
  const stillPending = list.data.pending.some((c) => c.id === id && c.state === 'pending');
  check('B2 la richiesta resta pending dopo il tentativo', stillPending === true);

  const later = await adminApprove(id);
  check("B3 l'admin può approvare successivamente", later.status === 200 && later.data.state === 'approved');

  const byViewer = await post(`${BASE}/confirmations/${id}/confirm`, VIEWER_HEADERS, {});
  check('B4 viewer non può approvare -> 403', byViewer.status === 403);
  // Il rifiuto esplicito dell'admin è ammesso solo su una richiesta PENDING
  // (pending -> rejected): su una richiesta approved il rifiuto deve fallire.
  const rejApproved = await post(`${BASE}/confirmations/${id}/reject`, ADMIN_HEADERS, {});
  check('B5 rifiuto di una richiesta approved rifiutato', rejApproved.status === 400);
  const rejReq = await requestConfirmation({ message: 'rifiuto esplicito' });
  const rejId = rejReq.data.confirmationId;
  const rej = await post(`${BASE}/confirmations/${rejId}/reject`, ADMIN_HEADERS, {});
  check('B6 admin rifiuta richiesta pending -> stato rejected', rej.status === 200 && rej.data.state === 'rejected');
  const rejExec = await operatorExecute({ message: 'rifiuto esplicito' }, rejId);
  check('B7 esecuzione con autorizzazione rifiutata -> 403', rejExec.status === 403);
}

async function scenarioC() {
  console.log('--- SCENARIO C: DOPPIA ESECUZIONE ---');
  const req = await requestConfirmation({ message: 'doppia esecuzione' });
  const id = req.data.confirmationId;
  check('C1 approvazione riuscita', (await adminApprove(id)).status === 200);
  const one = await operatorExecute({ message: 'doppia esecuzione' }, id);
  check('C2 primo consumo riuscito -> 200', one.status === 200);
  const two = await operatorExecute({ message: 'doppia esecuzione' }, id);
  check(
    'C3 secondo consumo rifiutato -> 403',
    two.status === 403,
    `status=${two.status} err=${two.data && two.data.error}`
  );
}

async function scenarioD() {
  console.log('--- SCENARIO D: PARAMETRI MODIFICATI ---');
  const req = await requestConfirmation({ message: 'parametri originali' });
  const id = req.data.confirmationId;
  check('D1 approvazione riuscita', (await adminApprove(id)).status === 200);
  const tampered = await operatorExecute({ message: 'parametri MODIFICATI' }, id);
  check(
    'D2 esecuzione con parametri diversi -> 403',
    tampered.status === 403 && /parametri/.test(String(tampered.data && tampered.data.error)),
    `status=${tampered.status} err=${tampered.data && tampered.data.error}`
  );
  // I parametri originali restano utilizzabili: il consumo non è ancora avvenuto.
  const genuine = await operatorExecute({ message: 'parametri originali' }, id);
  check('D3 i parametri originali approvati restano eseguibili', genuine.status === 200);
}

async function scenarioE(dataDir) {
  console.log('--- SCENARIO E: RICHIESTA SCADUTA (server dedicato, TTL breve) ---');
  const server = await startServer(dataDir, { TOOL_CONFIRM_TTL_MS: '400' });
  try {
    const req = await requestConfirmation({ message: 'scadenza' });
    const id = req.data.confirmationId;
    const approval = await adminApprove(id);
    check('E1 approvazione entro il TTL riuscita', approval.status === 200 && approval.data.state === 'approved');
    await sleep(900); // oltre il TTL di 400ms
    const late = await operatorExecute({ message: 'scadenza' }, id);
    check(
      'E2 esecuzione dopo la scadenza -> 403 (approved -> expired)',
      late.status === 403 && /scaduta/.test(String(late.data && late.data.error)),
      `status=${late.status} err=${late.data && late.data.error}`
    );
    const list = await get(`${BASE}/confirmations`, ADMIN_HEADERS);
    check('E3 la richiesta scaduta non è più tra le richieste attive', !list.data.pending.some((c) => c.id === id));
  } finally {
    await stopServer(server.child);
  }
}

async function scenarioF() {
  console.log('--- SCENARIO F: CONCORRENZA ---');
  const req = await requestConfirmation({ message: 'concorrenza' });
  const id = req.data.confirmationId;
  check('F1 approvazione riuscita', (await adminApprove(id)).status === 200);
  const [r1, r2] = await Promise.all([
    operatorExecute({ message: 'concorrenza' }, id),
    operatorExecute({ message: 'concorrenza' }, id)
  ]);
  const statuses = [r1.status, r2.status].sort();
  check(
    'F2 due esecuzioni simultanee: esattamente una 200 e una 403',
    statuses[0] === 200 && statuses[1] === 403,
    `statuses=${statuses.join(',')}`
  );
  const third = await operatorExecute({ message: 'concorrenza' }, id);
  check('F3 nessuna esecuzione successiva possibile -> 403', third.status === 403);
}

async function main() {
  const dataDir = path.join(TMP_ROOT, 'state');
  fs.mkdirSync(dataDir, { recursive: true });
  const server = await startServer(dataDir);
  try {
    await scenarioA();
    await scenarioB();
    await scenarioC();
    await scenarioD();
    await scenarioF();
  } finally {
    await stopServer(server.child);
  }
  // Scenario E usa un server dedicato con TTL breve.
  await scenarioE(path.join(TMP_ROOT, 'ttl'));

  console.log('');
  console.log(`RISULTATO: ${pass} PASS, ${fail} FAIL`);
  const code = fail > 0 ? 1 : 0;
  try {
    fs.rmSync(TMP_ROOT, { recursive: true, force: true });
  } catch (err) {
    // Pulizia best-effort della directory temporanea.
  }
  process.exit(code);
}

main().catch((err) => {
  console.error('ERRORE TEST E2E:', err);
  process.exit(1);
});
