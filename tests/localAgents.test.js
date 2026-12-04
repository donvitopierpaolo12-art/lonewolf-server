// TEST AGENTI LOCALI — LATO SERVER (Fase 3.5).
//
// Copertura:
//  A. ALLOWLIST (modulo):
//     - allowlist chiusa: operazione inesistente rifiutata;
//     - schema: campi extra rifiutati, tipi errati rifiutati, limiti rispettati;
//     - operazioni critiche contrassegnate (server.stop, server.restart,
//       backup.restore).
//  B. REGISTRY (modulo):
//     - pairing: chiave Ed25519 richiesta, PEM non valido rifiutato;
//     - richiesta pending: NESSUN accesso prima dell'approvazione admin;
//     - approvazione SENZA admin rifiutata (fail-closed);
//     - approvazione admin -> agentId, registro operativo;
//     - kill switch: nessun agente operativo finche' attivo;
//     - revoca: agente revocato non piu' operativo;
//     - persistenza: collect() senza segreti, restore() preserva revoca e
//       kill switch, le richieste pending NON sopravvivono al riavvio.
//  C. CODA (modulo):
//     - creazione comando, consegna poll, transizione running, esito;
//     - stati terminali IMMUTABILI (executed non puo' cambiare);
//     - TTL 5 minuti: comando non consegnato -> expired (terminale);
//     - annullamento admin: pending -> cancelled.
//  D. PROTOCOLLO ED E2E HTTP (server reale, porta 43171):
//     - pair request anonima -> pending;
//     - approvazione senza credenziali -> 401;
//     - approvazione admin -> agentId;
//     - poll SENZA firma -> 401;
//     - poll con firma VALIDA -> comandi pending consegnati;
//     - replay della STESSA richiesta firmata -> 401 (nonce);
//     - firma con corpo modificato -> 401;
//     - firma fuori finestra timestamp -> 401;
//     - esito firmato -> executed; secondo esito -> rifiutato (terminale);
//     - comando per agente revocato -> rifiutato;
//     - comando con operazione fuori allowlist -> 400;
//     - comando critico senza confirm -> 409 requiresConfirmation;
//     - kill switch attivo -> poll 403 e creazione comando rifiutata.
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

const crypto = require('crypto');
const { spawn } = require('child_process');
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ================= PARTE A: ALLOWLIST =================

const allowlist = require('../src/localAgents/allowlist');

console.log('--- A: ALLOWLIST ---');

check('A1 operazione inesistente -> rifiutata', allowlist.esiste('shell.exec') === false);
check(
  'A2 validaArgomenti: operazione sconosciuta -> rifiuto',
  allowlist.validaArgomenti('shell.exec', {}).ok === false
);
check(
  'A3 campo extra rifiutato',
  allowlist.validaArgomenti('server.stop', { graceful: true, cmd: 'rm -rf /' }).ok === false
);
check('A4 tipo errato rifiutato', allowlist.validaArgomenti('logs.read', { limit: 'tante' }).ok === false);
check('A5 argomento richiesto mancante rifiutato', allowlist.validaArgomenti('backup.restore', {}).ok === false);
check(
  'A6 argomenti validi accettati',
  allowlist.validaArgomenti('backup.restore', { backupId: 'bk-123', confirm: true }).ok === true
);
check('A7 argomenti vuoti accettati per schema vuoto', allowlist.validaArgomenti('server.status', {}).ok === true);
check(
  'A8 limite numerico rispettato (limit oltre maxVal)',
  allowlist.validaArgomenti('logs.read', { limit: 99999 }).ok === false
);
check('A9 server.stop e critica', allowlist.isCritica('server.stop') === true);
check('A10 server.restart e critica', allowlist.isCritica('server.restart') === true);
check('A11 backup.restore e critica', allowlist.isCritica('backup.restore') === true);
check('A12 server.status non e critica', allowlist.isCritica('server.status') === false);

// ================= PARTE B: REGISTRY =================

const registry = require('../src/localAgents/registry');
const queue = require('../src/localAgents/queue');
const protocol = require('../src/localAgents/protocol');

console.log('--- B: REGISTRY ---');

const coppiaAgente = crypto.generateKeyPairSync('ed25519');
const pemAgente = coppiaAgente.publicKey.export({ type: 'spki', format: 'pem' }).trim();

check(
  'B1 pairing: PEM non valido -> rifiuto',
  registry.richiediPairing({ publicKeyPem: 'non-una-chiave', ip: '127.0.0.1' }).ok === false
);
const pemRsa = crypto
  .generateKeyPairSync('rsa', { modulusLength: 2048 })
  .publicKey.export({ type: 'spki', format: 'pem' })
  .trim();
check(
  'B2 pairing: chiave non Ed25519 -> rifiuto',
  registry.richiediPairing({ publicKeyPem: pemRsa, ip: '127.0.0.1' }).ok === false
);

const richiesta = registry.richiediPairing({ publicKeyPem: pemAgente, nome: 'agente-test', ip: '127.0.0.1' });
check('B3 richiesta di pairing creata (pending)', richiesta.ok === true && typeof richiesta.requestId === 'string');

const senzaApprovazione = registry.operativo('agt-inesistente');
check('B4 agente non approvato: NESSUN accesso (fail-closed)', senzaApprovazione.ok === false);

const approvaIllegittima = registry.approva(richiesta.requestId, { role: 'viewer', id: 'viewer-key' });
check('B5 approvazione senza admin -> rifiutata', approvaIllegittima.ok === false);

const approva = registry.approva(richiesta.requestId, { role: 'admin', id: 'admin-test' });
check('B6 approvazione admin -> agentId assegnato', approva.ok === true && /^agt-[0-9a-f]{16}$/.test(approva.agentId));
const AGENTE_ID = approva.agentId;

const dopoApprovazione = registry.operativo(AGENTE_ID);
check('B7 agente approvato operativo', dopoApprovazione.ok === true);

// Kill switch
const killIllegittimo = registry.setKillSwitch(true, { role: 'viewer', id: 'viewer-key' });
check('B8 kill switch senza admin -> rifiutato', killIllegittimo.ok === false);
registry.setKillSwitch(true, { role: 'admin', id: 'admin-test' });
check('B9 kill switch attivo: nessun agente operativo', registry.operativo(AGENTE_ID).ok === false);
registry.setKillSwitch(false, { role: 'admin', id: 'admin-test' });
check('B10 kill switch disattivato: agente di nuovo operativo', registry.operativo(AGENTE_ID).ok === true);

// Persistenza: la chiave pubblica e' materiale pubblico (conservata per le
// firme), MAI materiale privato. Le viste API non espongono la chiave.
const datiCollect = registry.collect();
check(
  'B11 collect() con chiave pubblica ma SENZA materiale privato',
  JSON.stringify(datiCollect).includes('PUBLIC KEY') &&
    !JSON.stringify(datiCollect).includes('PRIVATE KEY') &&
    !JSON.stringify(registry.elenco()).includes('PUBLIC KEY')
);

registry.reset();
registry.restore(datiCollect);
check('B12 restore(): agente di nuovo presente e operativo', registry.operativo(AGENTE_ID).ok === true);

// Revoca + restore: la revoca sopravvive
registry.revoca(AGENTE_ID, { role: 'admin', id: 'admin-test' });
check('B13 agente revocato non operativo', registry.operativo(AGENTE_ID).ok === false);
const dopoRevoca = { agenti: registry.elenco(), killSwitchAttivo: false };
registry.reset();
registry.restore(dopoRevoca);
check('B14 revoca sopravvive al riavvio (restore)', registry.operativo(AGENTE_ID).ok === false);

// Richieste pending NON sopravvivono al riavvio
registry.richiediPairing({ publicKeyPem: pemAgente, nome: 'altro', ip: '127.0.0.1' });
const primaDiReset = registry.elencoRichieste().length;
registry.reset();
check(
  'B15 richieste pending NON sopravvivono al riavvio',
  primaDiReset === 1 && registry.elencoRichieste().length === 0
);

// ================= PARTE C: CODA =================

console.log('--- C: CODA COMANDI ---');

registry.restore({ agenti: [{ id: 'agt-coda', publicKeyPem: pemAgente, enabled: true }], killSwitchAttivo: false });

const cmd1 = queue.crea({ agentId: 'agt-coda', operazione: 'server.status', args: {}, issuedBy: 'admin-test' });
check('C1 comando creato in stato pending', cmd1.ok === true && cmd1.comando.stato === 'pending');
check('C2 TTL di 5 minuti (vincolo Fase 2.1)', cmd1.comando.ttlMs === queue.TTL_MS && queue.TTL_MS === 300000);

const consegnati = queue.poll('agt-coda');
check('C3 poll -> consegna (pending -> delivered)', consegnati.length === 1 && consegnati[0].stato === 'delivered');

const running = queue.segnaRunning(cmd1.comando.id, 'agt-coda');
check('C4 transizione delivered -> running', running.ok === true && running.comando.stato === 'running');

const esito = queue.registraEsito(cmd1.comando.id, 'agt-coda', { ok: true, detail: 'stato raccolto' });
check('C5 esito positivo -> executed (terminale)', esito.ok === true && esito.comando.stato === 'executed');

const doppioEsito = queue.registraEsito(cmd1.comando.id, 'agt-coda', { ok: false, detail: 'tento mutazione' });
check('C6 stato terminale IMMUTABILE (executed non cambia)', doppioEsito.ok === false);

const cmd2 = queue.crea({ agentId: 'agt-coda', operazione: 'logs.read', args: { limit: 10 }, issuedBy: 'admin-test' });
const annullaIllegittimo = queue.cancella(cmd2.comando.id, { role: 'viewer', id: 'v' });
check('C7 annullamento senza admin -> rifiutato', annullaIllegittimo.ok === false);
const annullato = queue.cancella(cmd2.comando.id, { role: 'admin', id: 'admin-test' });
check(
  'C8 annullamento admin -> cancelled (terminale)',
  annullato.ok === true && annullato.comando.stato === 'cancelled'
);

// TTL scaduto: comando pending -> expired (test accelerato manipolando scadeAlle)
const cmd3 = queue.crea({ agentId: 'agt-coda', operazione: 'diagnostics.snapshot', args: {}, issuedBy: 'admin-test' });
const comando3 = queue.get(cmd3.comando.id);
comando3.scadeAlle = Date.now() - 1;
const pollScaduto = queue.poll('agt-coda');
check('C9 comando scaduto NON consegnato', !pollScaduto.some((c) => c.id === cmd3.comando.id));
check('C10 comando scaduto -> expired (terminale)', queue.get(cmd3.comando.id).stato === 'expired');

queue.reset();
registry.reset();

// ================= PARTE D: HTTP E2E =================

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
  const dir = path.join(os.tmpdir(), `lw35-${nome}-${process.pid}-${Date.now()}`);
  fs.rmSync(dir, { recursive: true, force: true });
  return dir;
}

async function avviaServer({ port, dataDir }) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      LONEWOLF_API_KEYS: JSON.stringify({ 'viewer-key-123456': 'viewer' })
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

function firmaAgente(privKey, agentId, ts, nonce, corpoRaw) {
  const msg = protocol.messaggioDa(agentId, ts, nonce, corpoRaw || '');
  return crypto.sign(null, Buffer.from(msg, 'utf8'), privKey).toString('base64');
}

async function parteD() {
  const PORTA = 43171;
  console.log('\n--- D: HTTP E2E — /api/agent-link ---');
  const child = await avviaServer({ port: PORTA, dataDir: dataDirUnico('agentlink') });

  try {
    const ADMIN = { 'x-lonewolf-admin': 'lw-admin-TEST' };

    const cp = crypto.generateKeyPairSync('ed25519');
    const pemE2E = cp.publicKey.export({ type: 'spki', format: 'pem' }).trim();
    const privE2E = cp.privateKey;

    const pairingAnonimo = await request(PORTA, 'POST', '/api/agent-link/pair-requests', {
      body: { publicKeyPem: pemE2E, nome: 'agente-e2e' }
    });
    check('D1 pair request anonima -> pending con requestId', pairingAnonimo.status === 200);
    const { requestId, impronta } = JSON.parse(pairingAnonimo.body);
    check('D2 impronta immutabile restituita (16 hex)', /^[0-9a-f]{16}$/.test(impronta));

    const listaAnonima = await request(PORTA, 'GET', '/api/agent-link/pair-requests');
    check('D3 elenco richieste senza admin -> 401', listaAnonima.status === 401);

    const approvaAnonimo = await request(PORTA, 'POST', `/api/agent-link/pair-requests/${requestId}/approve`, {
      body: {}
    });
    check('D4 approvazione senza credenziali -> 401 (fail-closed)', approvaAnonimo.status === 401);

    const approvaAdmin = await request(PORTA, 'POST', `/api/agent-link/pair-requests/${requestId}/approve`, {
      headers: ADMIN,
      body: {}
    });
    check('D5 approvazione admin -> agentId', approvaAdmin.status === 200);
    const AGENTE = JSON.parse(approvaAdmin.body).agentId;

    const pollSenzaFirma = await request(PORTA, 'GET', '/api/agent-link/commands/poll');
    check('D6 poll senza firma -> 401', pollSenzaFirma.status === 401);

    // Firma valida: poll
    const ts1 = Date.now();
    const nonce1 = crypto.randomBytes(8).toString('hex');
    const pollOk = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts1),
        'x-agent-nonce': nonce1,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts1, nonce1, '')
      }
    });
    check('D7 poll con firma valida -> 200', pollOk.status === 200);

    // Comando operazione fuori allowlist
    const cmdFuori = await request(PORTA, 'POST', '/api/agent-link/commands', {
      headers: ADMIN,
      body: { agentId: AGENTE, operazione: 'shell.exec', args: { cmd: 'rm -rf /' } }
    });
    check('D8 comando fuori allowlist -> 400', cmdFuori.status === 400);

    // Comando critico senza conferma
    const cmdCritico = await request(PORTA, 'POST', '/api/agent-link/commands', {
      headers: ADMIN,
      body: { agentId: AGENTE, operazione: 'server.stop', args: { graceful: true } }
    });
    check(
      'D9 comando critico senza confirm -> 409 requiresConfirmation',
      cmdCritico.status === 409 && JSON.parse(cmdCritico.body).requiresConfirmation === true
    );

    // Comando critico con conferma
    const cmdOk = await request(PORTA, 'POST', '/api/agent-link/commands', {
      headers: ADMIN,
      body: { agentId: AGENTE, operazione: 'server.status', args: {}, confirm: false }
    });
    check('D10 comando non critico senza confirm -> 200', cmdOk.status === 200);
    const comando = JSON.parse(cmdOk.body).comando;

    // Consegna con firma valida
    const ts2 = Date.now();
    const nonce2 = crypto.randomBytes(8).toString('hex');
    const consegnati = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts2),
        'x-agent-nonce': nonce2,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts2, nonce2, '')
      }
    });
    const consegnatiJson = JSON.parse(consegnati.body);
    check(
      'D11 poll consegna il comando (delivered)',
      consegnatiJson.comandi.some((c) => c.id === comando.id && c.stato === 'delivered')
    );

    // Replay della STESSA richiesta firmata (stesso nonce)
    const replay = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts2),
        'x-agent-nonce': nonce2,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts2, nonce2, '')
      }
    });
    check('D12 replay stesso nonce -> 401', replay.status === 401);

    // Corpo modificato: firma sul corpo "atteso" ma payload diverso
    const ts3 = Date.now();
    const nonce3 = crypto.randomBytes(8).toString('hex');
    const corpoMensogna = JSON.stringify({ ok: true, detail: 'verso buono' });
    const firmaCorretta = firmaAgente(privE2E, AGENTE, ts3, nonce3, corpoMensogna);
    const corpoInviato = JSON.stringify({ ok: true, detail: 'verso manomesso' });
    const manomessa = await request(PORTA, 'POST', `/api/agent-link/commands/${comando.id}/result`, {
      headers: {
        'Content-Type': 'application/json',
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts3),
        'x-agent-nonce': nonce3,
        'x-agent-sign': firmaCorretta
      },
      body: { ok: true, detail: 'verso manomesso' }
    });
    check('D13 firma su corpo modificato -> 401 (il corpo e coperto dalla firma)', manomessa.status === 401);
    check('D14 il corpo inviato era diverso da quello firmato', corpoInviato !== corpoMensogna);

    // Timestamp fuori finestra
    const tsVecchio = Date.now() - 10 * 60 * 1000;
    const nonce4 = crypto.randomBytes(8).toString('hex');
    const fuoriFinestra = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(tsVecchio),
        'x-agent-nonce': nonce4,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, tsVecchio, nonce4, '')
      }
    });
    check('D15 timestamp fuori finestra (10 min) -> 401', fuoriFinestra.status === 401);

    // running + esito validi
    const ts5 = Date.now();
    const nonce5 = crypto.randomBytes(8).toString('hex');
    const corpoRunning = JSON.stringify({ stato: 'running' });
    const runningE2E = await request(PORTA, 'POST', `/api/agent-link/commands/${comando.id}/state`, {
      headers: {
        'Content-Type': 'application/json',
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts5),
        'x-agent-nonce': nonce5,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts5, nonce5, corpoRunning)
      },
      body: { stato: 'running' }
    });
    check('D16 stato running firmato -> 200', runningE2E.status === 200);

    const ts6 = Date.now();
    const nonce6 = crypto.randomBytes(8).toString('hex');
    const corpoEsito = JSON.stringify({ ok: true, detail: 'eseguito e2e' });
    const esitoE2E = await request(PORTA, 'POST', `/api/agent-link/commands/${comando.id}/result`, {
      headers: {
        'Content-Type': 'application/json',
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts6),
        'x-agent-nonce': nonce6,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts6, nonce6, corpoEsito)
      },
      body: { ok: true, detail: 'eseguito e2e' }
    });
    check(
      'D17 esito firmato -> executed',
      esitoE2E.status === 200 && JSON.parse(esitoE2E.body).comando.stato === 'executed'
    );

    const ts7 = Date.now();
    const nonce7 = crypto.randomBytes(8).toString('hex');
    const corpoDoppio = JSON.stringify({ ok: true, detail: 'secondo tentativo' });
    const doppioE2E = await request(PORTA, 'POST', `/api/agent-link/commands/${comando.id}/result`, {
      headers: {
        'Content-Type': 'application/json',
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts7),
        'x-agent-nonce': nonce7,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts7, nonce7, corpoDoppio)
      },
      body: { ok: true, detail: 'secondo tentativo' }
    });
    check('D18 secondo esito su comando terminale -> rifiutato', doppioE2E.status === 409);

    // Kill switch attivo: poll 403, creazione comando rifiutata
    const kill = await request(PORTA, 'POST', '/api/agent-link/kill-switch', {
      headers: ADMIN,
      body: { attivo: true }
    });
    check('D19 kill switch attivato via API', kill.status === 200 && JSON.parse(kill.body).attivo === true);
    const ts8 = Date.now();
    const nonce8 = crypto.randomBytes(8).toString('hex');
    const pollKill = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts8),
        'x-agent-nonce': nonce8,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts8, nonce8, '')
      }
    });
    check('D20 poll con kill switch attivo -> 403', pollKill.status === 403);
    const cmdKill = await request(PORTA, 'POST', '/api/agent-link/commands', {
      headers: ADMIN,
      body: { agentId: AGENTE, operazione: 'server.status', args: {} }
    });
    check('D21 creazione comando con kill switch -> 409', cmdKill.status === 409);

    // Revoca
    await request(PORTA, 'POST', '/api/agent-link/kill-switch', { headers: ADMIN, body: { attivo: false } });
    const revoca = await request(PORTA, 'POST', `/api/agent-link/agents/${AGENTE}/revoke`, {
      headers: ADMIN,
      body: {}
    });
    check('D22 revoca agente via API -> 200', revoca.status === 200);
    const ts9 = Date.now();
    const nonce9 = crypto.randomBytes(8).toString('hex');
    const pollRevocato = await request(PORTA, 'GET', '/api/agent-link/commands/poll', {
      headers: {
        'x-agent-id': AGENTE,
        'x-agent-ts': String(ts9),
        'x-agent-nonce': nonce9,
        'x-agent-sign': firmaAgente(privE2E, AGENTE, ts9, nonce9, '')
      }
    });
    check('D23 poll agente revocato -> 403', pollRevocato.status === 403);
  } finally {
    await fermaServer(child);
  }
}

// ================= ESECUZIONE =================

(async () => {
  try {
    await parteD();
  } catch (err) {
    check('D0 suite E2E completata senza errori', false, err.message);
  }
  console.log(`\nRISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
