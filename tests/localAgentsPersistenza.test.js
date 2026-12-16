// TEST PERSISTENZA CODA AGENTI + ANTI-REPLAY DOPO RIAVVIO (Fasi 3.7.1/3.7.2/3.7.4).
//
//  M. MODULO: annullaPerRipristino() (terminale preservato, non terminale
//     annullato) e restore() con scadenze originali (no rinnovo TTL).
//  A. E2E CRASH-RESTART per ogni transizione:
//     - comando pending -> resta pending (non riconsegnato due volte);
//     - delivered -> resta delivered (mai di nuovo pending);
//     - running -> resta running (l'esito resta registrabile);
//     - executed/failed -> terminali immutabili anche dopo il riavvio;
//     - scadeAlle ORIGINALE preservato (il riavvio NON rinnova il TTL);
//     - un comando scaduto durante il fermo -> expired (mai consegnabile);
//     - poll post-riavvio consegna SOLO il pending, mai i gia' consegnati.
//  B. ANTI-REPLAY DOPO RIAVVIO: la stessa richiesta firmata accettata prima
//     dell'arresto viene RIFIUTATA dopo il riavvio (nonce persistito).
//  C. RIPRISTINO BACKUP (3.7.4): un backup piu' vecchio NON riattiva un
//     agente revocato successivamente e NON rimette in moto i comandi
//     non terminali provenienti dal backup (annullati).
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
const net = require('net');
const os = require('os');
const path = require('path');
const fs = require('fs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// FIGLI ATTIVI: ogni server avviato e' registrato qui e SIGKILLato nel
// finally finale: una suite crashata a meta' non deve lasciare processi in
// ascolto (un residuo risponderebbe al prossimo run producendo FALSI
// positivi e falsi fail, con dati di una DATA_DIR precedente).
const figli = new Set();

// DIAGNOSTICA PER-PROCESSO (P1): stderr catturato come buffer grezzo con
// limite in BYTE UTF-8 e metadati (pid, porta, avvio, esito). Esposizione
// SOLO in caso di fallimento dell'attesa online: nessun output nel percorso
// di successo.
const STDERR_DIAG_MAX = 8192;
const diag = new Map();

function processoVivo(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return false;
  }
}

async function portaLibera(port) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1');
    s.on('connect', () => {
      s.destroy();
      resolve(false);
    });
    s.on('error', () => resolve(true));
  });
}

// ================= PARTE M: MODULO =================

const queue = require('../src/localAgents/queue');

console.log('--- M: MODULO CODA (annullamento per ripristino) ---');

queue.reset();
const m1 = queue.crea({ agentId: 'agt-m1', operazione: 'server.status', args: {}, issuedBy: 't' });
const m2 = queue.crea({ agentId: 'agt-m1', operazione: 'logs.read', args: { limit: 5 }, issuedBy: 't' });
queue.poll('agt-m1');
const esitoM1 = queue.registraEsito(m1.comando.id, 'agt-m1', { ok: true, detail: 'fatto' });
const annulli = queue.annullaPerRipristino('test unitario');
check(
  'M1 comando eseguito (terminale) PRESERVATO',
  esitoM1.ok === true && queue.get(m1.comando.id).stato === 'executed'
);
check(
  'M2 comando delivered (non terminale) ANNULLATO',
  annulli.annullati === 1 && queue.get(m2.comando.id).stato === 'cancelled'
);
check('M3 comando mai creato non inventato', queue.get('cmd-0000000000000000') === null);

// restore(): scadenze originali, stati rigorosi
queue.reset();
const ripristinoEsito = queue.restore({
  comandi: [
    {
      id: 'cmd-aaaaaaaaaaaaaaaa',
      agentId: 'agt-m2',
      operazione: 'server.status',
      args: {},
      critica: false,
      issuedBy: 'admin',
      stato: 'pending',
      creataAlle: new Date().toISOString(),
      scadeAlle: Date.now() - 1000,
      ttlMs: 300000
    },
    { id: 'non-valido', stato: 'pending' },
    {
      id: 'cmd-bbbbbbbbbbbbbbbb',
      agentId: 'agt-m2',
      operazione: 'logs.read',
      args: {},
      stato: 'così-non-dice',
      creataAlle: new Date().toISOString(),
      scadeAlle: Date.now() + 100000
    }
  ]
});
check('M4 restore: comando scaduto durante il fermo -> expired', queue.get('cmd-aaaaaaaaaaaaaaaa').stato === 'expired');
check(
  'M5 restore: item corrotti scartati (fail-closed)',
  ripristinoEsito.ripristinati === 1 && ripristinoEsito.scartati === 2
);
check(
  'M6 restore: scadenza ORIGINALE (non rinnovata)',
  queue.get('cmd-aaaaaaaaaaaaaaaa').scadeAlle < Date.now() && queue.get('cmd-aaaaaaaaaaaaaaaa').ttlMs === 300000
);
const doppioRestore = queue.restore({
  comandi: [
    {
      id: 'cmd-aaaaaaaaaaaaaaaa',
      agentId: 'agt-m2',
      operazione: 'x',
      args: {},
      stato: 'pending',
      creataAlle: new Date().toISOString(),
      scadeAlle: Date.now() + 1000
    }
  ]
});
check('M7 restore: nessun duplicato di id', doppioRestore.ripristinati === 0 && doppioRestore.scartati === 1);
queue.reset();

// ================= INFRASTRUTTURA E2E =================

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
  const dir = path.join(os.tmpdir(), `lw37-${nome}-${process.pid}-${Date.now()}`);
  fs.rmSync(dir, { recursive: true, force: true });
  return dir;
}

async function avvia({ port, dataDir, agentStdin = false }) {
  if (!(await portaLibera(port))) {
    throw new Error(`porta ${port} gia' occupata: un server residuo falsificherebbe il test (interrompo)`);
  }
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      STATE_SAVE_MS: '500',
      ...(agentStdin ? { AGENT_STDIN: '1' } : {})
    },
    stdio: ['pipe', 'ignore', 'pipe']
  });
  diag.set(child, { pid: child.pid, port, startedAt: Date.now(), stderrBuf: Buffer.alloc(0) });
  child.stderr.on('data', (chunk) => {
    const d = diag.get(child);
    if (!d) return;
    d.stderrBuf = Buffer.concat([d.stderrBuf, chunk]);
    if (d.stderrBuf.length > STDERR_DIAG_MAX) {
      d.stderrBuf = d.stderrBuf.subarray(d.stderrBuf.length - STDERR_DIAG_MAX);
    }
  });
  child.on('error', (err) => {
    const d = diag.get(child);
    if (d) d.spawnError = err && err.message ? err.message : String(err);
  });
  figli.add(child);
  child.on('exit', (code, signal) => {
    const d = diag.get(child);
    if (d) {
      d.exitCode = code;
      d.exitSignal = signal;
    }
    figli.delete(child);
  });
  return child;
}

async function attendiOnline(port, child) {
  const inizio = Date.now();
  let ultimoErrore = null;
  for (let i = 0; i < 100; i += 1) {
    try {
      const res = await request(port, 'GET', '/api/status');
      if (res.status === 200) return true;
      ultimoErrore = `HTTP ${res.status}`;
    } catch (err) {
      ultimoErrore = err && err.message ? err.message : String(err);
    }
    await sleep(100);
  }
  const attesi = Date.now() - inizio;
  console.log(
    `  DIAG  attesa online fallita sulla porta ${port}: tentativi=100, attesi=${attesi}ms, ultimo errore=${ultimoErrore || 'nessuno'}`
  );
  const d = child ? diag.get(child) : null;
  if (d) {
    let stato;
    if (d.spawnError) {
      stato = `mai avviato (errore spawn: ${d.spawnError})`;
    } else if (
      d.exitCode !== undefined ||
      d.exitSignal !== undefined ||
      child.exitCode !== null ||
      child.signalCode !== null
    ) {
      stato = `terminato (exit=${d.exitCode ?? child.exitCode}, signal=${d.exitSignal || child.signalCode || 'n/d'})`;
    } else if (processoVivo(d.pid)) {
      stato = 'attivo (confermato via segnale 0)';
    } else {
      stato = 'non attivo: nessuna uscita registrata e nessuna risposta ai segnali';
    }
    console.log(
      `  DIAG  processo: pid=${d.pid}, porta=${d.port}, avviato da ${Date.now() - d.startedAt}ms, stato=${stato}`
    );
    if (d.stderrBuf.length > 0) {
      const testo = d.stderrBuf.toString('utf8');
      console.log(`  DIAG  stderr (ultimi ${d.stderrBuf.length} byte, max ${STDERR_DIAG_MAX}):\n${testo}`);
    } else {
      console.log('  DIAG  stderr: nessun output catturato');
    }
  } else {
    console.log('  DIAG  nessuna informazione di processo disponibile per questa porta');
  }
  return false;
}

function fermaServer(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.on('exit', resolve);
    child.kill('SIGKILL');
    setTimeout(resolve, 2000).unref();
  });
}

const ADMIN = { 'x-lonewolf-admin': 'lw-admin-TEST' };
const protocol = require('../src/localAgents/protocol');

function firmaAgente(privKey, agentId, ts, nonce, corpoRaw) {
  const msg = protocol.messaggioDa(agentId, ts, nonce, corpoRaw || '');
  return crypto.sign(null, Buffer.from(msg, 'utf8'), privKey).toString('base64');
}

async function pollFirmato(port, agente, privKey, nonce) {
  const ts = Date.now();
  return request(port, 'GET', '/api/agent-link/commands/poll', {
    headers: {
      'x-agent-id': agente,
      'x-agent-ts': String(ts),
      'x-agent-nonce': nonce,
      'x-agent-sign': firmaAgente(privKey, agente, ts, nonce, '')
    }
  });
}

async function richiediFirmata(port, agente, privKey, nonce, metodo, pathComando, corpo) {
  const ts = Date.now();
  const corpoRaw = corpo === null ? '' : JSON.stringify(corpo);
  return request(port, metodo, pathComando, {
    headers: {
      ...(corpo !== null ? { 'Content-Type': 'application/json' } : {}),
      'x-agent-id': agente,
      'x-agent-ts': String(ts),
      'x-agent-nonce': nonce,
      'x-agent-sign': firmaAgente(privKey, agente, ts, nonce, corpoRaw)
    },
    body: corpo
  });
}

async function PairEApprova(port, nome) {
  const cp = crypto.generateKeyPairSync('ed25519');
  const pem = cp.publicKey.export({ type: 'spki', format: 'pem' }).trim();
  const richiesta = await request(port, 'POST', '/api/agent-link/pair-requests', {
    headers: ADMIN,
    body: { publicKeyPem: pem, nome }
  });
  if (richiesta.status !== 200) throw new Error(`pair fallito: ${richiesta.body}`);
  const { requestId } = JSON.parse(richiesta.body);
  const approva = await request(port, 'POST', `/api/agent-link/pair-requests/${requestId}/approve`, {
    headers: ADMIN,
    body: {}
  });
  if (approva.status !== 200) throw new Error(`approvazione fallita: ${approva.body}`);
  return { privKey: cp.privateKey, agentId: JSON.parse(approva.body).agentId };
}

function nonceNuovo() {
  return crypto.randomBytes(8).toString('hex');
}

// ================= PARTE A/B: CRASH-RESTART + ANTI-REPLAY =================

async function parteAB() {
  const PORTA = 43191;
  console.log('\n--- A/B: CRASH-RESTART DELLA CODA + ANTI-REPLAY ---');
  const dir = dataDirUnico('persist');
  const serverA = await avvia({ port: PORTA, dataDir: dir });
  check('A0 server A online', await attendiOnline(PORTA, serverA));

  const agente = await PairEApprova(PORTA, 'agente-persistenza');

  // Stati target: c1 delivered, c2 running, c3 executed, c4 pending, c5 failed.
  async function crea() {
    const r = await request(PORTA, 'POST', '/api/agent-link/commands', {
      headers: ADMIN,
      body: { agentId: agente.agentId, operazione: 'server.status', args: {} }
    });
    return JSON.parse(r.body).comando;
  }

  const c1 = await crea();
  await pollFirmato(PORTA, agente.agentId, agente.privKey, nonceNuovo());
  const c2 = await crea();
  await pollFirmato(PORTA, agente.agentId, agente.privKey, nonceNuovo());
  await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceNuovo(),
    'POST',
    `/api/agent-link/commands/${c2.id}/state`,
    {
      stato: 'running'
    }
  );
  const c3 = await crea();
  await pollFirmato(PORTA, agente.agentId, agente.privKey, nonceNuovo());
  await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceNuovo(),
    'POST',
    `/api/agent-link/commands/${c3.id}/state`,
    {
      stato: 'running'
    }
  );
  await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceNuovo(),
    'POST',
    `/api/agent-link/commands/${c3.id}/result`,
    {
      ok: true,
      detail: 'eseguito prima del crash'
    }
  );
  const c5 = await crea();
  await pollFirmato(PORTA, agente.agentId, agente.privKey, nonceNuovo());
  await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceNuovo(),
    'POST',
    `/api/agent-link/commands/${c5.id}/result`,
    {
      ok: false,
      detail: 'fallito prima del crash'
    }
  );
  const c4 = await crea();

  // Richiesta firmata "da rigiocare": verifica passata, nonce registrato.
  // (c2 e' gia' running: il handler risponde 409 ma la firma e' accettata.)
  const nonceDaRigiocare = nonceNuovo();
  const richiestaKeep = await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceDaRigiocare,
    'POST',
    `/api/agent-link/commands/${c2.id}/state`,
    { stato: 'running' }
  );
  check('A1 richiesta firmata pre-arresto verificata (409 stato non transizionabile)', richiestaKeep.status === 409);

  // Snapshot dello stato della coda PRIMA dell'arresto.
  const prima = JSON.parse((await request(PORTA, 'GET', '/api/agent-link/commands', { headers: ADMIN })).body);
  const scadeAlleC4Prima = prima.comandi.find((c) => c.id === c4.id).scadeAlle;
  const statiPrima = Object.fromEntries(prima.comandi.map((c) => [c.id, c.stato]));
  check(
    'A2 stati pre-arresto come atteso',
    statiPrima[c1.id] === 'delivered' &&
      statiPrima[c2.id] === 'running' &&
      statiPrima[c3.id] === 'executed' &&
      statiPrima[c4.id] === 'pending' &&
      statiPrima[c5.id] === 'failed'
  );

  // CRASH: SIGKILL senza arresto controllato. L'attesa copre la finestra di
  // debounce del salvataggio (STATE_SAVE_MS=500): un crash reale arriva dopo
  // che la persistenza periodica ha avuto modo di scrivere, non dentro la
  // finestra; il limite di eventuali perdite e' documentato e non asserito qui.
  await sleep(800);
  await fermaServer(serverA);

  // RIAVVIO sullo stesso DATA_DIR.
  const serverB = await avvia({ port: PORTA, dataDir: dir });
  check('A3 server B online sullo stesso DATA_DIR', await attendiOnline(PORTA, serverB));

  const dopo = JSON.parse((await request(PORTA, 'GET', '/api/agent-link/commands', { headers: ADMIN })).body);
  const perId = Object.fromEntries(dopo.comandi.map((c) => [c.id, c]));
  check('A4 coda ripristinata: tutti e 5 i comandi presenti', dopo.comandi.length === 5);
  check('A5 delivered resta delivered (mai di nuovo pending)', perId[c1.id].stato === 'delivered');
  check('A6 running resta running (esito ancora registrabile)', perId[c2.id].stato === 'running');
  check(
    'A7 executed resta executed con esito conservato',
    perId[c3.id].stato === 'executed' && perId[c3.id].esito === 'eseguito prima del crash'
  );
  check('A8 pending resta pending', perId[c4.id].stato === 'pending');
  check('A9 failed resta failed', perId[c5.id].stato === 'failed');
  check('A10 scadenza ORIGINALE di c4 conservata (TTL non rinnovato)', perId[c4.id].scadeAlle === scadeAlleC4Prima);

  // Terminali immutabili anche dopo il riavvio.
  const tentaDoppio = await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceNuovo(),
    'POST',
    `/api/agent-link/commands/${c3.id}/result`,
    { ok: true, detail: 'seconda esecuzione?' }
  );
  check('A11 esito su comando terminale dopo riavvio -> rifiutato', tentaDoppio.status === 409);
  check(
    'A12 c3 resta executed',
    JSON.parse((await request(PORTA, 'GET', '/api/agent-link/commands', { headers: ADMIN })).body).comandi.find(
      (c) => c.id === c3.id
    ).stato === 'executed'
  );

  // ANTI-REPLAY DOPO RIAVVIO (3.7.2): la STESSA richiesta firmata accettata
  // prima dell'arresto viene rifiutata: il nonce e' sopravvissuto al crash.
  const replay = await richiediFirmata(
    PORTA,
    agente.agentId,
    agente.privKey,
    nonceDaRigiocare,
    'POST',
    `/api/agent-link/commands/${c2.id}/state`,
    { stato: 'running' }
  );
  check('B1 replay della richiesta pre-arresto DOPO il riavvio -> 401', replay.status === 401);

  // Il poll post-riavvio consegna SOLO il pending (c4), mai i consegnati.
  const consegnati = await pollFirmato(PORTA, agente.agentId, agente.privKey, nonceNuovo());
  const consegnatiJson = JSON.parse(consegnati.body).comandi.map((c) => c.id);
  check('B2 poll post-riavvio consegna solo c4', consegnatiJson.length === 1 && consegnatiJson[0] === c4.id);
  const dopoPoll = JSON.parse(
    (await request(PORTA, 'GET', '/api/agent-link/commands', { headers: ADMIN })).body
  ).comandi;
  check('B3 nessun comando terminale riconsegnato', dopoPoll.filter((c) => c.stato === 'delivered').length === 2);

  await fermaServer(serverB);
}

// ================= PARTE C: RIPRISTINO BACKUP (3.7.4) =================

async function parteC() {
  const PORTA = 43192;
  console.log('\n--- C: RIPRISTINO BACKUP (overlay agenti + coda) ---');
  const dir = dataDirUnico('overlay');
  const serverA = await avvia({ port: PORTA, dataDir: dir });
  check('C0 server A online', await attendiOnline(PORTA, serverA));

  const agenteX = await PairEApprova(PORTA, 'agente-overlay');

  // Comando pendente creato PRIMA del backup.
  const k1 = await request(PORTA, 'POST', '/api/agent-link/commands', {
    headers: ADMIN,
    body: { agentId: agenteX.agentId, operazione: 'server.status', args: {} }
  });
  const comandoK1 = JSON.parse(k1.body).comando;

  // Backup: lo stato S1 mostra agenteX ABILITATO e comandoK1 pending.
  const crea = await request(PORTA, 'POST', '/api/backups', { headers: ADMIN, body: {} });
  check('C1 backup creato', crea.status === 200);
  const backupId = JSON.parse(crea.body).id;

  // DOPO il backup: revoca dell'agente (stato corrente piu' restrittivo).
  const revoca = await request(PORTA, 'POST', `/api/agent-link/agents/${agenteX.agentId}/revoke`, {
    headers: ADMIN,
    body: {}
  });
  check('C2 agente revocato DOPO il backup', revoca.status === 200);

  // Kill switch AGENTI attivato DOPO il backup: il backup piu' vecchio lo
  // mostra spento; il restore non puo' spegnerlo (overlay 3.7.4).
  const ks = await request(PORTA, 'POST', '/api/agent-link/kill-switch', {
    headers: ADMIN,
    body: { attivo: true }
  });
  check('C2b kill switch agenti attivato DOPO il backup', ks.status === 200);

  // Avvio del flusso di ripristino (conferma umana ToolPlus).
  const richiesta = await request(PORTA, 'POST', `/api/backups/${backupId}/restore`, { headers: ADMIN, body: {} });
  check('C3 restore senza conferma -> 409', richiesta.status === 409);
  const confirmationId = JSON.parse(richiesta.body).confirmationId;
  const approva = await request(PORTA, 'POST', `/api/tools/confirmations/${confirmationId}/confirm`, {
    headers: ADMIN,
    body: {}
  });
  check('C4 conferma admin approvata', approva.status === 200);
  const consumo = await request(PORTA, 'POST', `/api/backups/${backupId}/restore`, {
    headers: ADMIN,
    body: { confirmationId }
  });
  check('C5 restore confermato: staging pianificato', consumo.status === 200);

  // Riavvio: al boot il marker applica lo staging e l'overlay di sicurezza.
  // L'attesa copre il debounce del salvataggio: lo stato su disco deve
  // includere la revoca C2 perche' l'overlay possa preservarla.
  await sleep(800);
  await fermaServer(serverA);
  const serverB = await avvia({ port: PORTA, dataDir: dir });
  check('C6 server B online dopo il ripristino', await attendiOnline(PORTA, serverB));

  const agenti = JSON.parse((await request(PORTA, 'GET', '/api/agent-link/agents', { headers: ADMIN })).body);
  const entryX = agenti.agenti.find((a) => a.id === agenteX.agentId);
  check('C7 agente revocato DOPO il backup RESTA revocato (overlay)', entryX && entryX.revoked === true);

  const comandi = JSON.parse((await request(PORTA, 'GET', '/api/agent-link/commands', { headers: ADMIN })).body);
  const k1Dopo = comandi.comandi.find((c) => c.id === comandoK1.id);
  check('C8 comando pending del backup ANNULLATO (non rimesso in moto)', k1Dopo && k1Dopo.stato === 'cancelled');

  const pollRevocato = await pollFirmato(PORTA, agenteX.agentId, agenteX.privKey, nonceNuovo());
  check('C9 poll dell agente revocato -> 403', pollRevocato.status === 403);

  const statoAgenti = JSON.parse((await request(PORTA, 'GET', '/api/agent-link/agents', { headers: ADMIN })).body);
  check(
    'C10 kill switch agenti resta ATTIVO dopo il ripristino (il backup non lo spegne)',
    statoAgenti.killSwitchAttivo === true
  );

  await fermaServer(serverB);
}

(async () => {
  try {
    await parteAB();
    await parteC();
  } catch (err) {
    check('X0 suite completata senza errori', false, err && err.message ? err.message : err);
  } finally {
    // Nessun processo residuo: anche in caso di crash della suite ogni
    // server avviato viene arrestato prima di uscire.
    for (const f of figli) {
      try {
        f.kill('SIGKILL');
      } catch (err) {
        /* gia' uscito */
      }
    }
  }
  console.log(`\nRISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
