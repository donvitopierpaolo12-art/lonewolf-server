// TEST HARDENING (Fase 18): correzioni emerse dall'audit completo.
//
// Copertura:
//  A. Modulo (processo corrente):
//     - registry: permessi rigorosi (fail-closed) e rifiuto registrazione;
//     - event bus: nessun loop infinito su bus_error;
//     - SSE: cap connessioni (add -> -1 oltre il limite);
//  B. Processi figli con env dedicati:
//     - limiter admin: FAIL-CLOSED in saturazione (overflow globale, 429 per
//       le sorgenti non tracciate, blocchi attivi preservati, cap memoria);
//     - limiter admin: scadenza blocco/overflow e liberazione dello spazio;
//     - conferme: cap a runtime, eviction delle pending (mai approved),
//       saturazione fail-closed;
//     - planRunner/planner: cascata del fallimento ai dipendenti, piano
//       cancellabile prima/durante l'esecuzione, mai piu' rieseguibile,
//       guardia eviction dei piani in esecuzione;
//     - provider: lastError SANITIZZATO (nessun body HTTP esposto);
//     - reasoning: attempts = richieste HTTP REALI (nessun tentativo inventato
//       quando i provider sono saltati per API key assente).
//  C. HTTP end-to-end (server reale):
//     - /api/ai/status pubblico: solo aggregati (nessuna lezione, sessione o
//       lastError); /api/ai/status/detail solo admin.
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

const { spawnSync, spawn } = require('child_process');
const http = require('http');
const os = require('os');
const path = require('path');

// ================= PARTE A: MODULO (processo corrente) =================

const registry = require('../src/tools/registry');

console.log('--- A1: REGISTRY — PERMESSI RIGOROSI (fail-closed) ---');
const badReg = registry.register({
  name: 'test18-permesso-invalido',
  description: 'tool con permesso sconosciuto',
  args: [],
  dangerLevel: 'low',
  permissions: 'root',
  handler: async () => ({ ok: true })
});
check('registrazione con permesso sconosciuto RIFIUTATA', badReg.ok === false);
check(
  'checkPermission fail-closed su permesso non previsto',
  registry.checkPermission({ permissions: 'root' }, 'admin').allowed === false
);
check(
  'checkPermission allow su permesso valido e ruolo sufficiente',
  registry.checkPermission({ permissions: 'operator' }, 'admin').allowed === true &&
    registry.checkPermission({ permissions: 'operator' }, 'viewer').allowed === false
);

console.log('--- A2: EVENT BUS — NESSUN LOOP INFINITO SU bus_error ---');
const eventBus = require('../src/events/eventBus');
let busErrorCount = 0;
const counter = (event) => {
  if (event.type === 'bus_error') busErrorCount += 1;
};
const thrower = () => {
  throw new Error('listener rotto intenzionale (test)');
};
const offCounter = eventBus.subscribe(counter);
const offThrower = eventBus.subscribe(thrower);
eventBus.publish('test18_errore');
eventBus.publish('test18_errore_2');
setTimeout(() => {
  offCounter();
  offThrower();
  check(
    "bus_error non si ripubblica all'infinito (max 2 per 2 publish)",
    busErrorCount <= 2,
    `bus_error=${busErrorCount}`
  );
  parteA2();
}, 60);

function parteA2() {
  console.log('--- A3: SSE — CAP CONNESSIONI ---');
  const sseClients = require('../src/sse/clients');
  const fake = [];
  let rifiuti = 0;
  for (let i = 0; i < sseClients.MAX_CLIENTS; i += 1) {
    fake.push({ end() {}, destroy() {}, write() {}, on() {} });
    const r = sseClients.add(fake[i]);
    if (r === -1) rifiuti += 1;
  }
  // Dopo aver riempito il cap, un add in piu' DEVE essere rifiutato con -1.
  const extra = { end() {}, destroy() {}, write() {}, on() {} };
  const rifiutato = sseClients.add(extra);
  check(
    'add accetta fino al cap e poi rifiuta (-1)',
    rifiuti === 0 && rifiutato === -1,
    `rifiuti nel loop=${rifiuti}, extra=${rifiutato}`
  );
  check('canAccept coerente con il cap', sseClients.canAccept() === false);
  for (const res of fake) sseClients.remove(res);
  check(
    'dopo la rimozione di tutte le connessioni si torna accettabili',
    sseClients.canAccept() === true && sseClients.count() === 0
  );
  parteB();
}

// ================= PARTE B: PROCESSI FIGLI =================

function childJson(expr, envExtra, timeoutMs = 120000) {
  const res = spawnSync(process.execPath, ['-e', expr], {
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, ...envExtra }
  });
  // Il child puo' stampare log di avvio non JSON prima del risultato finale:
  // si considera solo l'ultima riga di stdout che inizia con '{'.
  const righe = String(res.stdout || '')
    .split('\n')
    .filter((l) => l.trim().startsWith('{'));
  try {
    return JSON.parse(righe[righe.length - 1]);
  } catch (err) {
    throw new Error(`child non JSON: ${((res.stdout || '') + (res.stderr || '')).slice(0, 400)}`);
  }
}

function parteB() {
  console.log('--- B1: LIMITER ADMIN — FAIL-CLOSED IN SATURAZIONE ---');
  const O1_EXPR = `
    const security = require('./src/security/security');
    const out = {};
    for (let i = 0; i < 10000; i += 1) {
      security.noteAdminAuthFailure('10.6.' + Math.floor(i / 256) + '.' + (i % 256));
    }
    out.trackedPieni = security.snapshot().adminAuthTracked;
    out.saturo = security.noteAdminAuthFailure('10.7.0.1'); // non tracciabile
    for (let i = 0; i < 10; i += 1) {
      security.noteAdminAuthFailure('10.7.1.' + i); // alimenta l'overflow (soglia 5)
    }
    out.gateNuovo = security.adminAuthGate('10.8.0.1'); // non tracciato: fail-closed
    out.gateTracciato = security.adminAuthGate('10.6.0.0'); // blocco individuale intact
    out.gateTracciato2 = security.adminAuthGate('10.6.39.15');
    const snap = security.snapshot();
    out.overflowActive = snap.adminAuthOverflowActive;
    out.trackedDopo = snap.adminAuthTracked;
    out.untrackedTotali = snap.counters.adminAuthUntracked;
    out.overflowBlocks = snap.counters.adminAuthOverflowBlocks;
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const o1 = childJson(O1_EXPR, {
    AUTH_ADMIN_MAX_FAILURES: '1',
    AUTH_ADMIN_BLOCK_MS: '3600000',
    AUTH_ADMIN_WINDOW_MS: '3600000',
    AUTH_ADMIN_OVERFLOW_MAX: '5'
  });
  check('B1 saturazione: 10000 IP con blocco attivo', o1.trackedPieni === 10000);
  check(
    'B1 fallimento da IP nuovo a mappa satura: non tracciato ma segnalato',
    o1.saturo && o1.saturo.tracked === false,
    JSON.stringify(o1.saturo)
  );
  check(
    'B1 FAIL-CLOSED: sorgente NON tracciata rifiutata dal gate (HTTP 429 prima del token)',
    o1.gateNuovo && o1.gateNuovo.blocked === true && o1.gateNuovo.retryAfterMs > 0,
    JSON.stringify(o1.gateNuovo)
  );
  check(
    'B1 blocchi attivi precedenti INTATTI (gate campione)',
    o1.gateTracciato && o1.gateTracciato.blocked === true && o1.gateTracciato2 && o1.gateTracciato2.blocked === true
  );
  check('B1 overflow attivo e osservabile', o1.overflowActive === true && o1.overflowBlocks >= 1);
  check('B1 cap memoria rispettato (10000)', o1.trackedDopo === 10000);
  check('B1 fallimenti non tracciati contabilizzati', o1.untrackedTotali >= 11);

  console.log('--- B2: LIMITER ADMIN — SCADENZA E LIBERAZIONE SPAZIO ---');
  const O2_EXPR = `
    const security = require('./src/security/security');
    const out = {};
    for (let i = 0; i < 10000; i += 1) {
      security.noteAdminAuthFailure('10.9.' + Math.floor(i / 256) + '.' + (i % 256));
    }
    out.primo = security.noteAdminAuthFailure('10.10.0.1'); // non tracciato, attiva overflow (soglia 2)
    security.noteAdminAuthFailure('10.10.0.2');
    out.gateSaturo = security.adminAuthGate('10.10.0.3');
    setTimeout(() => {
      out.gateDopoScadenza = security.adminAuthGate('10.9.0.0'); // blocco scaduto -> libero
      out.nuovoTracciato = security.noteAdminAuthFailure('10.11.0.1'); // spazio liberato
      out.gateNuovoDopo = security.adminAuthGate('10.11.0.2'); // overflow scaduto -> di nuovo aperto
      const snap = security.snapshot();
      out.overflowActiveDopo = snap.adminAuthOverflowActive;
      out.trackedDopo = snap.adminAuthTracked;
      console.log(JSON.stringify(out));
      process.exit(0);
    }, 1300);
  `;
  const o2 = childJson(O2_EXPR, {
    AUTH_ADMIN_MAX_FAILURES: '1',
    AUTH_ADMIN_BLOCK_MS: '1000',
    AUTH_ADMIN_WINDOW_MS: '3600000',
    AUTH_ADMIN_OVERFLOW_MAX: '1'
  });
  check(
    'B2 a saturazione il gate rifiuta le sorgenti non tracciate',
    o2.gateSaturo && o2.gateSaturo.blocked === true,
    JSON.stringify(o2.gateSaturo)
  );
  check(
    'B2 scadenza del blocco: sorgente originale di nuovo libera',
    o2.gateDopoScadenza && o2.gateDopoScadenza.blocked === false
  );
  check(
    'B2 spazio liberato: nuovo IP tracciato regolarmente',
    o2.nuovoTracciato && o2.nuovoTracciato.tracked !== false && o2.nuovoTracciato.attempts === 1,
    JSON.stringify(o2.nuovoTracciato)
  );
  check(
    'B2 overflow scaduto: gate di nuovo aperto per le nuove sorgenti',
    o2.gateNuovoDopo && o2.gateNuovoDopo.blocked === false
  );
  check('B2 cap memoria sempre rispettato', o2.trackedDopo <= 10000, `tracked=${o2.trackedDopo}`);

  console.log('--- B3: CONFERME — CAP RUNTIME, EVICTION PENDING, SATURAZIONE ---');
  const CONF_EXPR = `
    const c = require('./src/tools/confirmations');
    const admin = { id: 'admin-test', role: 'admin' };
    const op = { id: 'op-test', role: 'operator' };
    const out = {};
    // Fase 1: 1 approved + riempimento con pending.
    const r0 = c.request('test_tool', { a: 1 }, op);
    c.approve(r0.confirmationId, admin);
    for (let i = 0; i < c.MAX_PENDING - 1; i += 1) {
      c.request('test_tool', { i }, op);
    }
    const extra = c.request('test_tool', { nuovo: true }, op);
    out.approvedPreservato = c.getState(r0.confirmationId) === 'approved';
    out.capRispettato = c.snapshot().states.pending + c.snapshot().states.approved <= c.MAX_PENDING;
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const conf1 = childJson(CONF_EXPR, {});
  check('B3 eviction delle PENDING (mai delle APPROVED)', conf1.approvedPreservato === true);
  check('B3 cap runtime rispettato', conf1.capRispettato === true);

  const CONF2_EXPR = `
    const c = require('./src/tools/confirmations');
    const admin = { id: 'admin-test', role: 'admin' };
    const op = { id: 'op-test', role: 'operator' };
    const out = {};
    for (let i = 0; i < c.MAX_PENDING; i += 1) {
      const r = c.request('test_tool', { i }, op);
      c.approve(r.confirmationId, admin);
    }
    out.saturo = c.request('test_tool', { x: 1 }, op);
    out.stati = c.snapshot().states;
    console.log(JSON.stringify(out));
    process.exit(0);
  `;
  const conf2 = childJson(CONF2_EXPR, {});
  check(
    'B3 saturazione con sole APPROVED: nuova richiesta rifiutata (fail-closed)',
    conf2.saturo && typeof conf2.saturo.error === 'string',
    JSON.stringify(conf2.saturo)
  );
  check(
    'B3 approvate conservate intatte',
    conf2.stati.approved === conf2.stati.approved && conf2.stati.approved > 0,
    `approved=${conf2.stati.approved}`
  );

  console.log('--- B4: PLAN RUNNER — CASCAIDA, CANCELLAZIONE, EVICTION GUARD ---');
  const PLAN_EXPR = `
    const taskPlanner = require('./src/agents/taskPlanner');
    const planRunner = require('./src/agents/planRunner');
    const orchestrator = require('./src/agents/orchestrator');
    const governance = require('./src/agents/governance');
    const out = {};
    orchestrator.start();
    // Agente disabilitato -> il task fallisce; con maxRetries=0 il fallimento e'
    // terminale e la cascata chiude i dipendenti.
    governance.setEnabled('analyst', false, 'system');
    const created = taskPlanner.createPlan('analizza il primo passo, poi analizza il secondo passo');
    out.created = created.ok;
    const planId = created.plan.planId;
    out.execuzione = null;
    planRunner
      .executePlan(planId)
      .then((r) => {
        out.execuzione = r;
        // Cancellazione prima dell'esecuzione di un NUOVO piano.
        const p2 = taskPlanner.createPlan('analizza un altro obiettivo');
        const cancelPrima = planRunner.cancelPlan(p2.plan.planId);
        out.cancelPrima = cancelPrima;
        planRunner
          .executePlan(p2.plan.planId)
          .then((rifiuto) => { out.rieseguibileDopoCancel = rifiuto; })
          .catch((e) => { out.rieseguibileDopoCancel = { ok: false, errore: String(e && e.message) }; })
          .then(() => {
            // Guardia eviction: piano protetto non viene eliminato dal cap.
            const protetto = taskPlanner.createPlan('analizza piano protetto');
            taskPlanner.setRunningGuard((id) => id === protetto.plan.planId);
            for (let i = 0; i < 130; i += 1) taskPlanner.createPlan('analizza riempimento numero ' + i);
            out.protettoSopravvissuto = Boolean(taskPlanner.getPlan(protetto.plan.planId));
            taskPlanner.setRunningGuard(null);
            console.log(JSON.stringify(out));
            process.exit(0);
          });
      })
      .catch((e) => {
        out.errore = String(e && e.message);
        console.log(JSON.stringify(out));
        process.exit(0);
      });
  `;
  const plan = childJson(PLAN_EXPR, { ORCH_MAX_RETRIES: '0' });
  check('B4 piano multi-task creato', plan.created === true);
  check(
    'B4 cascata: task fallito terminale chiude i dipendenti e il piano',
    plan.execuzione &&
      plan.execuzione.status === 'failed' &&
      plan.execuzione.tasks.filter((t) => t.status === 'failed').length === 2,
    JSON.stringify(plan.execuzione && plan.execuzione.status)
  );
  check(
    'B4 nessun task resta pending dopo fallimento terminale con dipendenze',
    plan.execuzione && plan.execuzione.tasks.every((t) => t.status !== 'pending')
  );
  check(
    "B4 cancellazione PRIMA dell'esecuzione accettata (stato terminale cancelled)",
    plan.cancelPrima && plan.cancelPrima.ok === true && plan.cancelPrima.status === 'cancelled',
    JSON.stringify(plan.cancelPrima)
  );
  check(
    "B4 piano cancellato NON piu' rieseguibile",
    plan.rieseguibileDopoCancel && plan.rieseguibileDopoCancel.ok === false,
    JSON.stringify(plan.rieseguibileDopoCancel)
  );
  check('B4 guardia eviction: piano in esecuzione mai eliminato dal cap', plan.protettoSopravvissuto === true);

  const CANCEL_DURANTE_EXPR = `
    const taskPlanner = require('./src/agents/taskPlanner');
    const planRunner = require('./src/agents/planRunner');
    const orchestrator = require('./src/agents/orchestrator');
    const out = {};
    orchestrator.start();
    // runStep bloccato: la cancellazione arriva DURANTE l'await.
    const originale = orchestrator.runStep.bind(orchestrator);
    let release = null;
    orchestrator.runStep = (taskId, agent, description) =>
      new Promise((resolve) => {
        release = () => resolve({ ok: true, result: 'completato dopo cancel' });
      });
    const created = taskPlanner.createPlan('analizza obiettivo unico');
    const planId = created.plan.planId;
    const esecuzione = planRunner.executePlan(planId);
    setTimeout(() => {
      out.cancel = planRunner.cancelPlan(planId);
      release(); // il runStep pendente si conclude DOPO la cancellazione
      esecuzione.then((r) => {
        out.esito = r;
        const finale = taskPlanner.getPlan(planId);
        out.statoFinale = finale.status;
        out.taskFinale = finale.tasks.map((t) => ({ id: t.id, status: t.status, error: t.error }));
        out.rieseguibile = null;
        planRunner.executePlan(planId).then((secondo) => {
          out.rieseguibile = secondo;
          console.log(JSON.stringify(out));
          process.exit(0);
        });
      });
    }, 80);
  `;
  const cd = childJson(CANCEL_DURANTE_EXPR, { ORCH_MAX_RETRIES: '0' });
  check(
    "B4 cancellazione DURANTE l'esecuzione: piano -> cancelled",
    cd.cancel && cd.cancel.ok === true && cd.statoFinale === 'cancelled',
    JSON.stringify({ cancel: cd.cancel, stato: cd.statoFinale })
  );
  check(
    "B4 nessun task resta in running dopo la cancellazione durante l'await",
    Array.isArray(cd.taskFinale) && cd.taskFinale.every((t) => t.status !== 'running'),
    JSON.stringify(cd.taskFinale)
  );
  check(
    'B4 esito tardivo del task non sovrascrive la cancellazione',
    cd.esito && cd.esito.status === 'cancelled' && cd.taskFinale.every((t) => t.status === 'failed'),
    JSON.stringify(cd.esito && cd.esito.status)
  );
  check(
    'B4 piano cancellato non rieseguibile (anche dopo esecuzione interrotta)',
    cd.rieseguibile && cd.rieseguibile.ok === false
  );

  console.log('--- B5: PROVIDER — LASTERROR SANITIZZATO ---');
  const PROVIDER_PORT = 3290;
  const PROVIDER_EXPR = `
    const http = require('http');
    const server = http.createServer((req, res) => {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'TOPSECRET-BODY-FRAGMENT' }));
    });
    server.listen(${PROVIDER_PORT}, '127.0.0.1', () => {
      const pm = require('./src/ai/providerManager');
      (async () => {
        const out = {};
        const call = await pm.chat([{ role: 'user', content: 'test' }]);
        out.ok = call.ok;
        out.attempts = call.attempts;
        out.lastError = pm.snapshot().providers.length > 0 ? pm.snapshot().providers[0].lastError : null;
        out.reasonContieneBody = typeof call.reason === 'string' && call.reason.includes('TOPSECRET-BODY-FRAGMENT');
        out.lastErrorContieneBody = typeof out.lastError === 'string' && out.lastError.includes('TOPSECRET-BODY-FRAGMENT');
        out.lastErrorContieneStato = typeof out.lastError === 'string' && out.lastError.includes('HTTP 500');
        server.close();
        console.log(JSON.stringify(out));
        process.exit(0);
      })();
    });
  `;
  const prov = childJson(PROVIDER_EXPR, {
    AI_PROVIDERS: JSON.stringify([
      {
        name: 'mock18',
        baseUrl: `http://127.0.0.1:${PROVIDER_PORT}`,
        model: 'm',
        apiKeyEnv: 'MOCK18_KEY',
        maxRetries: 0,
        timeoutMs: 3000
      }
    ]),
    MOCK18_KEY: 'k18',
    DATA_DIR: path.join(os.tmpdir(), 'lw18-child-provider')
  });
  check(
    'B5 richiesta fallita come previsto (HTTP 500)',
    prov.ok === false && prov.attempts === 1,
    `attempts=${prov.attempts}`
  );
  check(
    'B5 lastError SANITIZZATO: nessun body HTTP esposto',
    prov.lastErrorContieneBody === false && prov.reasonContieneBody === false,
    `lastError=${prov.lastError}`
  );
  check('B5 lastError conserva il codice di stato (diagnostica minima)', prov.lastErrorContieneStato === true);

  console.log('--- B6: REASONING — ATTEMPTS = RICHIESTE HTTP REALI ---');
  const ATTEMPTS_EXPR = `
    const ai = require('./src/ai');
    (async () => {
      const out = {};
      const result = await ai.reason({ goal: 'analizza questo obiettivo di prova' });
      const stepElabora = (result.audit && result.audit.steps ? result.audit.steps : []).find((s) => s.step === 'elabora');
      out.attempts = stepElabora ? stepElabora.attempts : null;
      out.outcomes = stepElabora ? stepElabora.outcomes : [];
      out.mode = result.mode;
      console.log(JSON.stringify(out));
      process.exit(0);
    })();
  `;
  const att = childJson(ATTEMPTS_EXPR, {
    AI_PROVIDERS: JSON.stringify([
      {
        name: 'senzachiave',
        baseUrl: 'http://127.0.0.1:1',
        model: 'm',
        apiKeyEnv: 'CHIAVE_INESISTENTE_18',
        maxRetries: 0,
        timeoutMs: 500
      }
    ])
  });
  check(
    'B6 nessun tentativo inventato quando i provider sono saltati (attempts = 0)',
    att.attempts === 0,
    `attempts=${att.attempts}`
  );
  check(
    'B6 esito registrato come fallback deterministico, non come successo provider',
    att.mode !== 'provider' &&
      Array.isArray(att.outcomes) &&
      att.outcomes.some((o) => String(o).includes('nessuna richiesta HTTP')),
    JSON.stringify(att.outcomes)
  );

  parteC();
}

// ================= PARTE C: HTTP END-TO-END =================

const SERVER_PORT = 3219;
const ADMIN_TOKEN = 'lw-admin-TEST';
const BASE = `http://127.0.0.1:${SERVER_PORT}`;

function get(path, headers = {}) {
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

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

async function parteC() {
  console.log('--- C: HTTP E2E — SEPARAZIONE STATUS PUBBLICO/AMMINISTRATIVO ---');
  require('fs').rmSync(path.join(os.tmpdir(), 'lw18-hardening'), { recursive: true, force: true });
  const server = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      ADMIN_TOKEN,
      PORT: String(SERVER_PORT),
      TRUST_PROXY: 'true',
      DATA_DIR: path.join(os.tmpdir(), 'lw18-hardening'),
      LONEWOLF_API_KEYS: JSON.stringify({ 'viewer-key-123456': 'viewer', 'admin-key-1234567': 'admin' })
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

    // Genera una lezione privata e un errore provider fittizio per verificare la non-esposizione.
    await get('/api/status?q=%3Cscript%3Ex%3C%2Fscript%3E');

    // R1 (FASE 5.0, F-5.0-02): /api/ai/status richiede viewer. L'anonimo riceve
    // 401; i controlli di non-esposizione e aggregati girano sull'identita'
    // viewer autenticata (header x-lonewolf-key, fixture di test).
    const anonStatus = await get('/api/ai/status');
    check('C /api/ai/status anonimo -> 401 (R1)', anonStatus.status === 401);

    const viewerStatus = await get('/api/ai/status', { 'x-lonewolf-key': 'viewer-key-123456' });
    const anonBody = viewerStatus.body;
    check('C /api/ai/status viewer -> 200', viewerStatus.status === 200);
    check(
      'C status: nessuna lezione privata (campo memory items assente)',
      !anonBody.includes('"items"') && !anonBody.includes('"lesson"')
    );
    check(
      'C status: nessun identificativo di sessione (context assente)',
      !anonBody.includes('"sessions"') && !anonBody.includes('"activeSessions"')
    );
    check('C status: nessun lastError dei provider', !anonBody.includes('"lastError"'));
    check(
      'C status: aggregati necessari alla dashboard presenti',
      anonBody.includes('"mode"') && anonBody.includes('"totals"') && anonBody.includes('"memoryTotal"')
    );

    const anonDetail = await get('/api/ai/status/detail');
    check('C /api/ai/status/detail anonimo -> 401', anonDetail.status === 401);

    const viewerDetail = await get('/api/ai/status/detail', { 'x-lonewolf-key': 'viewer-key-123456' });
    check('C /api/ai/status/detail viewer -> 403', viewerDetail.status === 403);

    const adminDetail = await get('/api/ai/status/detail', { 'x-lonewolf-admin': ADMIN_TOKEN });
    check(
      'C /api/ai/status/detail admin -> 200 con dettaglio completo',
      adminDetail.status === 200 && adminDetail.body.includes('"context"')
    );

    // Il primo flush contiene solo 'retry:'; l'evento snapshot arriva nel flush successivo.
    const sse = await new Promise((resolve, reject) => {
      const req = http.get(`${BASE}/api/events`, { headers: { 'x-lonewolf-key': 'viewer-key-123456' } }, (res) => {
        let data = '';
        res.on('data', (c) => {
          data += c;
          if (data.includes('event:')) {
            res.destroy();
            resolve({ status: res.statusCode, body: data });
          }
        });
      });
      req.on('error', reject);
    });
    check(
      'C SSE singola connessione accettata (stream aperto)',
      sse.status === 200 && sse.body.includes('event: snapshot')
    );

    check(
      'C nessun segreto nel log del server',
      !serverOut.includes('viewer-key-123456') && !serverOut.includes(ADMIN_TOKEN)
    );
  } finally {
    server.kill('SIGTERM');
    await new Promise((resolve) => server.on('close', resolve));
  }

  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}
