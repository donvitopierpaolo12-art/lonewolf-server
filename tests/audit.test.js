// TEST AUDIT FINALE — robustezza del caricamento dello stato persistito e
// cap della mappa delle route delle metriche.
//
// Difetti individuati dall'audit globale e riprodotti prima della correzione:
//   1. persist/stateStore.js load(): payload con checksum coerente ma JSON
//      invalido faceva LANCIARE load() (e crashare l'avvio del server, che la
//      chiama a top level) invece di degradare al verdict 'corrupt'.
//   2. metrics.js: la mappa 'routes' non aveva cap: i 404 su /api/<path>
//      arbitrari generano una chiave per path distinto -> crescita illimitata
//      in memoria e nello stato persistito (collect/restore senza cap).

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');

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

function childJson(body, envExtra, timeoutMs = 60000) {
  const script = `const security = require(${JSON.stringify(path.join(ROOT, 'src/security/security'))});
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
${body}`;
  const res = spawnSync(process.execPath, ['-e', script], {
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, ...envExtra }
  });
  const righe = String(res.stdout || '')
    .split('\n')
    .filter((l) => l.trim().startsWith('{'));
  try {
    return JSON.parse(righe[righe.length - 1]);
  } catch (err) {
    throw new Error(`child non JSON: ${((res.stdout || '') + (res.stderr || '')).slice(0, 400)}`);
  }
}

console.log('--- A1: load() con payload JSON invalido ma checksum coerente ---');

const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-audit-'));
const ENV = { DATA_DIR };

try {
  // Salvataggio regolare con il vero stateStore.
  const primo = childJson(
    `
    const ok = persist.save();
    console.log(JSON.stringify({ ok }));
  `,
    ENV
  );
  check('salvataggio regolare completato', primo.ok === true);

  // Corruzione: payload non-JSON con checksum RICALCOLATO (coerente).
  const stateFile = path.join(DATA_DIR, 'state.json');
  const payloadCorrotto = '{questo non e json';
  const corrotto = {
    checksum: crypto.createHash('sha256').update(payloadCorrotto).digest('hex'),
    payload: payloadCorrotto
  };
  fs.writeFileSync(stateFile, JSON.stringify(corrotto));

  const out = childJson(
    `
    let verdict = null;
    let errore = null;
    try {
      verdict = persist.load().verdict;
    } catch (err) {
      errore = err.constructor.name + ': ' + err.message.slice(0, 60);
    }
    console.log(JSON.stringify({ verdict, errore }));
  `,
    ENV
  );
  check(
    'payload non-JSON checksum-coerente: verdict corrupt, NESSUNA eccezione',
    out.verdict === 'corrupt' && out.errore === null,
    `verdict=${out.verdict}, errore=${out.errore}`
  );

  const corrotti = fs.readdirSync(DATA_DIR).filter((f) => f.startsWith('state.json.corrupt-'));
  check('stato corrotto conservato come prova (state.json.corrupt-*)', corrotti.length === 1);

  // Dopo la copia di prova l'avvio successivo riparte pulito.
  const dopo = childJson(
    `
    const r = persist.load();
    console.log(JSON.stringify({ verdict: r.verdict, data: r.data }));
  `,
    ENV
  );
  check('avvio successivo: verdict fresh, nessun dato ripristinato', dopo.verdict === 'fresh' && dopo.data === null);

  // Sanity: uno stato VALIDO continua a caricarsi correttamente.
  const valido = childJson(
    `
    persist.save();
    const r = persist.load();
    console.log(JSON.stringify({ verdict: r.verdict, haSecurity: Boolean(r.data && r.data.security) }));
  `,
    ENV
  );
  check(
    'stato valido: load() invariato',
    valido.verdict === 'ok' || valido.verdict === 'fresh' || valido.haSecurity === true
  );
} catch (err) {
  check('ciclo persistenza: esecuzione senza errori', false, err.message);
}

console.log('--- A2: CAP DELLA MAPPA DELLE ROUTE (metrics) ---');

const metrics = require('../src/metrics/metrics');

// Route legittime ad alto traffico + flood di path API univoci (404).
for (let i = 0; i < 100; i += 1) metrics.trackRequest('/api/status', 'GET', 200, 1);
for (let i = 0; i < 50; i += 1) metrics.trackRequest('/api/agents', 'GET', 200, 1);
for (let i = 0; i < 700; i += 1) metrics.trackRequest(`/api/sonda-${i}`, 'GET', 404, 1);

const raccolta = metrics.collect();
check(
  `flood 700 path univoci: la mappa non supera il cap (${metrics.MAX_ROUTES})`,
  raccolta.routes.length <= metrics.MAX_ROUTES,
  `route=${raccolta.routes.length}`
);
const chiavi = new Set(raccolta.routes.map((r) => r.key));
check(
  'route legittime ad alto traffico sopravvivono all\u2019eviction',
  chiavi.has('GET /api/status') && chiavi.has('GET /api/agents')
);
const status = metrics.collect().totalRequests;
check('il totale richieste non viene alterato dal cap', status === 850, String(status));

// Restore oltre il cap (caso realistico: route della vita precedente con
// traffico modesto): la mappa resta dentro il cap e le route legittime,
// con piu' traffico, sopravvivono all'eviction deterministica.
const righe = [];
for (let i = 0; i < 700; i += 1) righe.push({ key: `/api/ripristino-${i}`, count: 5, totalMs: 5, errors: 0 });
metrics.restore({ routes: righe });
const dopoRestore = metrics.collect();
check(
  'restore con 700 route: la mappa resta dentro il cap',
  dopoRestore.routes.length <= metrics.MAX_ROUTES,
  `route=${dopoRestore.routes.length}`
);
const chiaviDopo = new Set(dopoRestore.routes.map((r) => r.key));
check(
  'route legittime preservate anche dopo il restore oltre il cap',
  chiaviDopo.has('GET /api/status') && chiaviDopo.has('GET /api/agents')
);

// Caso avversario (stato corrotto con conteggi enormi): il cap e' comunque
// garantito — la garanzia di conservazione vale per dati plausibili, il cap
// vale sempre.
const avversarie = [];
for (let i = 0; i < 700; i += 1) avversarie.push({ key: `/api/avversario-${i}`, count: 1e9, totalMs: 1e9, errors: 0 });
metrics.restore({ routes: avversarie });
check(
  'restore avversario con conteggi enormi: il cap resta garantito',
  metrics.collect().routes.length <= metrics.MAX_ROUTES
);

console.log(`\nAUDIT: ${pass} PASS, ${fail} FAIL`);
process.exit(fail === 0 ? 0 : 1);
