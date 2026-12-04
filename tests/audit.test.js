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

console.log('--- A3: RECUPERO DA FILE TEMPORANEO CORROTTO (load/source) ---');

// Scrive un state.json.tmp con JSON esterno valido, checksum coerente con il
// payload e payload interno NON JSON.
function scriviTmpCorrotto(dir) {
  const payload = '{payload interno non json';
  fs.writeFileSync(
    path.join(dir, 'state.json.tmp'),
    JSON.stringify({ checksum: crypto.createHash('sha256').update(payload).digest('hex'), payload })
  );
}

// A3.1 Solo state.json.tmp corrotto (nessun state.json): il candidato e' il
// file temporaneo; la quarantena deve colpire il tmp e il load successivo non
// deve ripetere lo stesso recupero fallito.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-audit-tmp-'));
  scriviTmpCorrotto(dir);
  const out = childJson(
    `
    let verdict1 = null;
    let errore = null;
    try { verdict1 = persist.load().verdict; } catch (err) { errore = err.constructor.name; }
    const dopoPrimo = require('fs').readdirSync(process.env.DATA_DIR).filter((f) => f !== 'anchor.json').sort();
    const verdict2 = persist.load().verdict;
    const tmpResiduo = require('fs').existsSync(process.env.DATA_DIR + '/state.json.tmp');
    console.log(JSON.stringify({ verdict1, errore, dopoPrimo, verdict2, tmpResiduo }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'load#1 su tmp corrotto: verdict corrupt, nessuna eccezione',
    out.verdict1 === 'corrupt' && out.errore === null,
    `verdict=${out.verdict1}, errore=${out.errore}`
  );
  check(
    'il file temporaneo e messo in quarantena (state.json.tmp.corrupt-*)',
    out.dopoPrimo.some((f) => f.startsWith('state.json.tmp.corrupt-')) && out.tmpResiduo === false,
    out.dopoPrimo.join(', ')
  );
  check('load#2: non ripete il recupero fallito (verdict fresh)', out.verdict2 === 'fresh', `verdict=${out.verdict2}`);
}

// A3.2 state.json principale non valido + state.json.tmp con checksum esterno
// valido ma payload interno invalido: il primo load mette in quarantena il tmp
// (candidato selezionato); il main corrotto, ancora presente su disco, ottiene
// la SUA quarantena al load successivo (verdict 'corrupt', prova dedicata, mai
// lo stesso file ritentato); al terzo load nessun candidato corrotto resta
// selezionabile e nessuna prova viene sovrascritta.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-audit-main-'));
  fs.writeFileSync(path.join(dir, 'state.json'), '{json esterno non valido');
  scriviTmpCorrotto(dir);
  const out = childJson(
    `
    let verdict1 = null;
    let errore = null;
    try { verdict1 = persist.load().verdict; } catch (err) { errore = err.constructor.name; }
    const dopoPrimo = require('fs').readdirSync(process.env.DATA_DIR).sort();
    const verdict2 = persist.load().verdict;
    const dopoSecondo = require('fs').readdirSync(process.env.DATA_DIR).sort();
    const verdict3 = persist.load().verdict;
    console.log(JSON.stringify({ verdict1, errore, dopoPrimo, verdict2, dopoSecondo, verdict3 }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'main invalido + tmp corrotto: verdict corrupt, nessuna eccezione',
    out.verdict1 === 'corrupt' && out.errore === null,
    `verdict=${out.verdict1}, errore=${out.errore}`
  );
  check(
    'load#1: il tmp corrotto (candidato selezionato) viene messo in quarantena',
    out.dopoPrimo.some((f) => f.startsWith('state.json.tmp.corrupt-')) && !out.dopoPrimo.includes('state.json.tmp'),
    out.dopoPrimo.join(', ')
  );
  check(
    'load#2: il main corrotto ottiene una quarantena dedicata (mai ritentato)',
    out.verdict2 === 'corrupt' && out.dopoSecondo.some((f) => f.startsWith('state.json.corrupt-')),
    `verdict2=${out.verdict2}; ${out.dopoSecondo.join(', ')}`
  );
  check(
    'load#3: nessun candidato corrotto selezionabile (verdict fresh), prove intatte',
    out.verdict3 === 'fresh' &&
      out.dopoSecondo.some((f) => f.startsWith('state.json.corrupt-')) &&
      out.dopoSecondo.some((f) => f.startsWith('state.json.tmp.corrupt-')),
    `verdict3=${out.verdict3}`
  );
}

// A3.3 Nessuna sovrascrittura di prove: due file temporanei corrotti consecutivi
// producono DUE copie di quarantena distinte.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-audit-dup-'));
  scriviTmpCorrotto(dir);
  const out = childJson(
    `
    persist.load();
    // Si ricrea un tmp identico e si riesegue il load: la seconda quarantena
    // NON deve sovrascrivere la prima.
    const payload = '{payload interno non json';
    require('fs').writeFileSync(process.env.DATA_DIR + '/state.json.tmp', JSON.stringify({
      checksum: require('crypto').createHash('sha256').update(payload).digest('hex'),
      payload
    }));
    persist.load();
    const copie = require('fs').readdirSync(process.env.DATA_DIR).filter((f) => f.startsWith('state.json.tmp.corrupt-'));
    console.log(JSON.stringify({ copie: copie.length }));
  `,
    { DATA_DIR: dir }
  );
  check('due quarantene consecutive: nessuna prova sovrascritta', out.copie === 2, `copie=${out.copie}`);
}

// A3.4 NESSUNA REGRESSIONE nel recupero legittimo dal .tmp: uno stato valido
// lasciato solo nel file temporaneo viene ancora recuperato (verdict
// 'incomplete' con i dati ripristinati).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-audit-legit-'));
  const out = childJson(
    `
    persist.save();
    require('fs').renameSync(process.env.DATA_DIR + '/state.json', process.env.DATA_DIR + '/state.json.tmp');
    const r = persist.load();
    console.log(JSON.stringify({ verdict: r.verdict, haSecurity: Boolean(r.data && r.data.security) }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'recupero legittimo dal .tmp invariato (incomplete, dati ripristinati)',
    out.verdict === 'incomplete' && out.haSecurity === true,
    `verdict=${out.verdict}, security=${out.haSecurity}`
  );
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
