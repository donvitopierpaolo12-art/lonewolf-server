// TEST CONFIGURAZIONE (Fase 17): parser rigorosi, fail-fast e avvio reale.
// Copre:
//  - AI_MAX_RETRIES: assente -> 2; "0" -> 0 (MAI trasformato in default);
//    range 0-10; rifiuto di negativi, decimali, stringhe non numeriche;
//  - parser condiviso strictInt (zero preservato, range, fail-fast);
//  - TRUST_PROXY ('false' non diventa una subnet Express), MAX_PAYLOAD_BYTES;
//  - AI_MAX_SESSIONS (Fase 14): assente -> 200, valori non validi rifiutati;
//  - AVVIO REALE del processo: server.js parte con configurazioni valide e
//    viene INTERROTTO con errore chiaro da configurazioni non valide.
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
const os = require('os');
const path = require('path');

// Parser puri letti dalla configurazione reale (non enumerati ma accessibili).
const config = require('../src/config');
const { strictInt, parseMaxRetriesEnv, parseMaxSessions, parseTrustProxy, parseMaxPayloadBytes, parseProvidersEnv } =
  config;

function throwsWith(fn, pattern) {
  try {
    fn();
    return false;
  } catch (err) {
    return pattern.test(err.message);
  }
}

function runNode(script, env) {
  const res = spawnSync(process.execPath, ['-e', script], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 20000
  });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

const LOAD_RETRIES = "process.stdout.write(String(require('./src/config').ai.maxRetries))";

console.log('--- STRICTINT (parser condiviso) ---');
check('assente -> default', strictInt('X', undefined, { def: 7, min: 0, max: 10 }) === 7);
check('stringa vuota -> default', strictInt('X', '', { def: 7, min: 0, max: 10 }) === 7);
check('soli spazi -> default', strictInt('X', '   ', { def: 7, min: 0, max: 10 }) === 7);
check('zero esplicito -> 0 (MAI default)', strictInt('X', '0', { def: 7, min: 0, max: 10 }) === 0);
check('valore minimo accettato', strictInt('X', '0', { def: 7, min: 0, max: 10 }) === 0);
check('valore massimo accettato', strictInt('X', '10', { def: 7, min: 0, max: 10 }) === 10);
check(
  'negativo rifiutato',
  throwsWith(() => strictInt('X', '-1', { def: 7, min: 0, max: 10 }), /non è un numero intero/)
);
check(
  'decimale rifiutato',
  throwsWith(() => strictInt('X', '1.5', { def: 7, min: 0, max: 10 }), /non è un numero intero/)
);
check(
  'stringa non numerica rifiutata',
  throwsWith(() => strictInt('X', 'abc', { def: 7, min: 0, max: 10 }), /non è un numero intero/)
);
check(
  'oltre il massimo rifiutato',
  throwsWith(() => strictInt('X', '11', { def: 7, min: 0, max: 10 }), /fuori dal range/)
);
check(
  'notazione esponenziale rifiutata',
  throwsWith(() => strictInt('X', '1e2', { def: 7, min: 0, max: 10 }), /non è un numero intero/)
);

console.log('--- AI_MAX_RETRIES (0 DEVE restare 0) ---');
check('assente -> 2 (default)', parseMaxRetriesEnv(undefined) === 2);
check('"0" -> 0', parseMaxRetriesEnv('0') === 0);
check('"1" -> 1', parseMaxRetriesEnv('1') === 1);
check('"2" -> 2', parseMaxRetriesEnv('2') === 2);
check('"10" -> 10 (massimo)', parseMaxRetriesEnv('10') === 10);
check(
  '"-1" rifiutato',
  throwsWith(() => parseMaxRetriesEnv('-1'), /AI_MAX_RETRIES non valido/)
);
check(
  '"1.5" rifiutato',
  throwsWith(() => parseMaxRetriesEnv('1.5'), /AI_MAX_RETRIES non valido/)
);
check(
  '"abc" rifiutato',
  throwsWith(() => parseMaxRetriesEnv('abc'), /AI_MAX_RETRIES non valido/)
);
check(
  '"11" rifiutato (oltre il limite)',
  throwsWith(() => parseMaxRetriesEnv('11'), /fuori dal range/)
);
check('stringa vuota -> default 2 (documentato)', parseMaxRetriesEnv('') === 2);

console.log('--- TRUST_PROXY / MAX_PAYLOAD_BYTES ---');
check("TRUST_PROXY 'true' -> 'loopback'", parseTrustProxy('true') === 'loopback');
check("TRUST_PROXY 'false' -> false (non una subnet Express)", parseTrustProxy('false') === false);
check("TRUST_PROXY '0' -> false", parseTrustProxy('0') === false);
check('TRUST_PROXY assente -> false', parseTrustProxy(undefined) === false);
check("TRUST_PROXY '2' -> 2 (numero di hop)", parseTrustProxy('2') === 2);
check('TRUST_PROXY subnet -> passthrough', parseTrustProxy('10.0.0.0/8') === '10.0.0.0/8');

console.log('--- TRUST_PROXY (Fase 17.1): CIDR IPv4/IPv6 e rifiuto valori arbitrari ---');
check("'1' -> 1 (hop)", parseTrustProxy('1') === 1);
check('soli spazi -> false (trattati come vuota)', parseTrustProxy('   ') === false);
check("keyword Express 'uniquelocal' -> passthrough", parseTrustProxy('uniquelocal') === 'uniquelocal');
check("keyword Express 'linklocal' -> passthrough", parseTrustProxy('linklocal') === 'linklocal');
check('CIDR IPv4 valido -> passthrough', parseTrustProxy('192.168.0.0/16') === '192.168.0.0/16');
check('IP IPv4 senza prefisso -> passthrough', parseTrustProxy('10.0.0.1') === '10.0.0.1');
check('lista CIDR IPv4 -> passthrough', parseTrustProxy('10.0.0.0/8, 172.16.0.0/12') === '10.0.0.0/8, 172.16.0.0/12');
check('CIDR IPv6 valido -> passthrough', parseTrustProxy('2001:db8::/32') === '2001:db8::/32');
check('IPv6 senza prefisso -> passthrough', parseTrustProxy('::1') === '::1');
check(
  'IPv4-mapped IPv6 con prefisso -> passthrough',
  parseTrustProxy('::ffff:192.168.0.1/112') === '::ffff:192.168.0.1/112'
);
check(
  'prefisso IPv4 > 32 rifiutato (fail-fast)',
  throwsWith(() => parseTrustProxy('10.0.0.0/33'), /TRUST_PROXY non valido/)
);
check(
  'prefisso IPv6 > 128 rifiutato',
  throwsWith(() => parseTrustProxy('2001:db8::/129'), /TRUST_PROXY non valido/)
);
check(
  'ottetto > 255 rifiutato',
  throwsWith(() => parseTrustProxy('999.0.0.0/8'), /TRUST_PROXY non valido/)
);
check(
  'prefisso non numerico rifiutato',
  throwsWith(() => parseTrustProxy('10.0.0.0/abc'), /TRUST_PROXY non valido/)
);
check(
  'valore arbitrario rifiutato (prima passava a Express silenziosamente)',
  throwsWith(() => parseTrustProxy('abc'), /TRUST_PROXY non valido/)
);
check(
  "maiusscolo 'True' rifiutato (non e' un valore ammesso)",
  throwsWith(() => parseTrustProxy('True'), /TRUST_PROXY non valido/)
);
check(
  'lista con token non valido rifiutata',
  throwsWith(() => parseTrustProxy('10.0.0.0/8, pippo'), /TRUST_PROXY non valido/)
);
check(
  'IPv6 malformato rifiutato',
  throwsWith(() => parseTrustProxy('2001:zz::/32'), /TRUST_PROXY non valido/)
);
check('payload assente -> 100kb', parseMaxPayloadBytes(undefined) === '100kb');
check("payload '1mb' accettato", parseMaxPayloadBytes('1MB') === '1mb');
check("payload '512b' accettato", parseMaxPayloadBytes('512b') === '512b');
check(
  'payload senza unità rifiutato',
  throwsWith(() => parseMaxPayloadBytes('100'), /MAX_PAYLOAD_BYTES non valido/)
);
check(
  'payload non numerico rifiutato',
  throwsWith(() => parseMaxPayloadBytes('grande'), /MAX_PAYLOAD_BYTES non valido/)
);

console.log('--- AI_MAX_SESSIONS (regressione Fase 14) ---');
check('assente -> 200', parseMaxSessions(undefined).ok === true && parseMaxSessions(undefined).value === 200);
check(
  '1 / 200 / 10000 accettati',
  ['1', '200', '10000'].every((v) => parseMaxSessions(v).ok)
);
check(
  '-1 / 0 / 1.5 / abc / 10001 rifiutati',
  ['-1', '0', '1.5', 'abc', '10001'].every((v) => !parseMaxSessions(v).ok)
);

console.log('--- AI_PROVIDERS (Fase 17.1): fail-fast rigoroso ---');
const PROVIDER_VALIDO = JSON.stringify([
  {
    name: 'p1',
    type: 'openai-compatible',
    baseUrl: 'https://api.esempio.com/v1',
    model: 'm',
    apiKeyEnv: 'LONEWOLF_TEST_KEY',
    timeoutMs: 500,
    maxRetries: 2,
    costPer1kInput: 0.5,
    costPer1kOutput: 1,
    enabled: true
  }
]);
check('configurazione valida accettata', parseProvidersEnv(PROVIDER_VALIDO)[0].name === 'p1');
check('variabile assente -> [] (modalita\u0300 deterministica)', parseProvidersEnv(undefined).length === 0);
check('variabile vuota -> []', parseProvidersEnv('').length === 0);
check('soli spazi -> []', parseProvidersEnv('   ').length === 0);
check('array vuoto accettato', parseProvidersEnv('[]').length === 0);
check(
  'configurazione con SOLO campi obbligatori accettata',
  parseProvidersEnv('[{"name":"p","baseUrl":"http://10.0.0.5:8000","model":"m"}]').length === 1
);
check(
  'costo zero esplicito accettato',
  parseProvidersEnv(
    '[{"name":"p","baseUrl":"http://10.0.0.5:8000","model":"m","costPer1kInput":0,"costPer1kOutput":0}]'
  )[0].costPer1kInput === 0
);

const providerNonValidi = [
  ['{non-json', 'JSON malformato (prima diventava silenziosamente "nessun provider")'],
  ['{"name":"p1"}', 'oggetto invece di array'],
  ['"p1"', 'stringa invece di array'],
  ['[null]', 'elemento nullo'],
  ['["p1"]', 'elemento stringa invece di oggetto'],
  ['[{}]', 'campo obbligatorio "name" mancante'],
  ['[{"name":""}]', '"name" vuoto'],
  ['[{"name":"p1"}]', 'campo obbligatorio "baseUrl" mancante'],
  ['[{"name":"p1","baseUrl":"https://x.it"}]', 'campo obbligatorio "model" mancante'],
  ['[{"name":"p1","baseUrl":"ftp://x.it","model":"m"}]', 'protocollo non http/https'],
  ['[{"name":"p1","baseUrl":"non-e-un-url","model":"m"}]', 'baseUrl non e\u0300 un URL'],
  [
    '[{"name":"p1","baseUrl":"https://x.it","model":"m"},{"name":"p1","baseUrl":"https://y.it","model":"m"}]',
    'nome provider duplicato'
  ],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":-1}]', 'timeoutMs negativo'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":1.5}]', 'timeoutMs decimale'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":"500"}]', 'timeoutMs stringa'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":50}]', 'timeoutMs sotto il minimo (100)'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":600001}]', 'timeoutMs sopra il massimo (600000)'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","maxRetries":-1}]', 'maxRetries negativo'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","maxRetries":1.5}]', 'maxRetries decimale'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","maxRetries":11}]', 'maxRetries oltre il limite (10)'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","costPer1kInput":-0.5}]', 'costo input negativo'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","costPer1kInput":"0.5"}]', 'costo input stringa'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","costPer1kOutput":1e400}]', 'costo output Infinity (1e400)'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","costPer1kOutput":-1}]', 'costo output negativo'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","enabled":"si"}]', 'enabled non booleano'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","type":7}]', 'type non stringa'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","apiKeyEnv":""}]', 'apiKeyEnv vuoto']
];
for (const [raw, label] of providerNonValidi) {
  check(
    `rifiutato (fail-fast): ${label}`,
    throwsWith(() => parseProvidersEnv(raw), /^AI_PROVIDERS non valida/)
  );
}
check(
  'nessun segreto nei messaggi di errore (mai valori di variabili d\u2019ambiente)',
  (() => {
    try {
      parseProvidersEnv(
        '[{"name":"p1","baseUrl":"https://x.it","model":"m","apiKeyEnv":"LONEWOLF_SUPER_SECRET_VAR","timeoutMs":1.5}]'
      );
      return false;
    } catch (err) {
      return (
        /timeoutMs non valido/.test(err.message) &&
        !err.message.includes('SECRET') &&
        !err.message.includes('LONEWOLF_SUPER')
      );
    }
  })()
);

console.log('--- AVVIO REALE DEL PROCESSO (config letta da src/config) ---');
const zero = runNode(LOAD_RETRIES, { AI_MAX_RETRIES: '0' });
check(
  'avvio con AI_MAX_RETRIES=0 -> valore 0 conservato',
  zero.code === 0 && zero.out.trim() === '0',
  `out=${zero.out.trim().slice(0, 20)}`
);
const two = runNode(LOAD_RETRIES, { AI_MAX_RETRIES: '2' });
check('avvio con AI_MAX_RETRIES=2 -> 2', two.code === 0 && two.out.trim() === '2');
const ten = runNode(LOAD_RETRIES, { AI_MAX_RETRIES: '10' });
check('avvio con AI_MAX_RETRIES=10 -> 10', ten.code === 0 && ten.out.trim() === '10');

const invalidCases = [
  ['-1', 'negativo'],
  ['1.5', 'decimale'],
  ['abc', 'non numerico'],
  ['11', 'oltre il limite']
];
for (const [value, label] of invalidCases) {
  const res = runNode(LOAD_RETRIES, { AI_MAX_RETRIES: value });
  check(
    `avvio con AI_MAX_RETRIES=${value} (${label}) INTERROTTO con errore chiaro`,
    res.code !== 0 && /AI_MAX_RETRIES non valido/.test(res.out)
  );
}

// AVVIO REALE con AI_PROVIDERS valide e non valide (Fase 17.1).
const LOAD_PROVIDERS = "process.stdout.write(String(require('./src/config').ai.providers.length))";
const provOk = runNode(LOAD_PROVIDERS, { AI_PROVIDERS: PROVIDER_VALIDO });
check(
  'avvio con AI_PROVIDERS valida -> 1 provider caricato',
  provOk.code === 0 && provOk.out.trim() === '1',
  `out=${provOk.out.trim().slice(0, 20)}`
);
const provEmpty = runNode(LOAD_PROVIDERS, { AI_PROVIDERS: '[]' });
check(
  'avvio con AI_PROVIDERS="[]" -> 0 provider (nessun errore)',
  provEmpty.code === 0 && provEmpty.out.trim() === '0'
);
for (const [raw, label] of [
  ['{non-json', 'JSON malformato'],
  ['{"name":"p1"}', 'non-array'],
  ['[{"name":"p1","baseUrl":"https://x.it","model":"m","timeoutMs":1.5}]', 'timeoutMs decimale'],
  [
    '[{"name":"p1","baseUrl":"https://x.it","model":"m"},{"name":"p1","baseUrl":"https://y.it","model":"m"}]',
    'nome duplicato'
  ]
]) {
  const res = runNode(LOAD_PROVIDERS, { AI_PROVIDERS: raw });
  check(
    `avvio con AI_PROVIDERS non valida (${label}) INTERROTTO con errore chiaro`,
    res.code !== 0 && /AI_PROVIDERS non valida/.test(res.out)
  );
}

const badSessions = runNode(LOAD_RETRIES, { AI_MAX_SESSIONS: 'abc' });
check(
  'avvio con AI_MAX_SESSIONS=abc INTERROTTO',
  badSessions.code !== 0 && /AI_MAX_SESSIONS non valido/.test(badSessions.out)
);
const badPort = runNode("require('./src/config')", { PORT: '70000' });
check('avvio con PORT=70000 INTERROTTO (range 1-65535)', badPort.code !== 0 && /PORT non valido/.test(badPort.out));
const goodPort = runNode("process.stdout.write(String(require('./src/config').port))", { PORT: '3000' });
check('avvio con PORT=3000 -> 3000', goodPort.code === 0 && goodPort.out.trim() === '3000');

console.log('--- HOST (Fase 1-bis: bind sicuro di default) ---');
const hostDefault = runNode("process.stdout.write(String(require('./src/config').host))", {});
check(
  'HOST non configurato -> 127.0.0.1 (solo loopback, non raggiungibile dalla rete)',
  hostDefault.code === 0 && hostDefault.out.trim() === '127.0.0.1'
);
const hostExplicit = runNode("process.stdout.write(String(require('./src/config').host))", { HOST: '192.168.1.50' });
check(
  'HOST esplicitamente configurato -> valore rispettato',
  hostExplicit.code === 0 && hostExplicit.out.trim() === '192.168.1.50'
);
const hostAll = runNode("process.stdout.write(String(require('./src/config').host))", { HOST: '0.0.0.0' });
check(
  'HOST=0.0.0.0 esplicito -> rispettato (scelta consapevole, mai implicita)',
  hostAll.code === 0 && hostAll.out.trim() === '0.0.0.0'
);

console.log('--- AVVIO REALE DEL SERVER (server.js) ---');
const serverFail = spawnSync(process.execPath, ['server.js'], {
  env: { ...process.env, AI_MAX_RETRIES: '-1', PORT: '3891' },
  encoding: 'utf8',
  timeout: 20000
});
check(
  'server con AI_MAX_RETRIES=-1 NON si avvia (fail-fast con messaggio chiaro)',
  serverFail.status !== 0 && /AI_MAX_RETRIES non valido/.test((serverFail.stdout || '') + (serverFail.stderr || ''))
);

// Avvio con configurazione valida: il server deve rispondere e arrestarsi pulito.
function dataDirTemp(nome) {
  return path.join(os.tmpdir(), nome);
}

async function serverBootOk() {
  const child = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      AI_MAX_RETRIES: '0',
      ADMIN_TOKEN: 'lw-admin-TEST',
      PORT: '3892',
      DATA_DIR: dataDirTemp('lw17-boot-config')
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let out = '';
  child.stdout.on('data', (c) => (out += c));
  child.stderr.on('data', (c) => (out += c));
  const up = await new Promise((resolve) => {
    let attempts = 0;
    const timer = setInterval(() => {
      attempts += 1;
      const http = require('http');
      const req = http.get('http://127.0.0.1:3892/api/status', (res) => {
        res.resume();
        clearInterval(timer);
        resolve(true);
      });
      req.on('error', () => {
        if (attempts > 50) {
          clearInterval(timer);
          resolve(false);
        }
      });
    }, 100);
  });
  let exitCode = null;
  child.on('close', (code) => (exitCode = code));
  child.kill('SIGTERM');
  await new Promise((resolve) => {
    const t = setInterval(() => {
      if (exitCode !== null) {
        clearInterval(t);
        resolve();
      }
    }, 50);
    setTimeout(() => {
      clearInterval(t);
      resolve();
    }, 5000);
  });
  return { up, exitCode, out };
}

// Porta gia' occupata: errore GESTITO (non crash silenzioso) e messaggio chiaro.
// Il secondo processo esce DA SOLO con errore esplicito: nessun kill necessario.
async function portaGiaOccupata() {
  const primo = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      ADMIN_TOKEN: 'lw-admin-TEST',
      HOST: '127.0.0.1',
      PORT: '3894',
      DATA_DIR: dataDirTemp('lw17-porta-1')
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  const su = await new Promise((resolve) => {
    let tentativi = 0;
    const timer = setInterval(() => {
      tentativi += 1;
      const http = require('http');
      const req = http.get('http://127.0.0.1:3894/api/status', (res) => {
        res.resume();
        clearInterval(timer);
        resolve(true);
      });
      req.on('error', () => {
        if (tentativi > 50) {
          clearInterval(timer);
          resolve(false);
        }
      });
    }, 100);
  });
  const secondo = spawnSync(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      ADMIN_TOKEN: 'lw-admin-TEST',
      HOST: '127.0.0.1',
      PORT: '3894',
      DATA_DIR: dataDirTemp('lw17-porta-2')
    },
    encoding: 'utf8',
    timeout: 20000
  });
  primo.kill('SIGTERM');
  await new Promise((r) => primo.on('close', r));
  return {
    su,
    codiceSecondo: secondo.status,
    out: (secondo.stdout || '') + (secondo.stderr || '')
  };
}

serverBootOk()
  .then(({ up, exitCode }) => {
    check(
      'server con AI_MAX_RETRIES=0 si avvia, risponde e si arresta pulito',
      up === true && exitCode === 0,
      `up=${up} exit=${exitCode}`
    );
    return portaGiaOccupata();
  })
  .then(({ su, codiceSecondo, out }) => {
    check(
      'porta gia occupata: il secondo processo esce con errore gestito e messaggio chiaro',
      su === true && codiceSecondo !== 0 && /Porta 3894 gi\u00e0 in uso/.test(out),
      `su=${su} exit=${codiceSecondo}`
    );
    console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch((err) => {
    console.error('ERRORE TEST:', err.message);
    process.exit(1);
  });
