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

// Parser puri letti dalla configurazione reale (non enumerati ma accessibili).
const config = require('../src/config');
const { strictInt, parseMaxRetriesEnv, parseMaxSessions, parseTrustProxy, parseMaxPayloadBytes } = config;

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

const badSessions = runNode(LOAD_RETRIES, { AI_MAX_SESSIONS: 'abc' });
check(
  'avvio con AI_MAX_SESSIONS=abc INTERROTTO',
  badSessions.code !== 0 && /AI_MAX_SESSIONS non valido/.test(badSessions.out)
);
const badPort = runNode("require('./src/config')", { PORT: '70000' });
check('avvio con PORT=70000 INTERROTTO (range 1-65535)', badPort.code !== 0 && /PORT non valido/.test(badPort.out));
const goodPort = runNode("process.stdout.write(String(require('./src/config').port))", { PORT: '3000' });
check('avvio con PORT=3000 -> 3000', goodPort.code === 0 && goodPort.out.trim() === '3000');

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
async function serverBootOk() {
  const child = spawn(process.execPath, ['server.js'], {
    env: {
      ...process.env,
      AI_MAX_RETRIES: '0',
      ADMIN_TOKEN: 'lw-admin-TEST',
      PORT: '3892',
      DATA_DIR: '/tmp/lw17-boot-config'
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

serverBootOk()
  .then(({ up, exitCode }) => {
    check(
      'server con AI_MAX_RETRIES=0 si avvia, risponde e si arresta pulito',
      up === true && exitCode === 0,
      `up=${up} exit=${exitCode}`
    );
    console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
    process.exit(failed > 0 ? 1 : 0);
  })
  .catch((err) => {
    console.error('ERRORE TEST:', err.message);
    process.exit(1);
  });
