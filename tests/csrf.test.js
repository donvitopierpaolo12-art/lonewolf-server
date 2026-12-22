// TEST CSRF (Fase 3.2): token autenticato vincolato alla sessione.
//
// Copertura:
//  A. MODULO (processo corrente):
//     - token = HMAC-SHA256(segreto sessione, id sessione); segreto indipendente;
//     - verifica timing-safe su token errato/lunghezza diversa;
//     - rotazione: sessioni diverse -> segreti e token diversi;
//     - allowlist origini: loopback locale + CORS_ORIGIN configurato, mai '*'.
//  B. HTTP E2E (server reale) — CASI OBBLIGATORI:
//     - token MANCANTE su richiesta mutante a cookie -> 403;
//     - token ERRATO -> 403;
//     - token SCADUTO (sessione scaduta) -> 401 (sessione invalidata a valle);
//     - token di UN'ALTRA SESSIONE -> 403;
//     - richiesta CROSS-SITE (Origin/Referer esterni) -> 403;
//     - richieste via header x-lonewolf-* ESENTI da CSRF;
//     - token VALIDO -> operazione consentita;
//     - GET mai soggetti a CSRF;
//     - token mai nei cookie né negli eventi/risposte amministrative;
//     - nuovo login -> token ruotato (il vecchio token non vale più).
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

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ================= PARTE A: MODULO =================

const csrf = require('../src/auth/csrf');
const sessionModule = require('../src/auth/session');

console.log('--- A: MODULO CSRF ---');

const sessA = sessionModule.create({ role: 'viewer', keyHash: 'a'.repeat(64) });
const sessB = sessionModule.create({ role: 'viewer', keyHash: 'b'.repeat(64) });
const tokenA = csrf.tokenFor(sessionModule.resolve(sessA.token));
const tokenB = csrf.tokenFor(sessionModule.resolve(sessB.token));
check('A1 token generato (base64url, 43 caratteri)', /^[A-Za-z0-9_-]{43}$/.test(tokenA));
check('A2 token deterministico per la stessa sessione', csrf.tokenFor(sessionModule.resolve(sessA.token)) === tokenA);
check('A3 token DIVERSO per sessioni diverse (segreto indipendente)', tokenA !== tokenB);
check('A4 verifica: token corretto -> true', csrf.verify(sessionModule.resolve(sessA.token), tokenA) === true);
check('A5 verifica: token errato -> false', csrf.verify(sessionModule.resolve(sessA.token), tokenB) === false);
check(
  'A6 verifica: token di lunghezza diversa -> false',
  csrf.verify(sessionModule.resolve(sessA.token), 'corto') === false
);
check('A7 verifica: token mancante -> false', csrf.verify(sessionModule.resolve(sessA.token), '') === false);
check('A8 verifica: sessione assente -> false', csrf.verify(null, tokenA) === false);
check('A9 segreto NON esposto negli snapshot', !JSON.stringify(sessionModule.snapshot()).includes('secret'));

const listaOrigini = csrf.originiConsentite();
check(
  'A10 allowlist: loopback locale presente',
  listaOrigini.includes(`http://127.0.0.1:${require('../src/config').port}`)
);
check('A11 allowlist: MAI il carattere jolly *', !listaOrigini.includes('*'));
check('A12 origine esterna rifiutata dalla allowlist', csrf.origineConsentita('http://evil.example') === false);
check(
  'A13 origine loopback accettata',
  csrf.origineConsentita(`http://127.0.0.1:${require('../src/config').port}`) === true
);
check('A14 origine malformata rifiutata', csrf.origineConsentita('not-a-url') === false);
sessionModule.revokeAll();

// ================= INFRASTRUTTURA SERVER =================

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
          resolve({
            status: res.statusCode,
            body: data,
            setCookie: res.headers['set-cookie'] || [],
            headers: res.headers
          })
        );
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

function dataDirUnico(nome) {
  const dir = path.join(os.tmpdir(), `lw32-${nome}-${process.pid}-${Date.now()}`);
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
  child.kill('SIGKILL');
  throw new Error(`server su porta ${port} non raggiungibile`);
}

function primoCookie(setCookieHeaders) {
  return setCookieHeaders.length > 0 ? setCookieHeaders[0] : null;
}

function valoreCookie(cookieHeader) {
  return cookieHeader.slice(cookieHeader.indexOf('=') + 1).split(';')[0];
}

function cookieDaValore(token) {
  return { Cookie: `lw_session=${token}` };
}

async function fermagServer(child) {
  await new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', resolve);
    child.kill('SIGKILL');
    setTimeout(resolve, 3000).unref();
  });
}

const ADMIN = { 'x-lonewolf-admin': 'lw-admin-TEST' };

const PORTA = 43141;
const dirServer = dataDirUnico('e2e');
let server = null;

async function loginViewer(port) {
  const res = await request(port, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  if (res.status !== 200) throw new Error(`login viewer fallito: ${res.status}`);
  return {
    token: valoreCookie(primoCookie(res.setCookie)),
    csrf: JSON.parse(res.body).csrfToken
  };
}

async function parteB() {
  console.log('--- B: CSRF E2E — CASI OBBLIGATORI ---');
  server = await avviaServer({
    port: PORTA,
    dataDir: dirServer,
    envExtra: { CORS_ORIGIN: 'http://dashboard.example' }
  });
  const viewer = await loginViewer(PORTA);
  const cookie = cookieDaValore(viewer.token);

  // CASO 1: token MANCANTE.
  const senzaToken = await request(PORTA, 'POST', '/api/auth/logout', { headers: cookie, body: {} });
  check('B1 token CSRF MANCANTE su richiesta mutante a cookie -> 403', senzaToken.status === 403);

  // CASO 2: token ERRATO.
  const tokenErrato = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': 'token-completamente-errato' },
    body: {}
  });
  check('B2 token CSRF ERRATO -> 403', tokenErrato.status === 403);

  // CASO 3: token di UN'ALTRA SESSIONE.
  const altroLogin = await loginViewer(PORTA);
  check(
    'B3 token CSRF ruotato a ogni login (sessioni diverse -> token diversi)',
    altroLogin.csrf && altroLogin.csrf !== viewer.csrf
  );
  const tokenAltrui = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': altroLogin.csrf },
    body: {}
  });
  check('B4 token CSRF di UN\u2019ALTRA SESSIONE -> 403', tokenAltrui.status === 403);

  // CASO 4: richiesta CROSS-SITE (Origin esterna) con token ALTRIMENTI valido.
  const crossOrigin = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': viewer.csrf, Origin: 'http://evil.example' },
    body: {}
  });
  check('B5 richiesta CROSS-SITE (Origin esterna) -> 403', crossOrigin.status === 403);
  const crossReferer = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': viewer.csrf, Referer: 'https://evil.example/attacco' },
    body: {}
  });
  check('B6 richiesta CROSS-SITE (Referer esterno) -> 403', crossReferer.status === 403);
  const originNull = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': viewer.csrf, Origin: 'null' },
    body: {}
  });
  check('B7 Origin "null" (iframe sandbox) -> 403', originNull.status === 403);

  // CASO 5: token VALIDO + origine consentita -> operazione consentita.
  const valido = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookie, 'x-lonewolf-csrf': viewer.csrf, Origin: `http://127.0.0.1:${PORTA}` },
    body: {}
  });
  check('B8 token VALIDO + Origin consentita -> 200', valido.status === 200);
  check('B8 logout effettivo', (await request(PORTA, 'GET', '/api/auth/session', { headers: cookie })).status === 401);

  // Richieste via HEADER AUTH esenti da CSRF.
  const headerAuth = await request(PORTA, 'POST', '/api/security/keys/reload', {
    headers: { ...ADMIN, Origin: 'http://evil.example' },
    body: {}
  });
  check('B9 richiesta via header auth ESENTE da CSRF (anche con Origin esterna)', headerAuth.status === 200);

  const invalidHeaderViewer = await loginViewer(PORTA);
  const invalidHeaderCookie = cookieDaValore(invalidHeaderViewer.token);
  const invalidAdmin = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...invalidHeaderCookie, 'x-lonewolf-admin': 'invalid-admin', Origin: 'http://evil.example' },
    body: {}
  });
  check('B9a header admin invalido + cookie valido + Origin esterna -> 401', invalidAdmin.status === 401);
  const invalidKey = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...invalidHeaderCookie, 'x-lonewolf-key': 'invalid-key', Origin: 'http://evil.example' },
    body: {}
  });
  check('B9b header API key invalido + cookie valido + Origin esterna -> 401', invalidKey.status === 401);
  const sessionPreserved = await request(PORTA, 'GET', '/api/auth/session', { headers: invalidHeaderCookie });
  check('B9c header invalido non revoca la sessione cookie', sessionPreserved.status === 200);
  const unblockInvalid = await request(PORTA, 'POST', '/api/security/unblock', {
    headers: { ...invalidHeaderCookie, 'x-lonewolf-admin': 'invalid-admin', Origin: 'http://evil.example' },
    body: { ip: '127.0.0.1' }
  });
  check(
    'B9d header invalido su unblock raggiunge il limiter dedicato',
    unblockInvalid.status === 401 &&
      JSON.parse(unblockInvalid.body).error === 'Token amministratore mancante o non valido'
  );

  // GET mai soggetti a CSRF (sessione fresca: quella di viewer e' stata
  // revocata dal logout di B8).
  const getViewer = await loginViewer(PORTA);
  const getSenzaToken = await request(PORTA, 'GET', '/api/agents/governance', {
    headers: cookieDaValore(getViewer.token)
  });
  check('B10 GET con sessione senza CSRF -> mai bloccato', getSenzaToken.status === 200);
  const preflight = await request(PORTA, 'OPTIONS', '/api/auth/logout');
  check('B10 preflight OPTIONS mai bloccato', preflight.status === 204);
  const corsPreflight = await request(PORTA, 'OPTIONS', '/api/auth/logout', {
    headers: {
      Origin: 'http://dashboard.example',
      'Access-Control-Request-Method': 'POST',
      'Access-Control-Request-Headers': 'content-type,x-lonewolf-csrf'
    }
  });
  check('B10 CORS preflight OPTIONS -> 204', corsPreflight.status === 204);
  check(
    'B10 CORS preflight allows x-lonewolf-csrf',
    String(corsPreflight.headers['access-control-allow-headers'] || '')
      .toLowerCase()
      .includes('x-lonewolf-csrf')
  );

  // Token CSRF MAI nei cookie (solo nel corpo della risposta).
  const relogin = await loginViewer(PORTA);
  const setCookieLogin = primoCookie(
    await request(PORTA, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } }).then((r) => r.setCookie)
  );
  check(
    'B11 token CSRF MAI emesso come cookie',
    setCookieLogin && !setCookieLogin.includes(relogin.csrf) && !setCookieLogin.includes('csrf')
  );

  // Riacquisto del token senza re-login (endpoint di lettura).
  const ricambio = await request(PORTA, 'GET', '/api/auth/csrf', { headers: cookieDaValore(relogin.token) });
  check(
    'B12 GET /api/auth/csrf -> token corrente',
    ricambio.status === 200 && JSON.parse(ricambio.body).csrfToken === relogin.csrf
  );
  check('B12 GET /api/auth/csrf anonimo -> 401', (await request(PORTA, 'GET', '/api/auth/csrf')).status === 401);

  // Client non-browser (nessun Origin/Referer): token valido accettato.
  const curlStyle = await request(PORTA, 'POST', '/api/auth/logout', {
    headers: { ...cookieDaValore(relogin.token), 'x-lonewolf-csrf': relogin.csrf },
    body: {}
  });
  check('B13 client senza Origin/Referer con token valido -> 200', curlStyle.status === 200);

  // Il token scaduto viene trattato come sessione scaduta (401 a valle).
  check(
    'B14 sessione gia\u2019 revocata: richieste successive -> 401 (non 403)',
    (await request(PORTA, 'POST', '/api/auth/logout', { headers: cookieDaValore(relogin.token), body: {} })).status ===
      401
  );
}

async function parteC() {
  console.log('--- C: TOKEN SCADUTO (sessione scaduta, SESSION_TTL_MS=1200) ---');
  const dirC = dataDirUnico('ttl');
  const serverC = await avviaServer({
    port: 43142,
    dataDir: dirC,
    envExtra: { SESSION_TTL_MS: '1200', SESSION_IDLE_MS: '1200' }
  });
  try {
    const viewer = await loginViewer(43142);
    await sleep(1500);
    const scaduto = await request(43142, 'POST', '/api/auth/logout', {
      headers: { ...cookieDaValore(viewer.token), 'x-lonewolf-csrf': viewer.csrf },
      body: {}
    });
    check('C1 token CSRF di sessione SCADUTA -> 401 (sessione invalidata)', scaduto.status === 401);
    const nuovoLogin = await loginViewer(43142);
    check('C2 nuovo login dopo la scadenza -> operativo', nuovoLogin.token !== viewer.token);
  } finally {
    await fermagServer(serverC);
    fs.rmSync(dirC, { recursive: true, force: true });
  }
}

(async () => {
  try {
    await parteB();
  } catch (err) {
    check('parte B completata senza errori', false, err.message);
  }
  try {
    await parteC();
  } catch (err) {
    check('parte C completata senza errori', false, err.message);
  }
  await fermagServer(server);
  fs.rmSync(dirServer, { recursive: true, force: true });
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
