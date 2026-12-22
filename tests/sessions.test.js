// TEST SESSIONI WEB (Fase 3.1): autenticazione a cookie per il Control Center.
//
// Copertura:
//  A. MODULO (processo corrente, senza server):
//     - create/resolve: token 32 byte, hash-only in memoria, metadati corretti;
//     - revoca per token / id mascherato / globale;
//     - invalidazione a catena: revokeForKeyHash e revokeForInactiveKeys;
//     - cookieHeader: HttpOnly, SameSite=Strict, Path=/, Max-Age; nessun Secure
//       in locale; parser cookie tollerante (header assente/malformato).
//  B. HTTP E2E login/logout (server reale):
//     - credenziali mancanti/errate -> 401 (mai 500);
//     - login valido -> cookie HttpOnly, SameSite=Strict, Path=/, Max-Age 12h,
//       NESSUN attributo Secure in locale, NESSUN token nel corpo della risposta;
//     - sessione usata su endpoint protetti (RBAC rispettato: viewer resta viewer);
//     - rotazione post-login: il vecchio cookie presentato al login viene
//       revocato (session fixation impedita);
//     - logout: revoca individuale + cookie azzerato;
//     - revoca individuale admin, revoca globale admin;
//     - invalidazione delle sessioni alla revoca della chiave API usata al login;
//     - elenco admin: solo id mascherati (formato sess-<hex>), mai il token;
//     - SESSION_SECURE=true (subprocess): il cookie porta l'attributo Secure.
//  C. TTL: inattivita' (sessione toccata da attivita' ma oltre idle) e TTL
//     assoluto (sessione attiva ma oltre la vita massima).
//  D. Limite di sessioni: oltre SESSION_MAX la meno recentemente utilizzata
//     viene rimossa (evict deterministico).
//  E. RIavvio = invalidazione globale: nessuna sessione sopravvive al processo
//     (kill + respawn, nessuna asserzione di segnale: compatibile Windows).
//  F. LIMITER DI LOGIN: fallimenti ripetuti -> blocco temporaneo per IP
//     (anche con credenziali valide), altri endpoint non impattati.
//
// Nessuna suite qui assere l'arresto grazioso via SIGTERM: compatibile sia
// con Ubuntu sia con Windows (Node 20/22).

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
const net = require('net');
const os = require('os');
const path = require('path');
const fs = require('fs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function portaLibera() {
  const probe = net.createServer();
  await new Promise((resolve, reject) => {
    probe.once('error', reject);
    probe.listen(0, '127.0.0.1', resolve);
  });
  const port = probe.address().port;
  await new Promise((resolve, reject) => {
    probe.close((err) => (err ? reject(err) : resolve()));
  });
  return port;
}

// ================= PARTE A: MODULO (senza server) =================

const sessionModule = require('../src/auth/session');

console.log('--- A: MODULO SESSIONI (solo memoria) ---');

const creata = sessionModule.create({ role: 'viewer', keyHash: 'a'.repeat(64) });
check('create: token presente e non vuoto', typeof creata.token === 'string' && creata.token.length > 40);
check('create: token base64url da 32 byte (43 caratteri)', /^[A-Za-z0-9_-]{43}$/.test(creata.token));
check('create: expiresAt = createdAt + 12h', creata.expiresAt - creata.createdAt === 12 * 60 * 60 * 1000);
check('resolve: token valido -> sessione', sessionModule.resolve(creata.token) !== null);
check('resolve: token alterato -> null', sessionModule.resolve(creata.token + 'x') === null);
check('resolve: token assente -> null', sessionModule.resolve('') === null);
check('maskedId: formato sess-<12 hex>', /^sess-[0-9a-f]{12}$/.test(sessionModule.maskedId(creata.idHash)));
check(
  'resolve: aggiorna lastSeen (touch)',
  (() => {
    const prima = sessionModule.resolve(creata.token);
    return prima.lastSeen >= creata.createdAt;
  })()
);

const cookie = sessionModule.cookieHeader(creata.token);
check('cookie: nome di sessione presente', cookie.startsWith('lw_session='));
check('cookie: HttpOnly', cookie.includes('HttpOnly'));
check('cookie: SameSite=Strict', cookie.includes('SameSite=Strict'));
check('cookie: Path=/', cookie.includes('Path=/'));
check('cookie: Max-Age = 43200 (12h)', cookie.includes('Max-Age=43200'));
check('cookie: NESSUN Secure in locale', !cookie.includes('Secure'));
const cookieClear = sessionModule.cookieHeader('', { clear: true });
check('cookie clear: Max-Age=0', cookieClear.includes('Max-Age=0') && cookieClear.includes('HttpOnly'));

// Revoca individuale per id mascherato e per token.
const altra = sessionModule.create({ role: 'operator', keyHash: null });
check(
  'revokeByMaskedId: id valido -> ok',
  sessionModule.revokeByMaskedId(sessionModule.maskedId(altra.idHash)).ok === true
);
check('revokeByMaskedId: sessione revocata non risolve', sessionModule.resolve(altra.token) === null);
check('revokeByMaskedId: formato errato rifiutato', sessionModule.revokeByMaskedId('../../etc/passwd').ok === false);
check(
  'revokeByToken: revoca diretta',
  (() => {
    const s = sessionModule.create({ role: 'viewer', keyHash: null });
    return sessionModule.revokeByToken(s.token) === true && sessionModule.resolve(s.token) === null;
  })()
);

// Invalidazione a catena per chiave revocata / chiave non piu' attiva.
const conChiave1 = sessionModule.create({ role: 'viewer', keyHash: 'b'.repeat(64) });
const conChiave2 = sessionModule.create({ role: 'viewer', keyHash: 'c'.repeat(64) });
const adminTokenSession = sessionModule.create({ role: 'admin', keyHash: null });
check(
  'revokeForKeyHash: revoca SOLO le sessioni della chiave',
  (() => {
    const n = sessionModule.revokeForKeyHash('b'.repeat(64));
    return (
      n === 1 && sessionModule.resolve(conChiave1.token) === null && sessionModule.resolve(conChiave2.token) !== null
    );
  })()
);
check(
  'revokeForInactiveKeys: chiave attiva PRESERVATA, chiavi estranee revocate',
  (() => {
    sessionModule.revokeForInactiveKeys(new Set(['c'.repeat(64)]));
    return sessionModule.resolve(conChiave2.token) !== null && sessionModule.resolve(creata.token) === null;
  })()
);
check(
  'revokeForInactiveKeys: chiave rimossa -> sessione invalidata',
  (() => {
    const n = sessionModule.revokeForInactiveKeys(new Set([]));
    return (
      n === 1 &&
      sessionModule.resolve(conChiave2.token) === null &&
      sessionModule.resolve(adminTokenSession.token) !== null
    );
  })()
);
check('revokeForKeyHash: null -> nessun effetto', sessionModule.revokeForKeyHash(null) === 0);

// Parser cookie tollerante.
check('fromRequest: header cookie assente -> null', sessionModule.fromRequest({ headers: {} }) === null);
check(
  'fromRequest: cookie malformato -> null',
  sessionModule.fromRequest({ headers: { cookie: 'lw_session=%zz; altro=x' } }) === null
);

check(
  'revokeAll: revoca globale',
  (() => {
    const n = sessionModule.revokeAll();
    return n >= 1 && sessionModule.resolve(adminTokenSession.token) === null;
  })()
);

// SESSION_SECURE=true (subprocess, config letta all'avvio del processo figlio).
function runNode(script, env) {
  const { spawnSync } = require('child_process');
  const res = spawnSync(process.execPath, ['-e', script], {
    env: { ...process.env, ...env },
    encoding: 'utf8',
    timeout: 20000
  });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

const secureScript = `
const s = require('./src/auth/session');
const creata = s.create({ role: 'viewer', keyHash: null });
const cookie = s.cookieHeader(creata.token);
process.stdout.write(cookie.includes('; Secure') ? 'SECURE_OK' : 'SECURE_MANCANTE');
`;
const secureRun = runNode(secureScript, { SESSION_SECURE: 'true' });
check(
  'cookie: attributo Secure con SESSION_SECURE=true',
  secureRun.out.includes('SECURE_OK'),
  secureRun.out.slice(-20)
);

// ================= INFRASTRUTTURA SERVER (parti B-F) =================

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
  const dir = path.join(os.tmpdir(), `lw31-${nome}-${process.pid}-${Date.now()}`);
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
      LONEWOLF_API_KEYS: JSON.stringify({ 'viewer-key-123456': 'viewer', 'operator-key-1234567': 'operator' }),
      ...envExtra
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  let stderr = '';
  let spawnError = null;
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });
  child.on('error', (err) => {
    spawnError = err;
  });
  for (let i = 0; i < 100; i += 1) {
    if (spawnError) break;
    if (child.exitCode !== null || child.signalCode !== null) break;
    try {
      const res = await request(port, 'GET', '/api/status');
      if (res.status === 200) return child;
    } catch (err) {
      /* non pronto */
    }
    await sleep(100);
  }
  if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
  const cause = spawnError
    ? spawnError.message
    : `exitCode=${child.exitCode}, signal=${child.signalCode}`;
  throw new Error(
    `server su porta ${port} non raggiungibile (${cause}); stderr=${stderr.trim().slice(-1500) || '<vuoto>'}`
  );
}

function primoCookie(setCookieHeaders) {
  return setCookieHeaders.length > 0 ? setCookieHeaders[0] : null;
}

function valoreCookie(cookieHeader) {
  const idx = cookieHeader.indexOf('=');
  return cookieHeader.slice(idx + 1).split(';')[0];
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

// ================= PARTE B: LOGIN/LOGOUT E2E =================

let PORTA_B;
const dirB = dataDirUnico('b');
let serverB = null;

async function parteB() {
  console.log('--- B: LOGIN/LOGOUT E2E (server reale) ---');
  PORTA_B = await portaLibera();
  serverB = await avviaServer({ port: PORTA_B, dataDir: dirB });

  const senzaCredenziali = await request(PORTA_B, 'POST', '/api/auth/login', { body: {} });
  check('B1 login senza credenziali -> 401', senzaCredenziali.status === 401);
  const chiaveErrata = await request(PORTA_B, 'POST', '/api/auth/login', { body: { key: 'chiave-inesistente' } });
  check('B2 login con chiave errata -> 401', chiaveErrata.status === 401);
  check('B2 nessun cookie emesso su fallimento', primoCookie(chiaveErrata.setCookie) === null);

  const login = await request(PORTA_B, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  check('B3 login viewer -> 200', login.status === 200);
  const bodyLogin = JSON.parse(login.body);
  check(
    'B3 ruolo viewer nella risposta',
    bodyLogin.success === true && bodyLogin.role === 'viewer' && bodyLogin.via === 'api_key'
  );
  const cookieViewer = primoCookie(login.setCookie);
  const tokenViewer = valoreCookie(cookieViewer);
  check('B4 cookie: HttpOnly', cookieViewer.includes('HttpOnly'));
  check('B4 cookie: SameSite=Strict', cookieViewer.includes('SameSite=Strict'));
  check('B4 cookie: Path=/', cookieViewer.includes('Path=/'));
  check('B4 cookie: Max-Age 43200 (12h)', cookieViewer.includes('Max-Age=43200'));
  check('B4 cookie: NESSUN Secure in locale', !cookieViewer.includes('Secure'));
  check('B5 NESSUN token di sessione nel corpo della risposta', !login.body.includes(tokenViewer));

  const stato = await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenViewer) });
  check(
    'B6 /api/auth/session con cookie -> 200 viewer',
    stato.status === 200 && JSON.parse(stato.body).role === 'viewer'
  );
  check(
    'B6 /api/auth/session senza cookie -> 401',
    (await request(PORTA_B, 'GET', '/api/auth/session')).status === 401
  );
  check('B6 metadati senza id di sessione', !stato.body.includes(tokenViewer) && !stato.body.includes('sess-'));

  const governance = await request(PORTA_B, 'GET', '/api/agents/governance', { headers: cookieDaValore(tokenViewer) });
  check('B7 endpoint viewer con cookie di sessione -> 200', governance.status === 200);
  const governanceAnonimo = await request(PORTA_B, 'GET', '/api/agents/governance');
  check('B7 stesso endpoint anonimo -> 401', governanceAnonimo.status === 401);

  // Fase 3.2: le richieste mutanti autenticate a cookie richiedono il token
  // CSRF consegnato con il login (qui presente, per testare il VERO 403 RBAC).
  const csrfViewer = bodyLogin.csrfToken;
  check('B8a token CSRF consegnato nel corpo del login', typeof csrfViewer === 'string' && csrfViewer.length > 20);
  const adminViaViewer = await request(PORTA_B, 'POST', '/api/security/keys/reload', {
    headers: { ...cookieDaValore(tokenViewer), 'x-lonewolf-csrf': csrfViewer },
    body: {}
  });
  check('B8 RBAC via sessione: viewer su endpoint admin -> 403', adminViaViewer.status === 403);
  const elencoViewer = await request(PORTA_B, 'GET', '/api/auth/sessions', { headers: cookieDaValore(tokenViewer) });
  check('B9 elenco sessioni con cookie viewer -> 403', elencoViewer.status === 403);

  // Rotazione post-login: il cookie presentato al login viene revocato.
  const login2 = await request(PORTA_B, 'POST', '/api/auth/login', {
    headers: { ...cookieDaValore(tokenViewer), 'x-lonewolf-csrf': csrfViewer },
    body: { key: 'viewer-key-123456' }
  });
  const tokenViewer2 = valoreCookie(primoCookie(login2.setCookie));
  const csrfViewer2 = JSON.parse(login2.body).csrfToken;
  check('B10 rotazione: token CSRF ruotato con la sessione', csrfViewer2 && csrfViewer2 !== csrfViewer);
  check('B10 rotazione: nuovo token diverso dal precedente', tokenViewer2 && tokenViewer2 !== tokenViewer);
  check(
    'B10 vecchia sessione revocata dopo il login',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenViewer) })).status === 401
  );
  check(
    'B10 nuova sessione operativa',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenViewer2) })).status === 200
  );

  const loginAdmin = await request(PORTA_B, 'POST', '/api/auth/login', { body: { key: 'lw-admin-TEST' } });
  check(
    'B11 login con ADMIN_TOKEN -> admin',
    loginAdmin.status === 200 && JSON.parse(loginAdmin.body).role === 'admin'
  );
  const tokenAdmin = valoreCookie(primoCookie(loginAdmin.setCookie));
  const elenco = await request(PORTA_B, 'GET', '/api/auth/sessions', { headers: cookieDaValore(tokenAdmin) });
  check('B12 elenco sessioni con cookie admin -> 200', elenco.status === 200);
  const elencoBody = JSON.parse(elenco.body);
  check(
    'B12 elenco: id mascherati (formato sess-<12 hex>)',
    elencoBody.sessions.every((s) => /^sess-[0-9a-f]{12}$/.test(s.id))
  );
  check(
    'B12 elenco: NESSUN token di sessione nella risposta',
    !elenco.body.includes(tokenAdmin) && !elenco.body.includes(tokenViewer2)
  );
  check(
    'B12 elenco: ruoli e provenienza presenti',
    elencoBody.sessions.every((s) => Boolean(s.role) && Boolean(s.keyId))
  );

  const sessioneAdmin = elencoBody.sessions.find((s) => s.role === 'admin');
  const revocaSingola = await request(PORTA_B, 'POST', `/api/auth/sessions/${sessioneAdmin.id}/revoke`, {
    headers: ADMIN,
    body: {}
  });
  check('B13 revoca individuale admin -> ok', revocaSingola.status === 200);
  check(
    'B13 sessione admin revocata non risolve piu\u2019',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenAdmin) })).status === 401
  );
  check(
    'B13 sessione viewer NON impattata dalla revoca individuale',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenViewer2) })).status === 200
  );

  const logout = await request(PORTA_B, 'POST', '/api/auth/logout', {
    headers: { ...cookieDaValore(tokenViewer2), 'x-lonewolf-csrf': csrfViewer2 }
  });
  check(
    'B14 logout -> 200 e cookie azzerato',
    logout.status === 200 && logout.setCookie.some((c) => c.includes('Max-Age=0'))
  );
  check(
    'B14 sessione revocata dopo il logout',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenViewer2) })).status === 401
  );
  check(
    'B14 logout senza sessione -> 401',
    (await request(PORTA_B, 'POST', '/api/auth/logout', { body: {} })).status === 401
  );

  // Invalidazione a catena: revoca della chiave API usata al login.
  const loginChiave = await request(PORTA_B, 'POST', '/api/auth/login', { body: { key: 'operator-key-1234567' } });
  const tokenOperator = valoreCookie(primoCookie(loginChiave.setCookie));
  check(
    'B15 sessione operator operativa prima della revoca',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenOperator) })).status === 200
  );
  const revocaChiave = await request(PORTA_B, 'POST', '/api/security/keys/revoke', {
    headers: ADMIN,
    body: { id: 'operator-key-1234567' }
  });
  check('B15 revoca chiave API -> ok', revocaChiave.status === 200);
  check(
    'B15 sessione della chiave revocata INVALIDATA',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenOperator) })).status === 401
  );

  // Revoca globale (admin via header): tutte le sessioni, inclusa quella admin a cookie.
  const revocaGlobale = await request(PORTA_B, 'POST', '/api/auth/sessions/revoke-all', { headers: ADMIN, body: {} });
  check('B16 revoca globale -> 200', revocaGlobale.status === 200);
  check(
    'B16 sessione admin a cookie invalidata dalla revoca globale',
    (await request(PORTA_B, 'GET', '/api/auth/session', { headers: cookieDaValore(tokenAdmin) })).status === 401
  );

  // SESSION_SECURE=true: subprocess con server effimero non necessario — il
  // check A copre l'attributo; qui si verifica solo il formato della risposta
  // di login (nessun token) su un fallback pubblico.
  const statusPubblico = await request(PORTA_B, 'GET', '/api/status');
  check('B17 /api/status resta pubblico', statusPubblico.status === 200);
}

// ================= PARTE C: TTL (inattivita' e assoluto) =================

let PORTA_C;
const dirC = dataDirUnico('c');
let serverC = null;

async function parteC() {
  console.log('--- C: TTL DI INATTIVITA\u2019 E TTL ASSOLUTO (SESSION_TTL_MS=3000, SESSION_IDLE_MS=1000) ---');
  PORTA_C = await portaLibera();
  serverC = await avviaServer({
    port: PORTA_C,
    dataDir: dirC,
    envExtra: { SESSION_TTL_MS: '3000', SESSION_IDLE_MS: '1000' }
  });

  const login1 = await request(PORTA_C, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token1 = valoreCookie(primoCookie(login1.setCookie));
  await sleep(1300);
  const idle = await request(PORTA_C, 'GET', '/api/auth/session', { headers: cookieDaValore(token1) });
  check('C1 inattivita\u2019 oltre 30s-equivalente (idle 1000ms) -> 401', idle.status === 401);

  const login2 = await request(PORTA_C, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token2 = valoreCookie(primoCookie(login2.setCookie));
  // Attivita' continua oltre il TTL assoluto: la sessione viene toccata ma
  // NON puo' sopravvivere alla vita massima (misurata, non a sleep fissi).
  const t0 = Date.now();
  while (Date.now() - t0 < 3400) {
    await sleep(500);
    await request(PORTA_C, 'GET', '/api/auth/session', { headers: cookieDaValore(token2) });
  }
  await sleep(200);
  const assoluto = await request(PORTA_C, 'GET', '/api/auth/session', { headers: cookieDaValore(token2) });
  check('C2 TTL assoluto scaduto NONOSTANTE attivita\u2019 recente -> 401', assoluto.status === 401);
  check(
    'C3 nuovo login dopo le scadenze -> 200',
    (await request(PORTA_C, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } })).status === 200
  );
}

// ================= PARTE D: LIMITE DI SESSIONI (evict) =================

let PORTA_D;
const dirD = dataDirUnico('d');
let serverD = null;

async function parteD() {
  console.log('--- D: MASSIMO 2 SESSIONI (SESSION_MAX=2) — EVICT DELLA PIU\u2019 VECCHIA ---');
  PORTA_D = await portaLibera();
  serverD = await avviaServer({ port: PORTA_D, dataDir: dirD, envExtra: { SESSION_MAX: '2' } });

  const login1 = await request(PORTA_D, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token1 = valoreCookie(primoCookie(login1.setCookie));
  const login2 = await request(PORTA_D, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token2 = valoreCookie(primoCookie(login2.setCookie));
  const login3 = await request(PORTA_D, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token3 = valoreCookie(primoCookie(login3.setCookie));

  check(
    'D1 sessione piu\u2019 vecchia EVICTA (cookie 1 -> 401)',
    (await request(PORTA_D, 'GET', '/api/auth/session', { headers: cookieDaValore(token1) })).status === 401
  );
  check(
    'D2 sessioni recenti operative (cookie 2 e 3 -> 200)',
    (await request(PORTA_D, 'GET', '/api/auth/session', { headers: cookieDaValore(token2) })).status === 200 &&
      (await request(PORTA_D, 'GET', '/api/auth/session', { headers: cookieDaValore(token3) })).status === 200
  );

  const loginAdmin = await request(PORTA_D, 'POST', '/api/auth/login', { body: { key: 'lw-admin-TEST' } });
  const tokenAdmin = valoreCookie(primoCookie(loginAdmin.setCookie));
  const elenco = await request(PORTA_D, 'GET', '/api/auth/sessions', { headers: cookieDaValore(tokenAdmin) });
  const elencoBody = JSON.parse(elenco.body);
  check('D4 elenco: numero sessioni rispetta il limite', elencoBody.active === 2 && elencoBody.sessions.length === 2);
  check('D5 elenco: maxSessions riportato', elencoBody.maxSessions === 2);
}

// ================= PARTE E: RIAVVIO = INVALIDAZIONE GLOBALE =================

let PORTA_E;
const dirE = dataDirUnico('e');

async function parteE() {
  console.log('--- E: RIAVVIO DEL PROCESSO = INVALIDAZIONE GLOBALE DELLE SESSIONI ---');
  PORTA_E = await portaLibera();
  const env = { SESSION_TTL_MS: '3000', SESSION_IDLE_MS: '3000' };
  let server = await avviaServer({ port: PORTA_E, dataDir: dirE, envExtra: env });
  const login = await request(PORTA_E, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  const token = valoreCookie(primoCookie(login.setCookie));
  check(
    'E1 sessione operativa prima del riavvio',
    (await request(PORTA_E, 'GET', '/api/auth/session', { headers: cookieDaValore(token) })).status === 200
  );

  // Arresto FORZATO (equivalente crash o kill -9): nessuna asserzione di
  // segnale o di exit code — la prova riguarda solo la memoria del nuovo processo.
  await fermagServer(server);
  server = await avviaServer({ port: PORTA_E, dataDir: dirE, envExtra: env });
  check(
    'E2 vecchio cookie NON piu\u2019 valido dopo il riavvio',
    (await request(PORTA_E, 'GET', '/api/auth/session', { headers: cookieDaValore(token) })).status === 401
  );
  check(
    'E3 nuovo login dopo il riavvio -> 200',
    (await request(PORTA_E, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } })).status === 200
  );
  await fermagServer(server);
  server = null;
}

// ================= PARTE F: LIMITER DI LOGIN (bruteforce) =================

let PORTA_F;
const dirF = dataDirUnico('f');
let serverF = null;

async function parteF() {
  console.log('--- F: LIMITER DI LOGIN (AUTH_ADMIN_MAX_FAILURES=2) ---');
  PORTA_F = await portaLibera();
  serverF = await avviaServer({
    port: PORTA_F,
    dataDir: dirF,
    envExtra: { AUTH_ADMIN_MAX_FAILURES: '2', AUTH_ADMIN_BLOCK_MS: '60000' }
  });

  const primoTentativo = await request(PORTA_F, 'POST', '/api/auth/login', { body: { key: 'sbagliata-1' } });
  check('F1 primo fallimento -> 401', primoTentativo.status === 401);
  const secondoTentativo = await request(PORTA_F, 'POST', '/api/auth/login', { body: { key: 'sbagliata-2' } });
  check('F2 soglia raggiunta -> 429', secondoTentativo.status === 429);
  const validoBloccato = await request(PORTA_F, 'POST', '/api/auth/login', { body: { key: 'viewer-key-123456' } });
  check('F3 login VALIDO durante il blocco -> 429 (fail-closed)', validoBloccato.status === 429);
  const altroEndpoint = await request(PORTA_F, 'GET', '/api/status');
  check('F4 altri endpoint non impattati dal blocco del login', altroEndpoint.status === 200);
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
  try {
    await parteD();
  } catch (err) {
    check('parte D completata senza errori', false, err.message);
  }
  try {
    await parteE();
  } catch (err) {
    check('parte E completata senza errori', false, err.message);
  }
  try {
    await parteF();
  } catch (err) {
    check('parte F completata senza errori', false, err.message);
  }
  await fermagServer(serverB);
  await fermagServer(serverC);
  await fermagServer(serverD);
  await fermagServer(serverF);
  for (const dir of [dirB, dirC, dirD, dirE, dirF]) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
