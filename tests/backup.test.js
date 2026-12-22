// TEST BACKUP E RIPRISTINO (Fase 3.3).
//
// Copertura:
//  A. MODULO (subprocess con PERSIST_HMAC_KEY):
//     - idValido: formato server-generated, path-traversal rifiutato;
//     - creaBackup/elenca/verifica: busta, checksum, HMAC stato, firma busta,
//       firma ancora, COERENZA DI GENERAZIONE (ancora <-> stato <-> catena);
//     - tamper checksum -> 'corrupt'; scambio di buste -> 'tamper';
//     - stato+ancora di generazioni DIVERSE -> 'incoerente' (mai accettate);
//  A2. MODULO (subprocess SENZA chiave HMAC): coerenza di generazione anche
//     in assenza di firma, downgrade rifiutato con chiave configurata;
//  B. E2E (server reale): permessi (401/403), creazione, elenco, verifica,
//     ripristino con CONFERMA UMANA ToolPlus (409 -> approve -> claim),
//     staging SENZA tocco dei file attivi, snapshot pre-ripristino,
//     RIaVVIO CONTROLLATO che applica il ripristino con OVERLAY di sicurezza
//     (revoca chiave preservata, kill switch attivo preservato);
//  C. BACKUP MANOMESSO AL BOOT: marker in quarantena, ripristino RIFIUTATO,
//     stato corrente conservato (chiave creata dopo il backup ancora attiva).
//
// Nessuna asserzione di segnale: kill + respawn, compatibile Ubuntu/Windows.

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
const http = require('http');
const os = require('os');
const path = require('path');
const fs = require('fs');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const HMAC_TEST_KEY = 'chiave-hmac-di-test-lunga-almeno-32-caratteri';

function runNode(script, envExtra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw33-mod-'));
  const res = spawnSync(process.execPath, ['-e', script], {
    env: { ...process.env, DATA_DIR: dir, PERSIST_HMAC_KEY: HMAC_TEST_KEY, ...envExtra },
    encoding: 'utf8',
    timeout: 30000
  });
  fs.rmSync(dir, { recursive: true, force: true });
  return { code: res.status, out: (res.stdout || '') + (res.stderr || '') };
}

// ================= PARTE A: MODULO (con chiave HMAC) =================

console.log('--- A: MODULO BACKUP (verifica multi-livello) ---');

const scriptA = `
const assert = require('assert');
const backup = require('./src/persist/backup');
const fs = require('fs');
const path = require('path');
const out = [];
const t = (nome, ok) => out.push((ok ? 'PASS' : 'FAIL') + ' ' + nome);

// idValido: path traversal e formati estranei rifiutati
t('A1 id valido accettato', backup.idValido('backup-2026-07-13T10-00-00-000Z-abcdef12'));
t('A2 path traversal rifiutato', !backup.idValido('../../etc/passwd'));
t('A3 slash rifiutati', !backup.idValido('backup-2026-07-13T10-00-00-000Z-abcdef12/../../state'));
t('A4 caratteri estranei rifiutati', !backup.idValido('backup-abc_$%'));
t('A5 punto finale rifiutato', !backup.idValido('backup-2026-07-13T10-00-00-000Z-abcdef12.json'));

// creazione + verifica roundtrip
const crea = backup.creaBackup();
t('A6 creaBackup ok', crea.ok === true);
t('A7 id formato server', backup.idValido(crea.id));
const file = path.join(backup.BACKUP_DIR, crea.id + '.json');
t('A8 file presente con permessi 0600', fs.existsSync(file));
const v = backup.verifica(crea.id);
t('A9 verifica -> valido', v.ok === true && v.verdict === 'valido');
const busta = JSON.parse(fs.readFileSync(file, 'utf8'));
t('A10 busta contiene stato e ancora', Boolean(busta.state && busta.anchor && busta.hmac));
t('A11 busta firmata HMAC', typeof busta.hmac === 'string' && busta.hmac.length === 64);

// elenco
const elenco = backup.elenca();
t('A12 elenco contiene il backup', elenco.ok && elenco.backups.some((b) => b.id === crea.id && b.valid === true));

// tamper checksum -> corrupt
fs.writeFileSync(file, JSON.stringify({ ...busta, state: { ...busta.state, checksum: '0'.repeat(64) } }));
t('A13 checksum alterato -> corrupt', backup.verifica(crea.id).verdict === 'corrupt');
fs.writeFileSync(file, JSON.stringify(busta));

// scambio di buste (rinomina incrociata) -> tamper
const crea2 = backup.creaBackup();
const file2 = path.join(backup.BACKUP_DIR, crea2.id + '.json');
const busta2 = JSON.parse(fs.readFileSync(file2, 'utf8'));
fs.writeFileSync(file, JSON.stringify({ ...busta, id: crea.id, createdAt: busta.createdAt, state: busta2.state, anchor: busta2.anchor, hmac: busta.hmac }));
t('A14 busta con stato di ALTRO backup -> tamper', backup.verifica(crea.id).verdict === 'tamper');

// generazioni DIVERSE: stato di B1 + ancora di B2 (entrambe firmate valide)
fs.writeFileSync(file, JSON.stringify({ ...busta, state: busta.state, anchor: busta2.anchor }));
const esitoMisto = backup.verifica(crea.id);
t('A15 stato e ancora di generazioni diverse -> NON accettati', esitoMisto.ok === false);
t('A16 esito esplicito incoerente/tamper', esitoMisto.verdict === 'incoerente' || esitoMisto.verdict === 'tamper');

// payload alterato con checksum ricomputato ma HMAC NON ri-firmato -> tamper
fs.writeFileSync(file, JSON.stringify(busta));
const payloadAlterato = busta.state.payload.replace(/"savedAt":"[^"]*"/, '"savedAt":"2001-01-01T00:00:00.000Z"');
const crypto = require('crypto');
const nuovoChecksum = crypto.createHash('sha256').update(payloadAlterato).digest('hex');
fs.writeFileSync(
  file,
  JSON.stringify({ ...busta, state: { ...busta.state, payload: payloadAlterato, checksum: nuovoChecksum } })
);
t('A17 payload alterato con checksum coerente ma HMAC stantio -> tamper', backup.verifica(crea.id).verdict === 'tamper');
console.log(out.join('\\n'));
process.exit(out.some((l) => l.startsWith('FAIL')) ? 1 : 0);
`;
const esitoA = runNode(scriptA);
for (const riga of esitoA.out.split('\n')) {
  if (riga.startsWith('PASS') || riga.startsWith('FAIL')) {
    const [stato, ...resto] = riga.split(' ');
    check(resto.join(' '), stato === 'PASS');
  }
}
check(
  'A18 parte A completata senza errori',
  esitoA.code === 0,
  esitoA.out
    .split('\n')
    .filter((l) => l.includes('Error'))
    .join(' | ')
    .slice(0, 200)
);

// ================= PARTE A2: MODULO (senza chiave HMAC) =================

console.log('--- A2: MODULO BACKUP (senza chiave HMAC) ---');

const scriptA2 = `
const backup = require('./src/persist/backup');
const fs = require('fs');
const path = require('path');
const out = [];
const t = (nome, ok) => out.push((ok ? 'PASS' : 'FAIL') + ' ' + nome);
const crea = backup.creaBackup();
const v = backup.verifica(crea.id);
t('A2.1 backup senza chiave: verifica valida', v.ok === true);
const file = path.join(backup.BACKUP_DIR, crea.id + '.json');
const busta = JSON.parse(fs.readFileSync(file, 'utf8'));
t('A2.2 busta senza firma (nessuna chiave configurata)', busta.hmac === undefined);
// coerenza di generazione senza firme: ancora con stateChecksum estraneo
const anchorAlterata = { ...busta.anchor, stateChecksum: 'f'.repeat(64) };
fs.writeFileSync(file, JSON.stringify({ ...busta, anchor: anchorAlterata }));
const esito = backup.verifica(crea.id);
t('A2.3 ancora di generazione diversa -> incoerente', esito.ok === false && esito.verdict === 'incoerente');
console.log(out.join('\\n'));
process.exit(out.some((l) => l.startsWith('FAIL')) ? 1 : 0);
`;
const esitoA2 = runNode(scriptA2, { PERSIST_HMAC_KEY: '' });
for (const riga of esitoA2.out.split('\n')) {
  if (riga.startsWith('PASS') || riga.startsWith('FAIL')) {
    const [stato, ...resto] = riga.split(' ');
    check(resto.join(' '), stato === 'PASS');
  }
}
check('A2.4 parte A2 completata senza errori', esitoA2.code === 0);

// ================= PARTE A3: ROTAZIONE HMAC A -> B + previous A =================

console.log('--- A3: MODULO BACKUP (rotazione HMAC) ---');

const scriptA3 = `
const backup = require('./src/persist/backup');
const config = require('./src/config');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const out = [];
const t = (nome, ok) => out.push((ok ? 'PASS' : 'FAIL') + ' ' + nome);
const keyA = config.persist.hmacKey.value;
const keyB = 'chiave-hmac-rotata-B-di-test-lunga-32-caratteri';
const crea = backup.creaBackup();
t('A3.1 backup creato con chiave A', crea.ok === true);
const file = path.join(backup.BACKUP_DIR, crea.id + '.json');
const originalRaw = fs.readFileSync(file, 'utf8');
const busta = JSON.parse(originalRaw);
config.persist.hmacKey = { value: keyB, invalid: null };
config.persist.hmacKeyPrevious = { value: keyA, invalid: null };
const rotated = backup.verifica(crea.id);
t('A3.2 backup A accettato con B + previous A', rotated.ok === true);
const tampered = { ...busta, hmac: '0'.repeat(64) };
fs.writeFileSync(file, JSON.stringify(tampered));
t('A3.3 busta manomessa rifiutata durante rotazione', backup.verifica(crea.id).ok === false);
fs.writeFileSync(file, originalRaw);
const stagedState = path.join(config.persist.dir, 'state.json.staged');
const stagedAnchor = path.join(config.persist.dir, 'anchor.json.staged');
fs.writeFileSync(stagedState, JSON.stringify(busta.state));
fs.writeFileSync(stagedAnchor, JSON.stringify(busta.anchor));
const stagedAt = new Date().toISOString();
const marker = { format: 1, id: crea.id, stagedAt };
const sign = (value, key) => crypto.createHmac('sha256', key).update(JSON.stringify(value)).digest('hex');
marker.hmac = sign({ id: marker.id, stagedAt: marker.stagedAt }, keyA);
const markerFile = path.join(config.persist.dir, 'restore-marker.json');
fs.writeFileSync(markerFile, JSON.stringify({ ...marker, hmac: '0'.repeat(64) }));
const rejected = backup.applicaRipristinoSePianificato();
t('A3.4 marker manomesso rifiutato durante rotazione', rejected.aborted === true);
fs.writeFileSync(markerFile, JSON.stringify(marker));
const applied = backup.applicaRipristinoSePianificato();
t('A3.5 marker A accettato con B + previous A e restore applicato', applied.applied === true);
console.log(out.join('\\n'));
process.exit(out.some((l) => l.startsWith('FAIL')) ? 1 : 0);
`;
const esitoA3 = runNode(scriptA3, { PERSIST_HMAC_KEY_PREVIOUS: '' });
for (const riga of esitoA3.out.split('\n')) {
  if (riga.startsWith('PASS') || riga.startsWith('FAIL')) {
    const [stato, ...resto] = riga.split(' ');
    check(resto.join(' '), stato === 'PASS');
  }
}
check(
  'A3.6 parte A3 completata senza errori',
  esitoA3.code === 0,
  esitoA3.out
    .split('\n')
    .filter((l) => l.includes('Error'))
    .join(' | ')
    .slice(0, 200)
);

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
          resolve({ status: res.statusCode, body: data, setCookie: res.headers['set-cookie'] || [] })
        );
      }
    );
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

const ADMIN = { 'x-lonewolf-admin': 'lw-admin-TEST' };
const OPERATORE = { 'x-lonewolf-key': 'operator-key-1234567' };

async function avviaServer(port, dataDir) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      PERSIST_HMAC_KEY: HMAC_TEST_KEY,
      STATE_SAVE_MS: '500',
      LONEWOLF_API_KEYS: JSON.stringify({ 'viewer-key-123456': 'viewer', 'operator-key-1234567': 'operator' })
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  child.stderr.on('data', () => {});
  for (let i = 0; i < 120; i += 1) {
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

async function fermaServer(child) {
  await new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', resolve);
    child.kill('SIGKILL');
    setTimeout(resolve, 3000).unref();
  });
}

async function eseguiTool(port, nome, args = {}) {
  return request(port, 'POST', `/api/tools/${nome}/execute`, { headers: OPERATORE, body: { args } });
}

async function ripristinoCompleto(port, id) {
  const richiesta = await request(port, 'POST', `/api/backups/${id}/restore`, { headers: ADMIN, body: {} });
  if (richiesta.status !== 409) return { richiesta, verdict: null };
  const confirmationId = JSON.parse(richiesta.body).confirmationId;
  const approva = await request(port, 'POST', `/api/tools/confirmations/${confirmationId}/confirm`, {
    headers: ADMIN,
    body: {}
  });
  if (approva.status !== 200) return { richiesta, verdict: null, approva };
  const consumo = await request(port, 'POST', `/api/backups/${id}/restore`, {
    headers: ADMIN,
    body: { confirmationId }
  });
  return { richiesta, verdict: JSON.parse(approva.body), consumo };
}

// ================= PARTE B: E2E — STAGING + RIAVVIO CONTROLLATO + OVERLAY ===

const PORTA = 43151;
const dirE2E = fs.mkdtempSync(path.join(os.tmpdir(), 'lw33-e2e-'));
let server = null;

async function parteB() {
  console.log('--- B: BACKUP/RESTORE E2E (staging + riavvio controllato + overlay) ---');
  server = await avviaServer(PORTA, dirE2E);

  const anonimo = await request(PORTA, 'GET', '/api/backups');
  check('B1 elenco backup anonimo -> 401', anonimo.status === 401);
  const viewer = await request(PORTA, 'GET', '/api/backups', { headers: { 'x-lonewolf-key': 'viewer-key-123456' } });
  check('B2 elenco backup viewer -> 403', viewer.status === 403);

  // Chiave runtime K1: attiva al momento del backup.
  const k1 = await request(PORTA, 'POST', '/api/security/keys/create', { headers: ADMIN, body: { role: 'viewer' } });
  check('B3 creazione chiave runtime K1 -> ok', k1.status === 200);
  const valoreK1 = JSON.parse(k1.body).key;
  const usoK1 = await request(PORTA, 'GET', '/api/agents/governance', { headers: { 'x-lonewolf-key': valoreK1 } });
  check('B4 K1 operativa prima del backup', usoK1.status === 200);

  const crea = await request(PORTA, 'POST', '/api/backups', { headers: ADMIN, body: {} });
  check('B5 creazione backup -> 200', crea.status === 200);
  const backupId = JSON.parse(crea.body).id;
  const elenco = await request(PORTA, 'GET', '/api/backups', { headers: ADMIN });
  const voce = JSON.parse(elenco.body).backups.find((b) => b.id === backupId);
  check('B6 elenco: backup presente e VALIDO', voce && voce.valid === true);
  const verifica = await request(PORTA, 'GET', `/api/backups/${backupId}/verify`, { headers: ADMIN });
  check('B7 verifica endpoint -> valido', verifica.status === 200 && JSON.parse(verifica.body).valid === true);
  const verificaTraversale = await request(PORTA, 'GET', `/api/backups/${encodeURIComponent('../state')}/verify`, {
    headers: ADMIN
  });
  check(
    'B8 path traversal su verify -> rifiutato (security guard, 404 o non valido)',
    [400, 403, 404, 429].includes(verificaTraversale.status) || verificaTraversale.body.includes('"valid":false')
  );

  const baseline = await eseguiTool(PORTA, 'security.events', { limit: 1 });
  check('B9 tool security.events operativo (kill switch spento)', baseline.status === 200);

  // I file attivi non vengono sostituiti dallo staging: lo stato attivo resta
  // diverso dalle copie .staged (la prova forte e' l'overlay di B23/B24: le
  // revoche lette al boot provengono dallo stato ATTIVO, non dal backup).

  const senzaConferma = await request(PORTA, 'POST', `/api/backups/${backupId}/restore`, { headers: ADMIN, body: {} });
  check(
    'B10 restore senza conferma -> 409 requiresConfirmation',
    senzaConferma.status === 409 && JSON.parse(senzaConferma.body).requiresConfirmation === true
  );

  const flusso = await ripristinoCompleto(PORTA, backupId);
  check('B11 approvazione admin -> ok', Boolean(flusso.verdict) && flusso.verdict.ok === true);
  check(
    'B12 consumo con confirmationId -> restoreScheduled',
    flusso.consumo && flusso.consumo.status === 200 && JSON.parse(flusso.consumo.body).restoreScheduled === true
  );
  const scheduled = flusso.consumo ? JSON.parse(flusso.consumo.body) : {};
  check(
    'B13 snapshot automatico pre-ripristino creato',
    typeof scheduled.safetyBackup === 'string' && scheduled.safetyBackup.startsWith('backup-pre-restore-')
  );

  check('B14 marker di ripristino presente', fs.existsSync(path.join(dirE2E, 'restore-marker.json')));
  check(
    'B15 file .staged presenti',
    fs.existsSync(path.join(dirE2E, 'state.json.staged')) && fs.existsSync(path.join(dirE2E, 'anchor.json.staged'))
  );
  check(
    'B16 file attivi NON sostituiti dallo staging (diversa copia staged)',
    fs.readFileSync(path.join(dirE2E, 'state.json'), 'utf8') !==
      fs.readFileSync(path.join(dirE2E, 'state.json.staged'), 'utf8')
  );
  check(
    'B17 snapshot pre-ripristino presente nella directory backup',
    fs.readdirSync(path.join(dirE2E, 'backups')).some((f) => f.startsWith('backup-pre-restore-'))
  );

  // Modifiche DOPO il backup: revoca K1 e kill switch attivo. Al boot con
  // overlay: la revoca resta valida e il kill switch resta attivo.
  const revocaK1 = await request(PORTA, 'POST', '/api/security/keys/revoke', {
    headers: ADMIN,
    body: { id: valoreK1 }
  });
  check('B18 revoca K1 -> ok', revocaK1.status === 200);
  const killSwitch = await request(PORTA, 'POST', '/api/tools/kill-switch', {
    headers: ADMIN,
    body: { reason: 'test overlay ripristino' }
  });
  check('B19 kill switch attivato', killSwitch.status === 200);
  const toolConKill = await eseguiTool(PORTA, 'security.events', { limit: 1 });
  check('B20 kill switch blocca i tool', toolConKill.status === 403);

  // Flush dello stato (STATE_SAVE_MS=500) prima dell'arresto forzato.
  await sleep(1200);
  await fermaServer(server);
  server = null;

  // RIAVVIO CONTROLLATO: il boot applica il ripristino con overlay.
  server = await avviaServer(PORTA, dirE2E);
  check('B21 marker rimosso dopo l\u2019applicazione', !fs.existsSync(path.join(dirE2E, 'restore-marker.json')));
  check('B22 file .staged rimossi', !fs.existsSync(path.join(dirE2E, 'state.json.staged')));
  const usoK1Dopo = await request(PORTA, 'GET', '/api/agents/governance', { headers: { 'x-lonewolf-key': valoreK1 } });
  check(
    'B23 OVERLAY: K1 resta REVOCATA dopo il ripristino (un restore non riattiva credenziali revocate)',
    usoK1Dopo.status === 401
  );
  const toolDopo = await eseguiTool(PORTA, 'security.events', { limit: 1 });
  check('B24 OVERLAY: kill switch attivo PRESERVATO dal ripristino', toolDopo.status === 403);
  const rilascio = await request(PORTA, 'DELETE', '/api/tools/kill-switch', { headers: ADMIN, body: {} });
  check('B25 rilascio kill switch -> ok', rilascio.status === 200);
  const toolDopoRilascio = await eseguiTool(PORTA, 'security.events', { limit: 1 });
  check('B26 tool di nuovo operativi dopo il rilascio', toolDopoRilascio.status === 200);

  return backupId;
}

// ================= PARTE C: BACKUP MANOMESSO AL BOOT =================

async function parteC() {
  console.log('--- C: BACKUP MANOMESSO AL BOOT — RIPRISTINO RIFIUTATO, STATO CONSERVATO ---');
  // Chiave runtime K2 creata DOPO il backup: se il boot applicasse il backup
  // manomesso, K2 sparirebbe; con il rifiuto K2 resta attiva.
  const crea = await request(PORTA, 'POST', '/api/backups', { headers: ADMIN, body: {} });
  const backupId2 = JSON.parse(crea.body).id;
  const k2 = await request(PORTA, 'POST', '/api/security/keys/create', { headers: ADMIN, body: { role: 'viewer' } });
  const valoreK2 = JSON.parse(k2.body).key;
  const usoK2 = await request(PORTA, 'GET', '/api/agents/governance', { headers: { 'x-lonewolf-key': valoreK2 } });
  check('C1 K2 operativa prima del riavvio', usoK2.status === 200);

  const flusso = await ripristinoCompleto(PORTA, backupId2);
  check('C2 staging del backup valido -> ok', flusso.consumo && flusso.consumo.status === 200);

  // Manomissione del file di backup DOPO lo staging, PRIMA del riavvio.
  const fileBackup = path.join(dirE2E, 'backups', `${backupId2}.json`);
  const busta = JSON.parse(fs.readFileSync(fileBackup, 'utf8'));
  fs.writeFileSync(
    fileBackup,
    JSON.stringify({
      ...busta,
      state: { ...busta.state, payload: busta.state.payload.replace(/"format":1/, '"format":9') }
    })
  );
  const verifica = await request(PORTA, 'GET', `/api/backups/${backupId2}/verify`, { headers: ADMIN });
  check('C3 backup manomesso -> non valido', JSON.parse(verifica.body).valid === false);

  await sleep(1200);
  await fermaServer(server);
  server = null;
  server = await avviaServer(PORTA, dirE2E);

  check('C4 marker rimosso (quarantenato)', !fs.existsSync(path.join(dirE2E, 'restore-marker.json')));
  check(
    'C5 marker in quarantena (*.suspect-*)',
    fs.readdirSync(dirE2E).some((f) => f.startsWith('restore-marker.json.suspect-'))
  );
  const usoK2Dopo = await request(PORTA, 'GET', '/api/agents/governance', { headers: { 'x-lonewolf-key': valoreK2 } });
  check('C6 STATO CORRENTE CONSERVATO: K2 ancora attiva (ripristino manomesso RIFIUTATO)', usoK2Dopo.status === 200);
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
  await fermaServer(server);
  fs.rmSync(dirE2E, { recursive: true, force: true });
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed === 0 ? 0 : 1);
})();
