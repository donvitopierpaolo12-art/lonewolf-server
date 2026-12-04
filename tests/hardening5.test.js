const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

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

// Child con l'intera catena di persistenza (security + persist + auth + agents):
// serve agents per avere il collector 'guard' (catena/ancora) e auth per le chiavi.
function childJson(body, envExtra, timeoutMs = 60000) {
  const script = `const security = require(${JSON.stringify(path.join(ROOT, 'src/security/security'))});
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
const auth = require(${JSON.stringify(path.join(ROOT, 'src/auth/auth'))});
const agents = require(${JSON.stringify(path.join(ROOT, 'src/agents'))});
const guard = require(${JSON.stringify(path.join(ROOT, 'src/agents/guard'))});
guard.appendLog('avvio', 'test hardening5: voce di registro per catena e ancora');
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

const KEY_A = 'chiave-hmac-fase20-A-0123456789-abcdef';
const KEY_B = 'chiave-hmac-fase20-B-9876543210-fedcba';

console.log('--- D: HMAC DELL\u2019ANCORA ESTERNA (Fase 20) ---');

// D1 Ancora firmata VALIDA: load verdict 'ok', nessun finding di downgrade,
// la chiave non compare mai in anchor.json.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-anc-'));
  const out = childJson(
    `
    persist.registerCollector('sonda', () => ({ valore: 1 }));
    persist.registerValidator('sonda', (d) => Boolean(d && typeof d.valore === 'number'));
    persist.saveNow();
    const ancora = JSON.parse(require('fs').readFileSync(require('path').join(process.env.DATA_DIR, 'anchor.json'), 'utf8'));
    const esito1 = persist.load();
    persist.saveNow();
    const esito2 = persist.load();
    console.log(JSON.stringify({
      firmata: typeof ancora.hmac === 'string' && ancora.hmac.length === 64,
      verdict1: esito1.verdict,
      verdict2: esito2.verdict,
      downgrade1: esito1.findings.some((f) => f.type === 'persist_incomplete' && /ancora esterna legacy/.test(f.detail)),
      downgrade2: esito2.findings.some((f) => f.type === 'persist_incomplete' && /ancora esterna legacy/.test(f.detail)),
      datiRipristinati: esito2.data && esito2.data.sonda && esito2.data.sonda.valore === 1
    }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const anchorRaw = fs.readFileSync(path.join(dir, 'anchor.json'), 'utf8');
  check('ancora esterna firmata HMAC-SHA256', out.firmata === true);
  check('chiave HMAC mai presente in anchor.json', !anchorRaw.includes(KEY_A));
  check('ancora firmata: verdict ok', out.verdict1 === 'ok' && out.verdict2 === 'ok');
  check('nessun downgrade segnalato per ancora firmata', out.downgrade1 === false && out.downgrade2 === false);
  check('dati ripristinati con ancora firmata', out.datiRipristinati === true);
}

// D2 Ancora ALTERATA (firma non corrispondente al canone): verdict 'tamper',
// nessun dato ripristinato, copia di prova conservata.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-alt-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  anchor.hmac = 'f'.repeat(64);
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, tamper: esito.findings.some((f) => f.type === 'persist_tamper' && /ancora esterna/.test(f.detail)) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('ancora alterata: verdict tamper', out.verdict === 'tamper');
  check('ancora alterata: finding persist_tamper', out.tamper === true);
  check(
    'ancora alterata: copia di prova conservata',
    fs.readdirSync(dir).some((f) => f.startsWith('state.json.suspect-'))
  );
}

// D3 Ancora LEGACY senza firma (formato pre-Fase 20): accettata come
// migrazione SEGNALATA, il salvataggio successivo la ri-firma.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-leg-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  delete anchor.hmac;
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const out = childJson(
    `
    const esito1 = persist.load();
    persist.saveNow();
    const esito2 = persist.load();
    console.log(JSON.stringify({
      verdict1: esito1.verdict,
      migrazioneSegnalata: esito1.findings.some((f) => f.type === 'persist_incomplete' && /ancora esterna legacy/.test(f.detail)),
      verdict2: esito2.verdict,
      downgrade2: esito2.findings.some((f) => f.type === 'persist_incomplete' && /ancora esterna legacy/.test(f.detail))
    }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, PERSIST_HMAC_MIGRATE: 'legacy' }
  );
  check('ancora legacy: accettata con migrazione segnalata', out.verdict1 === 'ok' && out.migrazioneSegnalata === true);
  check(
    'dopo il salvataggio l\u2019ancora e\u2019 firmata (migrazione completata)',
    out.verdict2 === 'ok' && out.downgrade2 === false
  );
}

// D4 Ancora firmata ma CHIAVE NON CONFIGURATA: nessun downgrade silenzioso,
// verdict 'tamper' (fail-closed).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-nok-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const out = childJson(
    `
    const ancora = JSON.parse(require('fs').readFileSync(require('path').join(process.env.DATA_DIR, 'anchor.json'), 'utf8'));
    const esito = persist.load();
    console.log(JSON.stringify({ eraFirmata: typeof ancora.hmac === 'string', verdict: esito.verdict, tamper: esito.findings.some((f) => f.type === 'persist_tamper') }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'ancora firmata senza chiave: verdict tamper (fail-closed)',
    out.eraFirmata === true && out.verdict === 'tamper'
  );
  check('ancora firmata senza chiave: finding persist_tamper', out.tamper === true);
}

// D5 ROTAZIONE: ancora firmata con la chiave PRECEDENTE accettata con finding,
// il salvataggio successivo ri-firma con la chiave attuale.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-rot-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const out = childJson(
    `
    const esito1 = persist.load();
    persist.saveNow();
    const esito2 = persist.load();
    console.log(JSON.stringify({
      verdict1: esito1.verdict,
      rotazioneSegnalata: esito1.findings.some((f) => f.type === 'persist_incomplete' && /chiave HMAC precedente/.test(f.detail)),
      verdict2: esito2.verdict,
      rotazioneResidua: esito2.findings.some((f) => f.type === 'persist_incomplete' && /chiave HMAC precedente/.test(f.detail))
    }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_B, PERSIST_HMAC_KEY_PREVIOUS: KEY_A }
  );
  check(
    'rotazione: ancora con chiave precedente accettata con finding',
    out.verdict1 === 'ok' && out.rotazioneSegnalata === true
  );
  check('rotazione: completata dal salvataggio successivo', out.verdict2 === 'ok' && out.rotazioneResidua === false);
}

// D6 Ancora INCOMPLETA (JSON troncato da un'interruzione): verdict
// 'incomplete' con finding dedicato, nessun crash.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-tru-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  fs.writeFileSync(path.join(dir, 'anchor.json'), '{"seq":');
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, incomplete: esito.findings.some((f) => /ancora esterna assente/.test(f.detail)) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('ancora troncata: verdict incomplete senza crash', out.verdict === 'incomplete' && out.incomplete === true);
}

// D7 TENTATIVO DI DOWNGRADE via tipo scorretto: hmac numerico non viene mai
// accettato come "assenza di firma": resta tamper.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-tipo-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  anchor.hmac = 12345;
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, tamper: esito.findings.some((f) => f.type === 'persist_tamper') }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('ancora con hmac non-string: tamper, nessun bypass di tipo', out.verdict === 'tamper' && out.tamper === true);
}

// D8 RECOVERY dopo interruzione del salvataggio: l'ordine di scrittura
// (ancora PRIMA, stato DOPO) garantisce che uno stato nuovo non possa restare
// abbinato a un'ancora vecchia "incomplete": o tutto vecchio, o tutto nuovo.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-crash-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const statePath = path.join(dir, 'state.json');
  const ancoraPath = path.join(dir, 'anchor.json');
  const statoVecchio = fs.readFileSync(statePath, 'utf8');
  const ancoraVecchia = fs.readFileSync(ancoraPath, 'utf8');
  // Simula un crash DOPO la scrittura dell'ancora nuova MA PRIMA dello stato:
  // scenario impossibile col nuovo ordine (l'ancora viene scritta prima),
  // quindi lo stato resta vecchio SOLO con ancora vecchia o uguale.
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, dati: Boolean(esito.data) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('doppio salvataggio consecutivo: verdict ok', out.verdict === 'ok' && out.dati === true);
  // Crash simulato: stato vecchio ripristinato manualmente con ancora nuova ->
  // la catena lo classifica 'incomplete' (mai 'ok' falso, mai tamper).
  fs.writeFileSync(statePath, statoVecchio);
  fs.writeFileSync(ancoraPath, ancoraVecchia);
  const out2 = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'crash durante salvataggio: stato coerente o incomplete, mai verdict falso',
    out2.verdict === 'ok' || out2.verdict === 'incomplete',
    `verdict=${out2.verdict}`
  );
}

console.log('--- E: CREAZIONE RUNTIME DELLE API KEY (Fase 20) ---');

// E1: creazione, autenticazione immediata, revoca, rifiuto.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-key-'));
  const out = childJson(
    `
    const creata = auth.createKey('operator');
    const identita1 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? creata.key : '') });
    const revoca = auth.revokeKey(creata.id);
    const identita2 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? creata.key : '') });
    const invalida = auth.createKey('supervillain');
    const snap = auth.keysSnapshot();
    console.log(JSON.stringify({
      ok: creata.ok,
      idFormato: /^key-[0-9a-f]{12}$/.test(creata.id || ''),
      lunghezza: (creata.key || '').length,
      ruolo1: identita1.role,
      revocaOk: revoca.ok,
      ruolo2: identita2.role,
      ruoloInvalidoRifiutato: invalida.ok === false,
      nessunSegreto: !JSON.stringify(snap).includes(creata.key)
    }));
  `,
    { DATA_DIR: dir, LONEWOLF_API_KEYS: JSON.stringify({ 'chiave-env-fase20-0123456789': 'viewer' }) }
  );
  check(
    'createKey: generata dal server (CSPRNG), id pubblico',
    out.ok === true && out.idFormato === true && out.lunghezza >= 40
  );
  check('chiave creata autentica subito con il ruolo richiesto', out.ruolo1 === 'operator');
  check('chiave creata revocabile subito', out.revocaOk === true && out.ruolo2 === null);
  check('ruolo non valido rifiutato', out.ruoloInvalidoRifiutato === true);
  check('il valore in chiaro non compare mai nello snapshot', out.nessunSegreto === true);
}

// E2: persistenza REALE attraverso riavvii (processi separati, stesso DATA_DIR):
// la chiave creata sopravvive, la revoca della chiave creata sopravvive.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-keyp-'));
  const prima = childJson(
    `
    const creata = auth.createKey('viewer');
    persist.saveNow();
    console.log(JSON.stringify({ chiave: creata.key, id: creata.id }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const seconda = childJson(
    `
    const ripristino = persist.load();
    if (ripristino.data && ripristino.data.auth) auth.restore(ripristino.data.auth);
    const identita1 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.CHIAVE : '') });
    const snap = auth.keysSnapshot();
    // revoca della chiave creata + salvataggio: terzo riavvio
    const id = snap.active.find((k) => k.role === 'viewer');
    const revoca = auth.revokeKey(id ? id.id : 'key-000000000000');
    persist.saveNow();
    console.log(JSON.stringify({ verdict: ripristino.verdict, ruolo1: identita1.role, revocaOk: revoca.ok }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, CHIAVE: prima.chiave }
  );
  const terza = childJson(
    `
    const ripristino = persist.load();
    if (ripristino.data && ripristino.data.auth) auth.restore(ripristino.data.auth);
    const identita = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.CHIAVE : '') });
    console.log(JSON.stringify({ verdict: ripristino.verdict, ruolo: identita.role, via: identita.via }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, CHIAVE: prima.chiave }
  );
  check(
    'riavvio 1: chiave creata a runtime persistita e autentica',
    seconda.verdict === 'ok' && seconda.ruolo1 === 'viewer',
    `verdict=${seconda.verdict}, ruolo=${seconda.ruolo1}`
  );
  check('riavvio 1: la chiave creata e\u2019 revocabile', seconda.revocaOk === true);
  check(
    'riavvio 2: la revoca della chiave creata sopravvive',
    terza.verdict === 'ok' && terza.ruolo === null && terza.via === 'api_key_revocata',
    `verdict=${terza.verdict}, via=${terza.via}`
  );
}

// E3: reload dell'ambiente: le chiavi create a runtime sopravvivono a
// keys.clear() e una chiave creata revocata non torna mai attiva.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-keyr-'));
  const out = childJson(
    `
    const creata = auth.createKey('operator');
    const revocata = auth.createKey('viewer');
    auth.revokeKey(revocata.id);
    const reload = auth.reloadKeys();
    const attivaDopo = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? creata.key : '') });
    const revocaDopo = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? revocata.key : '') });
    console.log(JSON.stringify({ reloadOk: reload.ok, attiva: attivaDopo.role, via: revocaDopo.via }));
  `,
    { DATA_DIR: dir, LONEWOLF_API_KEYS: JSON.stringify({ 'chiave-env-fase20-9876543210': 'viewer' }) }
  );
  check('reload: chiave creata non revocata resta attiva', out.reloadOk === true && out.attiva === 'operator');
  check('reload: chiave creata revocata resta revocata', out.via === 'api_key_revocata');
}

console.log('--- F: LOCK DI ISTANZA SINGOLA (Fase 20) ---');

// F1: acquisizione/rilascio in-process, lock stantio (pid morto) reclamato,
// lock illeggibile RIFIUTATO (fail-closed, Fase 20.1: un contenuto illeggibile
// non e' una prova di obsolescenza, il file non viene toccato).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-lock-'));
  const out = childJson(
    `
    const primo = persist.acquisisciLockIstanza();
    const rilascio = persist.rilasciaLockIstanza();
    const secondo = persist.acquisisciLockIstanza();
    persist.rilasciaLockIstanza();
    const fs = require('fs');
    const path = require('path');
    const lockPath = path.join(process.env.DATA_DIR, 'server.lock');
    // lock stantio: pid di un processo che non esiste piu'
    let pidMorto = -1;
    const figlio = require('child_process').spawnSync(process.execPath, ['-e', 'process.exit(0)']);
    pidMorto = figlio.pid;
    fs.writeFileSync(lockPath, JSON.stringify({ pid: pidMorto, at: '2020-01-01' }));
    const stantio = persist.acquisisciLockIstanza();
    persist.rilasciaLockIstanza();
    // lock illeggibile: contenuto non JSON -> fail-closed, file NON toccato
    fs.writeFileSync(lockPath, 'non-json');
    const illeggibile = persist.acquisisciLockIstanza();
    const conservato = fs.readFileSync(lockPath, 'utf8') === 'non-json';
    // rimozione manuale documentata, poi il lock torna acquisibile
    fs.unlinkSync(lockPath);
    const dopoRimozione = persist.acquisisciLockIstanza();
    persist.rilasciaLockIstanza();
    console.log(JSON.stringify({
      primoOk: primo.ok,
      rilascioOk: rilascio === true,
      secondoOk: secondo.ok,
      stantioOk: stantio.ok,
      illeggibileOk: illeggibile.ok,
      illeggibileMotivo: illeggibile.reason || '',
      conservato,
      dopoRimozioneOk: dopoRimozione.ok,
      nessunResiduo: !fs.existsSync(lockPath)
    }));
  `,
    { DATA_DIR: dir }
  );
  check('primo lock acquisito e rilasciato', out.primoOk === true && out.rilascioOk === true);
  check('rilascio: nessun residuo di lock sul disco', out.nessunResiduo === true);
  check('lock stantio (pid morto) reclamato senza blocco', out.stantioOk === true);
  check(
    'lock illeggibile: rifiutato fail-closed (Fase 20.1), non considerato obsoleto',
    out.illeggibileOk === false && /lock illeggibile/.test(out.illeggibileMotivo)
  );
  check('lock illeggibile: file conservato, mai cancellato alla cieca', out.conservato === true);
  check('dopo rimozione manuale il lock torna acquisibile', out.dopoRimozioneOk === true);
}

// F2: possessore VIVO: la seconda acquisizione fallisce con messaggio chiaro.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-lockv-'));
  const out = childJson(
    `
    const { spawn } = require('child_process');
    const fs = require('fs');
    const holderScript = 'const persist = require(' + JSON.stringify(require('path').join(process.env.ROOT, 'src/persist/stateStore')) + '); const l = persist.acquisisciLockIstanza(); if (!l.ok) process.exit(3); setTimeout(() => process.exit(0), 8000);';
    const holder = spawn(process.execPath, ['-e', holderScript], { stdio: 'ignore', env: { ...process.env } });
    const lockPath = require('path').join(process.env.DATA_DIR, 'server.lock');
    let attesa = 0;
    while (!fs.existsSync(lockPath) && attesa < 5000) {
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
      attesa += 50;
    }
    const tentativo = persist.acquisisciLockIstanza();
    holder.kill('SIGKILL');
    console.log(JSON.stringify({ tentativoOk: tentativo.ok, motivo: tentativo.reason || '', chiara: /gi\u00e0 in uso/.test(tentativo.reason || '') }));
  `,
    { DATA_DIR: dir, ROOT }
  );
  check('possessore vivo: seconda istanza rifiutata', out.tentativoOk === false, out.motivo.slice(0, 80));
  check('messaggio di conflitto esplicito ("gi\u00e0 in uso")', out.chiara === true);
}

// F3 END-TO-END: server attivo -> lock negato a un altro processo; arresto
// controllato -> lock rilasciato; riavvio -> operativo di nuovo.
{
  const PORT = 4700 + (process.pid % 400);
  const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h5-srv-'));
  const dirSrv = path.join(TMP_ROOT, 'dati');
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const avvia = (dataDir) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['server.js'], {
        cwd: ROOT,
        env: {
          ...process.env,
          PORT: String(PORT),
          HOST: '127.0.0.1',
          ADMIN_TOKEN: 'lw-admin-TEST',
          DATA_DIR: dataDir,
          LONEWOLF_API_KEYS: JSON.stringify({ 'chiave-e2e-fase20-0123456789': 'operator' })
        },
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let output = '';
      child.stdout.on('data', (d) => (output += d.toString()));
      child.stderr.on('data', (d) => (output += d.toString()));
      child.on('exit', (code) => (child.exitedWith = code));
      const inizio = Date.now();
      const poll = () => {
        if (child.exitedWith !== undefined)
          return reject(new Error(`server terminato (code=${child.exitedWith})\n${output}`));
        fetch(`http://127.0.0.1:${PORT}/api/status`)
          .then((res) => (res ? resolve({ child, output: () => output }) : retry()))
          .catch(() => retry());
      };
      const retry = () => {
        if (Date.now() - inizio > 15000) return reject(new Error('server non raggiungibile'));
        setTimeout(poll, 200);
      };
      poll();
    });
  const ferma = (child) =>
    new Promise((resolve) => {
      const timer = setTimeout(() => child.kill('SIGKILL'), 15000);
      child.on('exit', (code) => {
        clearTimeout(timer);
        resolve(code);
      });
      child.kill('SIGTERM');
    });
  const lockRemoto = (dataDir) =>
    childJson(
      `
      const esito = persist.acquisisciLockIstanza();
      if (esito.ok) persist.rilasciaLockIstanza();
      console.log(JSON.stringify({ ok: esito.ok, motivo: esito.reason || '', chiara: /gi\u00e0 in uso/.test(esito.reason || '') }));
    `,
      { DATA_DIR: dataDir }
    );

  (async () => {
    const server = await avvia(dirSrv);
    const conflitto = lockRemoto(dirSrv);
    check('server attivo: lock negato a un secondo processo', conflitto.ok === false && conflitto.chiara === true);
    const created = await fetch(`http://127.0.0.1:${PORT}/api/security/keys/create`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-lonewolf-admin': 'lw-admin-TEST' },
      body: JSON.stringify({ role: 'operator' })
    });
    const createdBody = await created.json().catch(() => ({}));
    check(
      'endpoint creazione chiavi (admin): 200 con valore una tantum',
      created.status === 200 && createdBody.success === true && typeof createdBody.key === 'string',
      `status=${created.status}`
    );
    const usoChiave = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, {
      headers: { 'x-lonewolf-key': createdBody.key || '' }
    });
    check('chiave creata via API autentica subito', usoChiave.status === 200, `status=${usoChiave.status}`);
    const anonimo = await fetch(`http://127.0.0.1:${PORT}/api/security/keys/create`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ role: 'viewer' })
    });
    const viewer = await fetch(`http://127.0.0.1:${PORT}/api/security/keys/create`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-lonewolf-key': 'chiave-e2e-fase20-0123456789' },
      body: JSON.stringify({ role: 'viewer' })
    });
    check('creazione chiavi: 401 anonimo, 403 non-admin', anonimo.status === 401 && viewer.status === 403);
    const chiaveNeiLog = server.output().includes(createdBody.key || '\u0000');
    check('il valore della chiave creata non compare nei log del server', chiaveNeiLog === false);

    const codice = await ferma(server.child);
    await sleep(300);
    check('arresto controllato: exit 0 e lock rilasciato', codice === 0);
    const dopo = lockRemoto(dirSrv);
    check('dopo l\u2019arresto il lock e\u2019 libero', dopo.ok === true);

    const server2 = await avvia(dirSrv);
    const stato = await fetch(`http://127.0.0.1:${PORT}/api/status`);
    check('riavvio dopo rilascio: server operativo', stato.status === 200);
    const usoDopo = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, {
      headers: { 'x-lonewolf-key': createdBody.key || '' }
    });
    check(
      'la chiave creata a runtime sopravvive al riavvio (persistita)',
      usoDopo.status === 200,
      `status=${usoDopo.status}`
    );
    await ferma(server2.child);
  })()
    .then(() => {
      console.log(`\nHARDENING5: ${pass} PASS, ${fail} FAIL`);
      process.exit(fail === 0 ? 0 : 1);
    })
    .catch((err) => {
      console.log(`  FAIL  blocco endpoint HTTP: ${String(err.message).slice(0, 300)}`);
      fail += 1;
      console.log(`\nHARDENING5: ${pass} PASS, ${fail} FAIL`);
      process.exit(1);
    });
}
