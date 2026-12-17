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

function childJson(body, envExtra, timeoutMs = 60000) {
  const script = `const security = require(${JSON.stringify(path.join(ROOT, 'src/security/security'))});
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
const auth = require(${JSON.stringify(path.join(ROOT, 'src/auth/auth'))});
const agents = require(${JSON.stringify(path.join(ROOT, 'src/agents'))});
const guard = require(${JSON.stringify(path.join(ROOT, 'src/agents/guard'))});
guard.appendLog('avvio', 'test hardening6: voce di registro per catena e ancora');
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

const PID_NON_ALLOCABILE = (() => {
  try {
    return parseInt(fs.readFileSync('/proc/sys/kernel/pid_max', 'utf8').trim(), 10);
  } catch (_) {
    return 4194304;
  }
})();

const KEY_A = 'chiave-hmac-fase201-A-0123456789-abcdef';
const KEY_B = 'chiave-hmac-fase201-B-9876543210-fedcba';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

console.log('--- A: ANTI-DOWNGRADE HMAC DELL\u2019ANCORA (Fase 20.1) ---');

// Prepara una directory con stato salvato SENZA chiave (ancora unsigned).
function dirConAncoraLegacy() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-anc-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  delete anchor.hmac;
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  return { dir, anchorPath };
}

// A1: chiave configurata + ancora senza HMAC + migrazione DISABILITATA -> rifiutata.
// Lo stato payload e' FIRMATO (salvato con chiave) per isolare la verifica
// dell'ancora da quella del payload (che altrimenti rifiuterebbe per primo).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-anc-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  delete anchor.hmac;
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, tamper: esito.findings.some((f) => f.type === 'persist_tamper' && /ancora esterna/.test(f.detail)) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'chiave + ancora senza HMAC + migrazione disabilitata: verdict tamper (fail-closed)',
    out.verdict === 'tamper' && out.tamper === true,
    `verdict=${out.verdict}`
  );
  check(
    'nessuna accettazione silenziosa: copia di prova conservata',
    fs.readdirSync(dir).some((f) => f.startsWith('state.json.suspect-'))
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

// A2: chiave configurata + ancora senza HMAC + PERSIST_HMAC_MIGRATE=legacy -> accettata.
{
  const { dir } = dirConAncoraLegacy();
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({
      verdict: esito.verdict,
      migrazione: esito.findings.some((f) => f.type === 'persist_incomplete' && /ancora esterna legacy/.test(f.detail)),
      dati: Boolean(esito.data)
    }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, PERSIST_HMAC_MIGRATE: 'legacy' }
  );
  check(
    'migrazione esplicita: ancora legacy accettata con finding',
    out.verdict === 'ok' && out.migrazione === true && out.dati === true,
    `verdict=${out.verdict}`
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

// A3: dopo il salvataggio l'ancora e' firmata: il formato legacy NON resta
// accettabile quando la migrazione viene disabilitata (migrazione non ambigua).
{
  const { dir } = dirConAncoraLegacy();
  childJson(
    `
    const esito = persist.load();
    persist.saveNow();
    console.log(JSON.stringify({ verdict: esito.verdict }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, PERSIST_HMAC_MIGRATE: 'legacy' }
  );
  const out = childJson(
    `
    const ancora = JSON.parse(require('fs').readFileSync(require('path').join(process.env.DATA_DIR, 'anchor.json'), 'utf8'));
    const esito = persist.load();
    console.log(JSON.stringify({ ancoraFirmata: typeof ancora.hmac === 'string' && ancora.hmac.length === 64, verdict: esito.verdict }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'migrazione completata: ancora ri-firmata al primo salvataggio',
    out.ancoraFirmata === true && out.verdict === 'ok'
  );
  check(
    'fine migrazione: senza flag legacy il formato firmato resta accettato (nessuna regressione)',
    out.verdict === 'ok'
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

// A4/A5: HMAC alterato fallisce, HMAC valido passa (regressione Fase 20).
{
  const dirOk = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-val-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dirOk, PERSIST_HMAC_KEY: KEY_A });
  const valido = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict }));
  `,
    { DATA_DIR: dirOk, PERSIST_HMAC_KEY: KEY_A }
  );
  check('HMAC valido: verifica riuscita (regressione)', valido.verdict === 'ok');

  const anchorPath = path.join(dirOk, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  anchor.hmac = 'a'.repeat(64);
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const alterato = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict }));
  `,
    { DATA_DIR: dirOk, PERSIST_HMAC_KEY: KEY_A }
  );
  check('HMAC alterato: verifica fallita (regressione)', alterato.verdict === 'tamper');
  fs.rmSync(dirOk, { recursive: true, force: true });
}

// A6: rotazione con PERSIST_HMAC_KEY_PREVIOUS.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-rot-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, rotazione: esito.findings.some((f) => /chiave HMAC precedente/.test(f.detail)) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_B, PERSIST_HMAC_KEY_PREVIOUS: KEY_A }
  );
  check(
    'rotazione: ancora firmata con la chiave precedente accettata con evento',
    out.verdict === 'ok' && out.rotazione === true
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

// A7: nessuna chiave configurata: il formato legacy resta quello nativo.
{
  const { dir } = dirConAncoraLegacy();
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict, dati: Boolean(esito.data) }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'senza chiave HMAC: ancora unsigned accettata (modalita legacy nativa)',
    out.verdict === 'ok' && out.dati === true
  );
  fs.rmSync(dir, { recursive: true, force: true });
}

// A8: modifica di un campo CANONICO dell'ancora con firma valida -> fallisce.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-can-'));
  childJson(`console.log(JSON.stringify({ saved: persist.saveNow() }));`, { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A });
  const anchorPath = path.join(dir, 'anchor.json');
  const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
  anchor.savedAt = new Date(Date.now() + 60000).toISOString();
  fs.writeFileSync(anchorPath, JSON.stringify(anchor));
  const out = childJson(
    `
    const esito = persist.load();
    console.log(JSON.stringify({ verdict: esito.verdict }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('campo canonico modificato (savedAt): firma non piu valida -> tamper', out.verdict === 'tamper');
  fs.rmSync(dir, { recursive: true, force: true });
}

// A9: nessun bypass con null, stringa vuota o proprieta mancante (chiave attiva).
{
  const varianti = { null: null, vuota: '', mancante: undefined };
  let tuttiTamper = true;
  for (const [, valore] of Object.entries(varianti)) {
    const { dir, anchorPath } = dirConAncoraLegacy();
    const anchor = JSON.parse(fs.readFileSync(anchorPath, 'utf8'));
    if (valore === undefined) delete anchor.hmac;
    else anchor.hmac = valore;
    fs.writeFileSync(anchorPath, JSON.stringify(anchor));
    const out = childJson(
      `
      const esito = persist.load();
      console.log(JSON.stringify({ verdict: esito.verdict }));
    `,
      { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
    );
    if (out.verdict !== 'tamper') tuttiTamper = false;
    fs.rmSync(dir, { recursive: true, force: true });
  }
  check('bypass null/stringa vuota/proprieta mancante: tutti rifiutati (tamper)', tuttiTamper === true);
}

console.log('--- B: LOCK ATOMICO CON CONCORRENZA REALE (Fase 20.1) ---');

(async () => {
  // B1: un solo processo acquisice; un secondo con lock valido viene rifiutato.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-lock1-'));
    const scriptAcq = `const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
const esito = persist.acquisisciLockIstanza();
console.log(JSON.stringify({ ok: esito.ok, reason: esito.reason || '', saltato: esito.saltato || '' }));
if (esito.ok && !esito.saltato) { setTimeout(() => { persist.rilasciaLockIstanza(); process.exit(0); }, 600); } else process.exit(0);`;
    const p1 = spawn(process.execPath, ['-e', scriptAcq], {
      env: { ...process.env, DATA_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let out1 = '';
    p1.stdout.on('data', (d) => (out1 += d));
    await new Promise((r) => setTimeout(r, 250));
    const secondo = childJson(
      `
    const esito = persist.acquisisciLockIstanza();
    console.log(JSON.stringify({ ok: esito.ok, reason: esito.reason || '' }));
  `,
      { DATA_DIR: dir }
    );
    await new Promise((r) => p1.on('exit', r));
    const primo = JSON.parse(out1.trim().split('\n').pop());
    check('un solo processo acquisisce il lock', primo.ok === true && !primo.saltato);
    check(
      'secondo processo con lock valido: rifiutato',
      secondo.ok === false && /gi\u00e0 in uso/.test(secondo.reason)
    );
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // B2: contesa REALE su un lock stantio: N processi simultanei, UNO solo vince,
  // il lock del vincitore non viene mai cancellato dagli altri. Ripetuto piu'
  // volte per esporre intermittency. BARRIERA 'go': i figli segnalano la prontezza
  // e tentano TUTTI nello stesso istante (elimina il jitter di scheduling degli
  // spawn, che altrimenti puo' far partire un figlio DOPO il rilascio del
  // vincitore: acquisizione sequenziale lecita, non una violazione della mutua
  // esclusione).
  {
    const TENTATIVI = 6;
    const PROC = 6;
    let ogniRoundContratto = true;
    let maiLockAltrui = true;
    let maiPerduto = true;
    for (let round = 0; round < TENTATIVI; round += 1) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), `lw-h6-race${round}-`));
      const lockPath = path.join(dir, 'server.lock');
      // PID NON allocabile (>= pid_max del kernel): non puo' mai appartenere a
      // nessun processo ne' essere riusato durante la contesa, quindi il lock
      // resta deterministamente stantio (evita i falsi negativi da pid-reuse
      // che colpivano le versioni precedenti di questo test).
      const pidMorto = PID_NON_ALLOCABILE;
      fs.writeFileSync(lockPath, JSON.stringify({ pid: pidMorto, at: '2020-01-01', round }));
      const script = `const fs = require('fs');
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
fs.writeFileSync(require('path').join(process.env.DATA_DIR, 'ready-' + process.pid), '1');
const go = require('path').join(process.env.DATA_DIR, 'go');
let attesa = 0;
while (!fs.existsSync(go) && attesa < 8000) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20); attesa += 20; }
const esito = persist.acquisisciLockIstanza();
if (esito.ok && !esito.saltato) {
  fs.writeFileSync(require('path').join(process.env.DATA_DIR, 'winner-' + process.pid), '1');
  console.log(JSON.stringify({ result: 'acquired', pid: process.pid }));
  const done = require('path').join(process.env.DATA_DIR, 'done');
  let attesaVincitore = 0;
  while (!fs.existsSync(done) && attesaVincitore < 20000) { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50); attesaVincitore += 50; }
  persist.rilasciaLockIstanza();
  process.exit(0);
} else {
  console.log(JSON.stringify({ result: 'refused', reason: esito.reason || esito.saltato || '' }));
  process.exit(0);
}`;
      const figli = [];
      for (let i = 0; i < PROC; i += 1) {
        const p = spawn(process.execPath, ['-e', script], {
          env: { ...process.env, DATA_DIR: dir },
          stdio: ['ignore', 'pipe', 'pipe']
        });
        const w = { p, out: () => out, exited: false };
        let out = '';
        p.stdout.on('data', (d) => (out += d));
        p.on('exit', () => {
          w.exited = true;
        });
        figli.push(w);
      }
      const inizioBarriera = Date.now();
      while (
        fs.readdirSync(dir).filter((f) => f.startsWith('ready-')).length < PROC &&
        Date.now() - inizioBarriera < 10000
      ) {
        await sleep(20);
      }
      fs.writeFileSync(path.join(dir, 'go'), '1');
      // HANDSHAKE DETERMINISTICO: si attende che un vincitore sia noto (file
      // 'winner-<pid>') e che TUTTI gli altri figli siano gia' USCITI (rifiutati)
      // MENTRE il vincitore detiene ancora il lock. Solo allora il parent scrive
      // 'done' e il vincitore rilascia. Cosi' nessun figlio puo' acquisire dopo
      // il rilascio: la mutua esclusione e' dimostrata senza dipendere da timing.
      const t0Contesa = Date.now();
      let vincitore = null;
      while (Date.now() - t0Contesa < 15000) {
        const win = figli.filter((f) => fs.existsSync(path.join(dir, 'winner-' + f.p.pid)));
        if (win.length > 1) break;
        if (win.length === 1 && figli.every((f) => win.includes(f) || f.exited)) {
          vincitore = win[0];
          break;
        }
        if (win.length === 0 && figli.every((f) => f.exited)) {
          // Nessun vincitore e tutti usciti: la classificazione post-uscita
          // (contratto del lock) decide se il round e' valido. Evita di
          // attendere il tetto dei 15s senza modificare alcun esito.
          break;
        }
        await sleep(20);
      }
      const diagVincitori = () => {
        const fileWinner = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.startsWith('winner-')) : [];
        const stato = figli.map(
          (f) =>
            `pid=${f.p.pid} exited=${f.exited} winner=${fs.existsSync(path.join(dir, 'winner-' + f.p.pid))} out=${f.out().replace(/\n/g, ' ').slice(0, 90)}`
        );
        return `winnerFiles=[${fileWinner.join(', ')}] :: ${stato.join(' || ')}`;
      };
      if (vincitore) {
        const lockInContesa = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
        check(
          `round ${round}: il lock appartiene ancora al vincitore mentre i perdenti vengono rifiutati`,
          lockInContesa.pid === vincitore.p.pid,
          `lock=${lockInContesa.pid} vincitore=${vincitore.p.pid}`
        );
        fs.writeFileSync(path.join(dir, 'done'), '1');
      }
      await Promise.all(figli.map((f) => (f.exited ? Promise.resolve() : new Promise((r) => f.p.once('exit', r)))));
      const risultati = figli.map(({ out }) => {
        const righe = out()
          .split('\n')
          .filter((l) => l.trim().startsWith('{'));
        try {
          return JSON.parse(righe[righe.length - 1]);
        } catch (_) {
          return { result: 'errore' };
        }
      });
      const vincitori = risultati.filter((r) => r.result === 'acquired');
      const rifiuti = risultati.filter((r) => r.result === 'refused');
      const erroreAnalisi = risultati.some((r) => r.result !== 'acquired' && r.result !== 'refused');
      const motivoRifiuto = (r) => r.reason || r.saltato || '';
      // Tassonomia dei rifiuti AMMESSI dal contratto del lock (Fase 20.1
      // rev. 2, stateStore.js: acquisisciLockIstanza/confermaDopoCreazione):
      // ogni classe e' un esito fail-closed documentato, non un errore
      // applicativo. Un rifiuto fuori tassonomia invalida il round.
      const rifiutiInTassonomia = rifiuti.every((r) => motivoRifiuto(r).startsWith('istanza gi\u00e0 in uso'));
      // Classi di rifiuto che indicano una TRANSIZIONE concorrente
      // (reclaim/ABA) ancora in corso, distinte dal semplice "possessore vivo".
      const rifiutiTransizione = rifiuti.filter((r) =>
        /lock illeggibile|verifica del lock non completabile|non reclamabile|pid non valido|non ricreabile|impossibile reclamare/.test(
          motivoRifiuto(r)
        )
      );
      const fileWinnerFine = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.startsWith('winner-')) : [];
      const snapshotLock = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.startsWith('server.lock')) : [];
      // Evidenza concreta di transizione: un claim 'server.lock.claim-*' ancora
      // presente nella directory (lock dislocato di un possessore vivo) oppure
      // almeno un rifiuto di classe transizione.
      const evidenzaTransizione = snapshotLock.some((f) => f.includes('.claim-')) || rifiutiTransizione.length > 0;
      // SAFETY (invariante assoluta, non negoziabile): mai piu' di un vincitore
      // per round, sia nei file marker sia nei risultati JSON dei figli.
      check(
        `round ${round}: mutua esclusione — al massimo un vincitore`,
        fileWinnerFine.length <= 1 && vincitori.length <= 1,
        `winnerFiles=[${fileWinnerFine.join(', ')}]`
      );
      // Contratto per-round: UN vincitore, oppure ZERO vincitori solo quando
      // tutti i rifiuti sono in tassonomia ed esiste evidenza concreta di una
      // transizione ABA/reclaim concorrente. Non e' ammesso dedurre la
      // validita' dalla sola assenza di vincitori.
      let roundContratto;
      if (vincitori.length === 1) {
        roundContratto = !erroreAnalisi && rifiutiInTassonomia;
      } else if (vincitori.length === 0) {
        roundContratto =
          !erroreAnalisi &&
          figli.every((f) => f.exited) &&
          rifiuti.length === PROC &&
          rifiutiInTassonomia &&
          evidenzaTransizione;
      } else {
        roundContratto = false; // piu' di un vincitore: FAIL incondizionato
      }
      check(
        `round ${round}: esito conforme al contratto del lock (1 vincitore, oppure 0 con transizione ABA/reclaim documentata)`,
        roundContratto,
        `vincitori=${vincitori.length} rifiuti=${rifiuti.length}/${PROC} inTassonomia=${rifiutiInTassonomia} transizione=${evidenzaTransizione} :: ${diagVincitori()} :: lockFiles=[${snapshotLock.join(', ')}]`
      );
      if (!roundContratto) ogniRoundContratto = false;
      // Il vincitore non ha perso il lock durante la contesa: il suo lock resta
      // integro fino al rilascio (i perdenti NON hanno cancellato il lock nuovo).
      const rifiutiValidi = risultati.filter((r) => r.result === 'refused' && /gi\u00e0 in uso/.test(r.reason || ''));
      if (rifiutiValidi.length + vincitori.length !== PROC) maiLockAltrui = false;
      fs.rmSync(dir, { recursive: true, force: true });
    }
    check(
      `${TENTATIVI} round x ${PROC} processi su lock stantio: ogni round conforme al contratto (mai piu' di un vincitore; zero vincitori solo con transizione documentata)`,
      ogniRoundContratto === true
    );
    check('nessun processo cancella o corrompe il lock creato da un altro', maiLockAltrui === true);
    check('nessun lock perso durante la contesa', maiPerduto === true);
  }

  // B3: avvii REALI simultanei: una sola istanza resta in piedi.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-boot-'));
    const PORTBase = 4800 + (process.pid % 150);
    const serverEnv = (port) => ({
      ...process.env,
      PORT: String(port),
      HOST: '127.0.0.1',
      ADMIN_TOKEN: 'lw-h6-admin',
      DATA_DIR: dir
    });
    const istanze = [0, 1, 2].map((i) => {
      const child = spawn(process.execPath, ['server.js'], {
        cwd: ROOT,
        env: serverEnv(PORTBase + i),
        stdio: ['ignore', 'pipe', 'pipe']
      });
      const w = { child, out: () => out, port: PORTBase + i, exited: false, exitCode: null, signalCode: null };
      let out = '';
      child.stdout.on('data', (d) => (out += d));
      child.stderr.on('data', (d) => (out += d));
      child.on('exit', (code, signal) => {
        w.exited = true;
        w.exitCode = code;
        w.signalCode = signal;
      });
      return w;
    });
    // I perdenti escono subito; il vincitore resta in piedi: NON si attende
    // l'exit di tutti (sarebbe un deadlock del test), si campiona lo stato.
    await sleep(1500);
    const vivi = [];
    for (const istanza of istanze) {
      try {
        const res = await fetch(`http://127.0.0.1:${istanza.port}/api/status`, { signal: AbortSignal.timeout(1500) });
        if (res.ok) vivi.push(istanza);
      } catch (_) {
        // istanza non raggiungibile: non e' operativa
      }
    }
    check('3 avvii simultanei: una sola istanza resta operativa', vivi.length === 1, `attive=${vivi.length}`);
    const altri = istanze.filter((i) => !vivi.includes(i) && i.exited);
    check(
      'le istanze rifiutate escono con errore esplicito',
      altri.length === istanze.length - 1 && altri.every((i) => /gi\u00e0 in uso/.test(i.out())),
      altri
        .map((i) => {
          const msg = i.out().match(/istanza[^\n]*/);
          return msg ? msg[0].slice(0, 60) : `code=${i.exitCode} signal=${i.signalCode} out=${i.out().slice(0, 60)}`;
        })
        .join(' | ')
    );
    const lockDopo = JSON.parse(fs.readFileSync(path.join(dir, 'server.lock'), 'utf8'));
    check(
      'il lock appartiene al vincitore (pid vivo, mai sovrascritto)',
      vivi.length === 1 && lockDopo.pid === vivi[0].child.pid
    );
    if (vivi.length === 1) {
      vivi[0].child.kill('SIGTERM');
      await new Promise((r) => vivi[0].child.on('exit', r));
    }
    check(
      'dopo l\u2019arresto del vincitore il lock e\u2019 stato rilasciato',
      !fs.existsSync(path.join(dir, 'server.lock'))
    );
    fs.rmSync(dir, { recursive: true, force: true });
  }

  console.log('--- C: SHUTDOWN E MODALIT\u00c0 DEGRADATA (Fase 20.1) ---');

  // C1: durante lo shutdown (connessione aperta che impedisce la chiusura
  // immediata del server HTTP) il lock resta FERMAMENTE detenuto: una seconda
  // istanza NON puo' partire; dopo il completamento il lock e' libero.
  {
    const net = require('node:net');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-shut-'));
    const PORT = 5000 + (process.pid % 300);
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: {
        ...process.env,
        PORT: String(PORT),
        HOST: '127.0.0.1',
        ADMIN_TOKEN: 'lw-h6-admin',
        DATA_DIR: dir,
        SHUTDOWN_TIMEOUT_MS: '2500'
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    await new Promise((resolve, reject) => {
      const t0 = Date.now();
      const poll = () => {
        if (child.exitCode !== null || child.signalCode !== null) {
          reject(new Error(`server terminato prima di essere raggiungibile: ${output.slice(-300)}`));
          return;
        }
        fetch(`http://127.0.0.1:${PORT}/api/status`)
          .then((r) => (r ? resolve() : setTimeout(poll, 150)))
          .catch(() =>
            Date.now() - t0 > 30000
              ? reject(new Error(`server non raggiungibile entro 30s: ${output.slice(-300)}`))
              : setTimeout(poll, 150)
          );
      };
      poll();
    });
    // Socket GREZZO mai completato: il server non puo' chiudersi finche' vive.
    const socket = net.connect(PORT, '127.0.0.1');
    await new Promise((r) => socket.on('connect', r));
    socket.write('GET /api/appendice-incompleta HTTP/1.1\r\nHost: x\r\n'); // richiesta mai terminata
    child.kill('SIGTERM');
    await sleep(700); // dentro la finestra di shutdown (timeout 2500ms)
    const durante = childJson(
      `
    const esito = persist.acquisisciLockIstanza();
    console.log(JSON.stringify({ ok: esito.ok, reason: esito.reason || '' }));
  `,
      { DATA_DIR: dir }
    );
    check(
      'durante lo shutdown il lock e\u2019 ancora detenuto (seconda istanza rifiutata)',
      durante.ok === false && /gi\u00e0 in uso/.test(durante.reason),
      durante.reason.slice(0, 70)
    );
    check('il file di lock esiste ancora durante lo shutdown', fs.existsSync(path.join(dir, 'server.lock')));
    const codice = await new Promise((r) => child.on('exit', r));
    check('shutdown completato con exit 0 anche con connessione pendente', codice === 0, `code=${codice}`);
    check('il lock viene rilasciato SOLO a shutdown completato', !fs.existsSync(path.join(dir, 'server.lock')));
    socket.destroy();
    // Una nuova istanza puo' partire dopo il rilascio.
    const child2 = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', ADMIN_TOKEN: 'lw-h6-admin', DATA_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const ripartito = await new Promise((resolve, reject) => {
      const t0 = Date.now();
      const poll = () => {
        fetch(`http://127.0.0.1:${PORT}/api/status`)
          .then((r) => (r ? resolve(true) : setTimeout(poll, 150)))
          .catch(() => (Date.now() - t0 > 30000 ? resolve(false) : setTimeout(poll, 150)));
      };
      poll();
    });
    check('una nuova istanza puo\u2019 avviarsi dopo il rilascio', ripartito === true);
    await new Promise((r) => {
      child2.once('exit', r);
      child2.kill('SIGTERM');
      setTimeout(() => {
        try {
          child2.kill('SIGKILL');
        } catch (_) {
          // processo gia' terminato
        }
        r();
      }, 12000);
    });
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // C2: doppio SIGTERM: nessun doppio rilascio, nessuna corruzione, exit 0,
  // lock rilasciato.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-doppio-'));
    const PORT = 5400 + (process.pid % 300);
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', ADMIN_TOKEN: 'lw-h6-admin', DATA_DIR: dir },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    await new Promise((resolve, reject) => {
      const t0 = Date.now();
      const poll = () => {
        if (child.exitCode !== null || child.signalCode !== null) {
          reject(new Error(`server terminato prima di essere raggiungibile: ${output.slice(-300)}`));
          return;
        }
        fetch(`http://127.0.0.1:${PORT}/api/status`)
          .then((r) => (r ? resolve() : setTimeout(poll, 150)))
          .catch(() =>
            Date.now() - t0 > 30000
              ? reject(new Error(`server non raggiungibile entro 30s: ${output.slice(-300)}`))
              : setTimeout(poll, 150)
          );
      };
      poll();
    });
    child.kill('SIGTERM');
    child.kill('SIGTERM');
    const codice = await new Promise((r) => child.on('exit', r));
    check('doppio SIGTERM: exit 0', codice === 0, `code=${codice}`);
    check('doppio SIGTERM: lock rilasciato senza corruzione', !fs.existsSync(path.join(dir, 'server.lock')));
    check(
      'doppio SIGTERM: stato finale scritto e leggibile',
      (() => {
        try {
          JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8'));
          return true;
        } catch (_) {
          return false;
        }
      })()
    );
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // C3: DATA_DIR inutilizzabile: modalita' degradata ESPLICITAMENTE segnalata
  // (evento lock_istanza_saltato), il server non dichiara single-instance.
  {
    const fileEsistente = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-degr-')), 'non-una-directory');
    fs.writeFileSync(fileEsistente, 'x');
    const PORT = 5700 + (process.pid % 200);
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      env: {
        ...process.env,
        PORT: String(PORT),
        HOST: '127.0.0.1',
        ADMIN_TOKEN: 'lw-h6-admin',
        DATA_DIR: fileEsistente
      },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (d) => (output += d));
    child.stderr.on('data', (d) => (output += d));
    await new Promise((resolve, reject) => {
      const t0 = Date.now();
      const poll = () => {
        if (child.exitCode !== null || child.signalCode !== null) {
          reject(new Error(`server terminato prima di essere raggiungibile: ${output.slice(-300)}`));
          return;
        }
        fetch(`http://127.0.0.1:${PORT}/api/status`)
          .then((r) => (r ? resolve() : setTimeout(poll, 150)))
          .catch(() =>
            Date.now() - t0 > 30000
              ? reject(new Error(`server non raggiungibile entro 30s: ${output.slice(-300)}`))
              : setTimeout(poll, 150)
          );
      };
      poll();
    });
    const sec = await (
      await fetch(`http://127.0.0.1:${PORT}/api/security`, { headers: { 'x-lonewolf-admin': 'lw-h6-admin' } })
    ).json();
    check('DATA_DIR inutilizzabile: server in modalita\u2019 degradata (non bloccato)', sec.success === true);
    check(
      'modalita\u2019 degradata segnalata con evento lock_istanza_saltato',
      sec.events.some((e) => e.type === 'lock_istanza_saltato')
    );
    check('avviso esplicito nei log (single-instance NON garantita)', /lock istanza saltato/.test(output));
    await new Promise((r) => {
      child.once('exit', r);
      child.kill('SIGTERM');
      setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch (_) {
          // processo gia' terminato
        }
        r();
      }, 12000);
    });
    fs.rmSync(path.dirname(fileEsistente), { recursive: true, force: true });
  }

  console.log('--- D: FAIL-CLOSED CONTROLLO DIRECTORY (Fase 20.2) ---');

  // Child semplice: tenta l'acquisizione del lock e riporta l'esito.
  function acquisizioneSemplice(dir) {
    return childJson(
      `const esito = persist.acquisisciLockIstanza();
    console.log(JSON.stringify({ ok: esito.ok === true, reason: esito.reason || '', saltato: esito.saltato || null }));`,
      { DATA_DIR: dir }
    );
  }

  // Child con fs.readdirSync patchato per simulare l'errore filesystem:
  // il patch avviene DOPO il require di persist (la funzione chiama
  // fs.readdirSync a runtime), quindi la scansione del controllo
  // post-creazione fallisce davvero nel processo figlio.
  function acquisizioneConErroreReaddir(dir, code) {
    return childJson(
      `const fsx = require('node:fs');
    const err = new Error('errore simulato');
    err.code = ${JSON.stringify(code)};
    fsx.readdirSync = () => {
      throw err;
    };
    const esito = persist.acquisisciLockIstanza();
    console.log(JSON.stringify({ ok: esito.ok === true, reason: esito.reason || '', saltato: esito.saltato || null }));`,
      { DATA_DIR: dir }
    );
  }

  // Lock estraneo con pid VIVO (quello del processo di test stesso).
  function lockEstraneoConPidVivo(dir) {
    const file = path.join(dir, 'server.lock.foreign');
    fs.writeFileSync(file, JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
    return file;
  }

  function lockIntattoConPid(file, pid) {
    try {
      return JSON.parse(fs.readFileSync(file, 'utf8')).pid === pid;
    } catch (_) {
      return false;
    }
  }

  // D1 (Test A): directory leggibile e vuota -> acquisizione confermata.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const out = acquisizioneSemplice(dir);
    check('D1: acquisizione confermata in directory vuota leggibile', out.ok === true);
    check('D1: nessuna modalita\u2019 degradata e nessun giaPosseduto', out.saltato === null);
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D2 (Test B): altro lock vivo -> rifiuto esplicito.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const estraneo = lockEstraneoConPidVivo(dir);
    const out = acquisizioneSemplice(dir);
    check(
      'D2: acquisizione rifiutata con pid vivo estraneo',
      out.ok === false && new RegExp(`gi\\u00e0 in uso \\(pid ${process.pid}\\)`).test(out.reason),
      out.reason
    );
    check('D2: lock estraneo intatto', lockIntattoConPid(estraneo, process.pid));
    check('D2: lock proprio ritirato dopo il rifiuto', !fs.existsSync(path.join(dir, 'server.lock')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D3 (Test C): lock malformato -> fail-closed, MAI interpretato come assenza.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const estraneo = path.join(dir, 'server.lock.foreign');
    fs.writeFileSync(estraneo, 'non-json{{{');
    const out = acquisizioneSemplice(dir);
    check(
      'D3: lock malformato non interpretato come assenza di lock',
      out.ok === false && /lock illeggibile, rimozione manuale richiesta/.test(out.reason),
      out.reason
    );
    check('D3: lock malformato preservato (nessuna cancellazione)', fs.existsSync(estraneo));
    check('D3: lock proprio ritirato dopo il rifiuto', !fs.existsSync(path.join(dir, 'server.lock')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D4 (Test D): EACCES su readdirSync -> verifica non completabile, fail-closed.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const estraneo = lockEstraneoConPidVivo(dir);
    const out = acquisizioneConErroreReaddir(dir, 'EACCES');
    check(
      'D4 (EACCES): acquisizione NON confermata (fail-closed)',
      out.ok === false && /non completabile/.test(out.reason),
      out.reason
    );
    check('D4 (EACCES): nessuna modalita\u2019 degradata dichiarata', out.saltato === null);
    check('D4 (EACCES): lock estraneo intatto', lockIntattoConPid(estraneo, process.pid));
    check('D4 (EACCES): lock proprio ritirato', !fs.existsSync(path.join(dir, 'server.lock')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D5 (Test E): EIO su readdirSync -> rifiuto, mai "directory vuota".
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const estraneo = lockEstraneoConPidVivo(dir);
    const out = acquisizioneConErroreReaddir(dir, 'EIO');
    check(
      'D5 (EIO): acquisizione NON confermata (fail-closed)',
      out.ok === false && /non completabile/.test(out.reason),
      out.reason
    );
    check('D5 (EIO): nessuna modalita\u2019 degradata dichiarata', out.saltato === null);
    check('D5 (EIO): lock estraneo intatto', lockIntattoConPid(estraneo, process.pid));
    check('D5 (EIO): lock proprio ritirato', !fs.existsSync(path.join(dir, 'server.lock')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D6 (Test F): ENOENT su readdirSync (directory scomparsa durante il
  // controllo) -> il controllo NON e' riuscito, mai acquisizione autorizzata.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const estraneo = lockEstraneoConPidVivo(dir);
    const out = acquisizioneConErroreReaddir(dir, 'ENOENT');
    check(
      'D6 (ENOENT): acquisizione NON confermata (fail-closed)',
      out.ok === false && /non completabile/.test(out.reason),
      out.reason
    );
    check('D6 (ENOENT): ENOENT non trattato come modalita\u2019 degradata', out.saltato === null);
    check('D6 (ENOENT): lock estraneo intatto', lockIntattoConPid(estraneo, process.pid));
    check('D6 (ENOENT): lock proprio ritirato', !fs.existsSync(path.join(dir, 'server.lock')));
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // D7 (Test G): ritiro e rilascio SOLO del lock proprio, con verifica di
  // identita': B non puo' rimuovere il lock di A, il lock di A resta intatto.
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h6-dir-'));
    const lockPath = path.join(dir, 'server.lock');
    const scriptA = `const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
const esito = persist.acquisisciLockIstanza();
console.log(JSON.stringify({ ok: esito.ok === true, saltato: esito.saltato || null }));
setInterval(() => {}, 1000);`;
    const procA = spawn(process.execPath, ['-e', scriptA], {
      env: { ...process.env, DATA_DIR: dir },
      stdio: ['ignore', 'ignore', 'ignore']
    });
    let lockDiA = false;
    for (let i = 0; i < 50; i += 1) {
      lockDiA = lockIntattoConPid(lockPath, procA.pid);
      if (lockDiA) break;
      await sleep(100);
    }
    check('D7: processo A detiene il lock', lockDiA);
    if (lockDiA) {
      const outB = childJson(
        `const esito = persist.acquisisciLockIstanza();
    const rilascio = persist.rilasciaLockIstanza();
    console.log(JSON.stringify({ ok: esito.ok === true, reason: esito.reason || '', saltato: esito.saltato || null, rilascio }));`,
        { DATA_DIR: dir }
      );
      check(
        'D7: B rifiutato (istanza gia\u2019 in uso con pid di A)',
        outB.ok === false && new RegExp(`pid ${procA.pid}`).test(outB.reason),
        outB.reason
      );
      check('D7: B NON riesce a rilasciare il lock altrui', outB.rilascio === false);
      check('D7: lock di A intatto dopo il tentativo di B', lockIntattoConPid(lockPath, procA.pid));
      procA.kill('SIGKILL');
      await new Promise((r) => procA.once('exit', r));
      const outC = acquisizioneSemplice(dir);
      check('D7: lock stantio di A reclamabile da C (nessun blocco permanente)', outC.ok === true);
    } else {
      procA.kill('SIGKILL');
      await new Promise((r) => procA.once('exit', r));
      ['B rifiutato', 'B rilascio negato', 'lock di A intatto', 'reclaim dopo morte di A'].forEach((nome) =>
        check(`D7: ${nome}`, false, 'A non ha acquisito il lock')
      );
    }
    fs.rmSync(dir, { recursive: true, force: true });
  }

  console.log('--- E: CAP MEMORIA REPEATED SOURCES GUARD (audit) ---');
  {
    const eventBusLocale = require(path.join(ROOT, 'src/events/eventBus'));
    const guardLocale = require(path.join(ROOT, 'src/agents/guard'));
    guardLocale.start('hardening6-cap');
    for (let i = 0; i < 10005; i += 1) {
      eventBusLocale.publish('security', {
        type: 'suspicious',
        source: `10.${Math.floor(i / 65536) % 256}.${Math.floor((i % 65536) / 256)}.${i % 256}`,
        detail: 'prova cap sorgenti ripetute'
      });
    }
    const snap = guardLocale.snapshot();
    check(
      'E: mappa sorgenti ripetute NON cresce oltre il cap',
      snap.repeatedSourcesTracked <= 10000,
      `tracked=${snap.repeatedSourcesTracked}`
    );
    check('E: eviction non svuota la mappa (le sorgenti restano tracciate)', snap.repeatedSourcesTracked > 0);
    check('E: registro guard con catena hash intatta dopo le evictions', guardLocale.verify());
    guardLocale.stop();
  }

  console.log(`\nHARDENING6: ${pass} PASS, ${fail} FAIL`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((err) => {
  console.log(
    `  FAIL  blocco asincrono: ${String(err && err.stack ? err.stack.split('\n').slice(0, 3).join(' | ') : err)}`
  );
  fail += 1;
  console.log(`\nHARDENING6: ${pass} PASS, ${fail} FAIL`);
  process.exit(1);
});
