const { spawnSync } = require('node:child_process');
const crypto = require('node:crypto');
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
// serve agents per avere il collector 'guard' (catena/ancora) nei tamper test.
function childJson(body, envExtra, timeoutMs = 60000) {
  const script = `const security = require(${JSON.stringify(path.join(ROOT, 'src/security/security'))});
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
const auth = require(${JSON.stringify(path.join(ROOT, 'src/auth/auth'))});
const agents = require(${JSON.stringify(path.join(ROOT, 'src/agents'))});
const guard = require(${JSON.stringify(path.join(ROOT, 'src/agents/guard'))});
guard.appendLog('avvio', 'test hardening4: voce di registro per catena e ancora');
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

function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

const KEY_A = 'chiave-hmac-A-0123456789-abcdef-0123456789';
const KEY_B = 'chiave-hmac-B-9876543210-fedcba-9876543210';

console.log('--- A: QUARANTENA CONDIVISA (corrupt + tamper, Fase 19) ---');

// A1 Tamper sul file PRINCIPALE: ancora esterna falsificata -> verdict 'tamper',
// quarantena state.json.suspect-* sul file effettivamente selezionato.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-tamper-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs'), crypto = require('crypto');
    const dir = process.env.DATA_DIR;
    const stato = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    const registry = JSON.parse(stato.payload).guard.registry;
    const head = registry[0];
    fs.writeFileSync(dir + '/anchor.json', JSON.stringify({
      seq: head.seq + 2,
      hash: crypto.createHash('sha256').update('vertice-mai-esistito').digest('hex'),
      stateChecksum: stato.checksum,
      savedAt: new Date().toISOString()
    }));
    const res = persist.load();
    const prove = fs.readdirSync(dir).filter((f) => f.startsWith('state.json.suspect-'));
    const mainResiduo = fs.existsSync(dir + '/state.json');
    console.log(JSON.stringify({ verdict: res.verdict, prove: prove.length, mainResiduo }));
  `,
    { DATA_DIR: dir }
  );
  check('tamper sul main: verdict tamper', out.verdict === 'tamper', `verdict=${out.verdict}`);
  check('tamper sul main: prova state.json.suspect-* conservata', out.prove === 1, `prove=${out.prove}`);
  check('tamper sul main: file originale rinominato (non duplicato)', out.mainResiduo === false);
}

// A2 Collisione della destinazione: una prova preesistente NON viene mai
// sovrascritta (suffisso progressivo), in-process su quarantaFile. La prova
// viene creata con lo stamp corrente: se il millisecondo cambia prima della
// chiamata (nessuna collisione) si ripulisce e si riprova.
{
  const persist = require(path.join(ROOT, 'src/persist/stateStore'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-coll-'));
  const source = path.join(dir, 'state.json');
  let esito = null;
  let provaPath = null;
  for (let tentativo = 0; tentativo < 30; tentativo += 1) {
    fs.writeFileSync(source, 'stato');
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    provaPath = path.join(dir, `state.json.suspect-${stamp}`);
    fs.writeFileSync(provaPath, 'PROVA-PREESISTENTE');
    esito = persist.quarantaFile(source, 'suspect');
    if (esito && /-\d+$/.test(esito.destinazione || '')) break;
    fs.rmSync(path.join(dir, esito.destinazione));
    fs.rmSync(provaPath);
  }
  const files = fs.readdirSync(dir).sort();
  check(
    'collisione destinazione: prova preesistente intatta e nuova copia con suffisso',
    esito &&
      provaPath &&
      fs.existsSync(provaPath) &&
      fs.readFileSync(provaPath, 'utf8') === 'PROVA-PREESISTENTE' &&
      files.some((f) => /^state\.json\.suspect-.*-\d+$/.test(f)),
    files.join(', ')
  );
}

// A3 Errore di rinomina (directory di destinazione bloccata con chmod 0500):
// nessuna eccezione, esito segnalato, FILE ORIGINALE PRESERVATO.
{
  const persist = require(path.join(ROOT, 'src/persist/stateStore'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-rename-'));
  const source = path.join(dir, 'state.json');
  fs.writeFileSync(source, 'stato-originale');
  fs.chmodSync(dir, 0o500);
  let esito = null;
  try {
    esito = persist.quarantaFile(source, 'suspect');
  } catch (err) {
    esito = { ok: false, lanciato: err.constructor.name };
  } finally {
    fs.chmodSync(dir, 0o700);
  }
  check(
    'errore di rinomina: nessuna eccezione, esito fallito, originale preservato',
    esito && esito.ok === false && fs.readFileSync(source, 'utf8') === 'stato-originale',
    esito ? `detail=${String(esito.detail || esito.lanciato).slice(0, 80)}` : 'null'
  );
}

// A4 File sorgente mancante: guardia senza eccezioni (findine dedicato).
{
  const persist = require(path.join(ROOT, 'src/persist/stateStore'));
  const esito = persist.quarantaFile(path.join(os.tmpdir(), `lw-h4-inesistente-${process.pid}`), 'corrupt');
  check(
    'file sorgente mancante: esito mancante, nessuna eccezione',
    esito && esito.ok === false && esito.mancante === true
  );
}

// A5 Due quarantene TAMPER nello stesso intervallo temporale: due prove
// DISTINTE, nessuna sovrascrittura.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-dup-'));
  const out = childJson(
    `
    const fs = require('fs'), crypto = require('crypto');
    const dir = process.env.DATA_DIR;
    persist.save();
    const corrompi = () => {
      const stato = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
      const registry = JSON.parse(stato.payload).guard.registry;
      const head = registry[0];
      fs.writeFileSync(dir + '/anchor.json', JSON.stringify({
        seq: head.seq + 2,
        hash: crypto.createHash('sha256').update('vertice-mai-esistito').digest('hex'),
        stateChecksum: stato.checksum,
        savedAt: new Date().toISOString()
      }));
    };
    corrompi();
    persist.load();
    // Ricostruzione di uno stato identico e nuova manomissione: la seconda
    // quarantena NON deve sovrascrivere la prima.
    persist.save();
    corrompi();
    persist.load();
    const prove = fs.readdirSync(dir).filter((f) => f.startsWith('state.json.suspect-'));
    console.log(JSON.stringify({ prove: prove.length, distinte: new Set(prove).size === prove.length }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'due quarantene tamper consecutive: due prove distinte, nessuna sovrascrittura',
    out.prove === 2 && out.distinte === true,
    `prove=${out.prove}`
  );
}

// A6 Tamper sul file TEMPORANEO: con HMAC configurata un .tmp con HMAC
// invalido viene messo in quarantena come state.json.tmp.suspect-* e il load
// successivo riparte pulito (nessun candidato corrotto selezionabile).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-tmp-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    const stato = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    stato.hmac = 'f'.repeat(64);
    fs.writeFileSync(dir + '/state.json.tmp', JSON.stringify(stato));
    fs.unlinkSync(dir + '/state.json');
    const res1 = persist.load();
    const prove = fs.readdirSync(dir).filter((f) => f.startsWith('state.json.tmp.suspect-'));
    const tmpResiduo = fs.existsSync(dir + '/state.json.tmp');
    const res2 = persist.load().verdict;
    console.log(JSON.stringify({ verdict1: res1.verdict, prove: prove.length, tmpResiduo, verdict2: res2 }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'tamper sul tmp (HMAC invalido): quarantena state.json.tmp.suspect-*',
    out.verdict1 === 'tamper' && out.prove === 1,
    `verdict=${out.verdict1}, prove=${out.prove}`
  );
  check(
    'tamper sul tmp: nessun residuo selezionabile, load#2 fresh',
    out.tmpResiduo === false && out.verdict2 === 'fresh'
  );
}

console.log('--- B: HMAC DELLA PERSISTENZA (Fase 19) ---');

// B1 HMAC valido: il file firmato viene accettato e la chiave non compare mai
// nel file di stato.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-hmac-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    const busto = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    const res = persist.load();
    console.log(JSON.stringify({
      verdict: res.verdict,
      haHmac: typeof busto.hmac === 'string' && /^[0-9a-f]{64}$/.test(busto.hmac),
      chiaveNelFile: (busto.payload + JSON.stringify({ checksum: busto.checksum, hmac: busto.hmac })).includes(process.env.PERSIST_HMAC_KEY),
      dati: Boolean(res.data && res.data.security)
    }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'HMAC valido: stato accettato con dati, firma nel busto, chiave MAI nel file',
    out.verdict === 'ok' && out.haHmac === true && out.chiaveNelFile === false && out.dati === true,
    `verdict=${out.verdict}`
  );
}

// B2 HMAC alterato -> tamper, quarantena, nessun dato ripristinato.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-alt-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    const busto = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    busto.hmac = 'f'.repeat(64);
    fs.writeFileSync(dir + '/state.json', JSON.stringify(busto));
    const res = persist.load();
    const prove = fs.readdirSync(dir).filter((f) => f.startsWith('state.json.suspect-'));
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data, prove: prove.length }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'HMAC alterato: verdict tamper, nessun dato, prova conservata',
    out.verdict === 'tamper' && out.dati === null && out.prove === 1,
    `verdict=${out.verdict}`
  );
}

// B3 Payload modificato con checksum RICALCOLATO ma HMAC vecchio: il checksum
// da solo NON basta ad autenticare (e' questo il punto dell'HMAC).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-pay-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs'), crypto = require('crypto');
    const dir = process.env.DATA_DIR;
    const busto = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    const modificato = JSON.parse(busto.payload);
    if (modificato.security && modificato.security.counters) modificato.security.counters.blocksIssued = 999999;
    busto.payload = JSON.stringify(modificato);
    busto.checksum = crypto.createHash('sha256').update(busto.payload).digest('hex');
    fs.writeFileSync(dir + '/state.json', JSON.stringify(busto));
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'payload modificato con checksum coerente: l\u2019HMAC blocca (tamper)',
    out.verdict === 'tamper' && out.dati === null,
    `verdict=${out.verdict}`
  );
}

// B4 PERSIST_HMAC_REQUIRED=true senza chiave: fail-closed (degradato, niente
// ripristino, salvataggi rifiutati).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-req-'));
  const out = childJson(
    `
    const res = persist.load();
    const salvato = persist.save();
    console.log(JSON.stringify({ verdict: res.verdict, findings: res.findings.length, salvato }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_REQUIRED: 'true' }
  );
  check(
    'HMAC obbligatorio senza chiave: degradato, salvataggio rifiutato',
    out.verdict === 'degradato' && out.salvato === false && out.findings >= 1,
    `verdict=${out.verdict}, save=${out.salvato}`
  );
}

// B5 Chiave errata al load: tamper (nessuna accettazione silenziosa).
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-key-'));
  childJson(
    `
    persist.save();
    console.log(JSON.stringify({}));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const out2 = childJson(
    `
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_B }
  );
  check('chiave errata: verdict tamper, nessun dato ripristinato', out2.verdict === 'tamper' && out2.dati === null);
}

// B6 Campo hmac di tipo scorretto (numero): nessun bypass verso l'accettazione
// legacy: resta un file con HMAC dichiarato non verificabile -> tamper.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-tipo-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    const busto = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    busto.hmac = 12345;
    fs.writeFileSync(dir + '/state.json', JSON.stringify(busto));
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check('hmac di tipo errato: nessun bypass, verdict tamper', out.verdict === 'tamper' && out.dati === null);
}

// B7 ROTAZIONE: KEY_PREVIOUS accetta lo stato firmato con la chiave precedente
// e il primo salvataggio completa la rotazione.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-rot-'));
  childJson(
    `
    persist.save();
    console.log(JSON.stringify({}));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const out = childJson(
    `
    const res = persist.load();
    const rotazione = res.findings.some((f) => f.detail.includes('rotazione'));
    persist.save();
    console.log(JSON.stringify({ verdict: res.verdict, rotazione }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_B, PERSIST_HMAC_KEY_PREVIOUS: KEY_A }
  );
  const out2 = childJson(
    `
    const res = persist.load();
    const rotazione = res.findings.some((f) => f.detail.includes('rotazione'));
    console.log(JSON.stringify({ verdict: res.verdict, rotazione }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_B }
  );
  check(
    'rotazione: chiave precedente accettata con finding',
    out.verdict === 'ok' && out.rotazione === true,
    `verdict=${out.verdict}`
  );
  check(
    'rotazione completata dal salvataggio: la sola nuova chiave ora basta',
    out2.verdict === 'ok' && out2.rotazione === false,
    `verdict=${out2.verdict}`
  );
}

// B8 MIGRAZIONE legacy esplicita: senza flag -> tamper; con flag -> accettato
// e il primo salvataggio firma con HMAC; poi la chiave da sola basta.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-mig-'));
  childJson(
    `
    persist.save();
    console.log(JSON.stringify({}));
  `,
    { DATA_DIR: dir }
  );
  const out = childJson(
    `
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const out2 = childJson(
    `
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    // Il child precedente ha messo in quarantena il file legacy: la migrazione
    // autorizzata riparte dalla copia di prova (procedura operativa documentata).
    const prova = fs.readdirSync(dir).find((f) => f.startsWith('state.json.suspect-'));
    fs.renameSync(dir + '/' + prova, dir + '/state.json');
    const res = persist.load();
    const migrazione = res.findings.some((f) => f.detail.includes('migrazione'));
    persist.save();
    const busto = JSON.parse(fs.readFileSync(dir + '/state.json', 'utf8'));
    console.log(JSON.stringify({ verdict: res.verdict, migrazione, firmato: typeof busto.hmac === 'string' }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A, PERSIST_HMAC_MIGRATE: 'legacy' }
  );
  const out3 = childJson(
    `
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: Boolean(res.data && res.data.security) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'legacy senza migrazione autorizzata: tamper, nessun dato',
    out.verdict === 'tamper' && out.dati === null,
    `verdict=${out.verdict}`
  );
  check(
    'migrazione esplicita: stato accettato con finding e primo salvataggio firmato',
    out2.verdict === 'ok' && out2.migrazione === true && out2.firmato === true,
    `verdict=${out2.verdict}`
  );
  check(
    'post-migrazione: la chiave da sola accetta lo stato (verdict ok)',
    out3.verdict === 'ok' && out3.dati === true
  );
}

// B9 NESSUN DOWNGRADE: un file firmato HMAC letto SENZA chiave -> tamper, il
// file viene conservato come prova e nessun dato viene ripristinato.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-dg-'));
  childJson(
    `
    persist.save();
    console.log(JSON.stringify({}));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  const out = childJson(
    `
    const res = persist.load();
    const prove = require('fs').readdirSync(process.env.DATA_DIR).filter((f) => f.startsWith('state.json.suspect-'));
    console.log(JSON.stringify({ verdict: res.verdict, dati: res.data, prove: prove.length }));
  `,
    { DATA_DIR: dir }
  );
  check(
    'downgrade automatico bloccato: tamper senza chiave, prova conservata',
    out.verdict === 'tamper' && out.dati === null && out.prove === 1,
    `verdict=${out.verdict}`
  );
}

// B10 Recovery dopo arresto improvviso: lo stato rimasto nel file temporaneo
// (firma HMAC valida) viene recuperato come 'incomplete' con i dati.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-crash-'));
  const out = childJson(
    `
    persist.save();
    const fs = require('fs');
    const dir = process.env.DATA_DIR;
    fs.copyFileSync(dir + '/state.json', dir + '/state.json.tmp');
    fs.unlinkSync(dir + '/state.json');
    const res = persist.load();
    console.log(JSON.stringify({ verdict: res.verdict, dati: Boolean(res.data && res.data.security) }));
  `,
    { DATA_DIR: dir, PERSIST_HMAC_KEY: KEY_A }
  );
  check(
    'recovery post-crash dal .tmp firmato: incomplete con dati ripristinati',
    out.verdict === 'incomplete' && out.dati === true,
    `verdict=${out.verdict}`
  );
}

console.log('--- C: REVOCHE RUNTIME DELLE API KEY (Fase 19) ---');

const KEY_OP = 'chiave-operatore-runtime-0123456789';
const KEY_VIEW = 'chiave-viewer-runtime-0123456789';
const API_KEYS_ENV = JSON.stringify({ [KEY_OP]: 'operator', [KEY_VIEW]: 'viewer' });

// C1-C5 unit: revoca immediata, chiave rifiutata, reload, chiavi non revocate,
// persistenza in-process della revoca.
{
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-auth-'));
  const out = childJson(
    `
    const crypto = require('crypto');
    const identita1 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.KEY_OP : '') });
    const hashOp = crypto.createHash('sha256').update(process.env.KEY_OP).digest('hex');
    const idOp = 'key-' + hashOp.slice(0, 12);
    const revoca = auth.revokeKey(idOp);
    const identita2 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.KEY_OP : '') });
    const identitaView = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.KEY_VIEW : '') });
    const idInesistente = auth.revokeKey('key-000000000000');
    const revocaDoppia = auth.revokeKey(idOp);
    const reload = auth.reloadKeys();
    const identita3 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.KEY_OP : '') });
    const snap = auth.keysSnapshot();
    // ripristino dallo stato persistito (come fa server.js all'avvio)
    auth.restore({ revoked: [hashOp] });
    const identita4 = auth.identityFromRequest({ get: (h) => (h === 'x-lonewolf-key' ? process.env.KEY_OP : '') });
    console.log(JSON.stringify({
      ruoloPrima: identita1.role,
      revocaOk: revoca.ok,
      idRivocato: revoca.id,
      ruoloDopo: identita2.role,
      viaDopo: identita2.via,
      viewAncoraValida: identitaView.role,
      idInesistenteOk: idInesistente.ok,
      doppiaGestita: revocaDoppia.ok && Boolean(revocaDoppia.giaRevocata),
      reloadOk: reload.ok && reload.active === 2,
      revocaSopravviveReload: identita3.role === null,
      revocateInSnapshot: snap.revoked.length === 1,
      ripristinoStato: identita4.role === null,
      nessunSegreto: !JSON.stringify(snap).includes(process.env.KEY_OP)
    }));
  `,
    { DATA_DIR: dir, LONEWOLF_API_KEYS: API_KEYS_ENV, KEY_OP, KEY_VIEW }
  );
  check('chiave valida accettata prima della revoca', out.ruoloPrima === 'operator');
  check(
    'revoca immediata: ok con id pubblico',
    out.revocaOk === true && /^key-[0-9a-f]{12}$/.test(out.idRivocato || '')
  );
  check(
    'chiave revocata rifiutata a ogni richiesta successiva',
    out.ruoloDopo === null && out.viaDopo === 'api_key_revocata'
  );
  check('chiave NON revocata resta valida', out.viewAncoraValida === 'viewer');
  check('revoca di id inesistente rifiutata', out.idInesistenteOk === false);
  check('revoca doppia gestita (giaRevocata, nessun errore)', out.doppiaGestita === true);
  check('reload runtime: nuove chiavi caricate senza riavvio', out.reloadOk === true);
  check('la revoca sopravvive al reload (la revoca vince sempre)', out.revocaSopravviveReload === true);
  check(
    'snapshot: solo id pubblici, nessuna chiave in chiaro',
    out.revocateInSnapshot === true && out.nessunSegreto === true
  );
  check('restore dallo stato persistito: revoca riapplicata all\u2019avvio', out.ripristinoStato === true);
}

// C6 ENDPOINT: RBAC (401 anonimo, 403 viewer), revoca effettiva via API,
// reload, rate limiting delle mutazioni, riavvio con revoca persistita,
// nessuna chiave in chiaro nei log.
{
  const { spawn } = require('node:child_process');
  const PORT = 4300 + (process.pid % 500);
  const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-h4-srv-'));
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  function avvia(dataDir, extraEnv = {}) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['server.js'], {
        cwd: ROOT,
        env: {
          ...process.env,
          PORT: String(PORT),
          HOST: '127.0.0.1',
          ADMIN_TOKEN: 'lw-admin-TEST',
          DATA_DIR: dataDir,
          LONEWOLF_API_KEYS: API_KEYS_ENV,
          ...extraEnv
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
  }

  function ferma(child) {
    return new Promise((resolve) => {
      const timer = setTimeout(() => child.kill('SIGKILL'), 15000);
      child.on('exit', (code) => {
        clearTimeout(timer);
        resolve(code);
      });
      child.kill('SIGTERM');
    });
  }

  const post = (percorso, corpo, headers = {}) =>
    fetch(`http://127.0.0.1:${PORT}${percorso}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify(corpo || {})
    });

  const chiave = (k) => ({ 'x-lonewolf-key': k });
  const admin = { 'x-lonewolf-admin': 'lw-admin-TEST' };
  const idOp = `key-${sha256(KEY_OP).slice(0, 12)}`;
  const dirSrv = path.join(TMP_ROOT, 'dati');

  (async () => {
    const server = await avvia(dirSrv);

    const anonimo = await post('/api/security/keys/revoke', { id: idOp });
    check('endpoint revoca: 401 per anonimo (non pubblico)', anonimo.status === 401, `status=${anonimo.status}`);

    const viewer = await post('/api/security/keys/revoke', { id: idOp }, chiave(KEY_VIEW));
    check('endpoint revoca: 403 per ruolo non admin', viewer.status === 403, `status=${viewer.status}`);

    const governance = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, { headers: chiave(KEY_OP) });
    check('chiave operator valida prima della revoca', governance.status === 200, `status=${governance.status}`);

    const revoca = await post('/api/security/keys/revoke', { id: idOp }, admin);
    const revocaBody = await revoca.json().catch(() => ({}));
    check(
      'revoca via API (admin): 200, id pubblico, nessuna chiave in chiaro',
      revoca.status === 200 && revocaBody.id === idOp && !JSON.stringify(revocaBody).includes(KEY_OP),
      `status=${revoca.status}`
    );

    const dopoRevoca = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, { headers: chiave(KEY_OP) });
    check('chiave revocata rifiutata immediatamente (401)', dopoRevoca.status === 401, `status=${dopoRevoca.status}`);

    const viewerDopo = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, { headers: chiave(KEY_VIEW) });
    check('chiave non revocata ancora accettata', viewerDopo.status === 200, `status=${viewerDopo.status}`);

    const reload = await post('/api/security/keys/reload', {}, admin);
    check('reload runtime via API (admin): 200', reload.status === 200, `status=${reload.status}`);

    const viewerDopoReload = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, {
      headers: chiave(KEY_VIEW)
    });
    check('chiave valida sopravvive al reload', viewerDopoReload.status === 200, `status=${viewerDopoReload.status}`);
    const revocaDopoReload = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, { headers: chiave(KEY_OP) });
    check('la revoca sopravvive al reload', revocaDopoReload.status === 401, `status=${revocaDopoReload.status}`);

    const logSenzaSegreti = !server.output().includes(KEY_OP) && !server.output().includes(KEY_VIEW);
    check('nessuna chiave in chiaro nei log del server', logSenzaSegreti);

    await ferma(server.child);
    await sleep(300);

    // Riavvio sullo stesso DATA_DIR: la revoca e' stata persistita nello stato.
    const server2 = await avvia(dirSrv);
    const dopoRiavvio = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, { headers: chiave(KEY_OP) });
    const viewerDopoRiavvio = await fetch(`http://127.0.0.1:${PORT}/api/agents/governance`, {
      headers: chiave(KEY_VIEW)
    });
    check(
      'riavvio: la revoca persistita resta attiva, le altre chiavi tornano valide',
      dopoRiavvio.status === 401 && viewerDopoRiavvio.status === 200,
      `op=${dopoRiavvio.status}, view=${viewerDopoRiavvio.status}`
    );
    await ferma(server2.child);
    await sleep(300);

    // Rate limiting delle operazioni di gestione chiavi (MUTATION_MAX=1).
    const dirSrv2 = path.join(TMP_ROOT, 'dati-rl');
    const server3 = await avvia(dirSrv2, { MUTATION_MAX: '1' });
    const prima = await post('/api/security/keys/reload', {}, admin);
    const seconda = await post('/api/security/keys/revoke', { id: idOp }, admin);
    check(
      'rate limiting mutazioni: seconda operazione 429',
      prima.status === 200 && seconda.status === 429,
      `prima=${prima.status}, seconda=${seconda.status}`
    );
    await ferma(server3.child);
  })()
    .then(() => {
      console.log(`\nHARDENING4: ${pass} PASS, ${fail} FAIL`);
      process.exit(fail === 0 ? 0 : 1);
    })
    .catch((err) => {
      console.log(`  FAIL  blocco endpoint HTTP: ${String(err.message).slice(0, 300)}`);
      fail += 1;
      console.log(`\nHARDENING4: ${pass} PASS, ${fail} FAIL`);
      process.exit(1);
    });
}
