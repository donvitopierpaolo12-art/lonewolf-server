const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');
const eventBus = require('../events/eventBus');
const protocol = require('../agents/protocol');

const statePath = path.join(config.persist.dir, 'state.json');
const anchorPath = path.join(config.persist.dir, 'anchor.json');
const FORMAT = 1;

const collectors = new Map();
const validators = new Map();

let dirReady = false;
let lastSavedAt = null;
let saveErrors = 0;
let lastVerdict = 'mai eseguito';
let saveTimer = null;
let unsubscribe = null;

function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

// ============================================================
// AUTENTICAZIONE HMAC DELLO STATO (Fase 19): con PERSIST_HMAC_KEY configurata
// il salvataggio aggiunge al busto un HMAC-SHA256 del payload con chiave
// ESTERNA al file (mai persistita ne' loggata). PERSIST_HMAC_KEY_PREVIOUS
// permette la rotazione: gli stati ancora firmati con la chiave precedente
// vengono accettati (con finding) e il primo salvataggio li ri-firma con la
// chiave attuale, completando la rotazione senza alcun intervento manuale.
// Il confronto e' SEMPRE timing-safe. Nessun downgrade automatico: un file
// con HMAC senza chiave configurata, o un file legacy senza HMAC quando una
// chiave e' configurata, NON vengono accettati se non tramite la migrazione
// esplicita PERSIST_HMAC_MIGRATE=legacy (Fase 19, decisamente documentata).
// ============================================================
function hmacDisponibile() {
  return Boolean(config.persist.hmacKey && config.persist.hmacKey.value);
}

function hmacDi(payload, chiave) {
  return crypto.createHmac('sha256', chiave).update(payload).digest('hex');
}

function confrontoSicuroHex(atteso, fornito) {
  if (typeof fornito !== 'string' || fornito.length !== atteso.length) {
    crypto.timingSafeEqual(Buffer.from(atteso), Buffer.from(atteso));
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(atteso), Buffer.from(fornito));
}

function hmacValido(payload, fornito) {
  if (!hmacDisponibile()) return { ok: false, rotazione: false };
  if (confrontoSicuroHex(hmacDi(payload, config.persist.hmacKey.value), fornito)) {
    return { ok: true, rotazione: false };
  }
  const precedente = config.persist.hmacKeyPrevious;
  if (precedente && precedente.value && confrontoSicuroHex(hmacDi(payload, precedente.value), fornito)) {
    return { ok: true, rotazione: true };
  }
  return { ok: false, rotazione: false };
}

// ============================================================
// QUARANTENA CONDIVISA (Fase 19): unico meccanismo per i rami 'corrupt' e
// 'tamper'. Rinomina il file EFFETTIVAMENTE selezionato (source) verso
// `<source>.<tipo>-<stamp>`, con suffisso progressivo -N se la destinazione
// esiste gia' (mai sovrascritture di prove, nemmeno a parita' di timestamp).
// Il file originale resta al suo posto se la rinomina fallisce (nessuna
// evidenza perduta) e l'esito viene riportato al chiamante per il finding.
// ============================================================
function quarantaFile(source, tipo) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  let destinazione = `${source}.${tipo}-${stamp}`;
  let suffisso = 0;
  while (fs.existsSync(destinazione) && suffisso < 1000) {
    suffisso += 1;
    destinazione = `${source}.${tipo}-${stamp}-${suffisso}`;
  }
  try {
    if (!fs.existsSync(source)) {
      return {
        ok: false,
        mancante: true,
        destinazione: path.basename(destinazione),
        detail: `file sorgente ${path.basename(source)} non piu' presente`
      };
    }
    fs.renameSync(source, destinazione);
    return {
      ok: true,
      destinazione: path.basename(destinazione),
      detail: `copia conservata in ${path.basename(destinazione)}`
    };
  } catch (err) {
    return {
      ok: false,
      destinazione: path.basename(destinazione),
      detail: `copia non rinominabile: ${err.message}`
    };
  }
}

// ============================================================
// ISTANZA SINGOLA (Fase 20): il design del server e' SINGLE-INSTANCE per
// DATA_DIR (rate limiting, revoca delle chiavi e stato runtime vivono nella
// memoria di processo). Un file di lock creato con O_EXCL impedisce avvii
// concorrenti sullo stesso DATA_DIR, che sarebbero due scrittori sullo stesso
// stato. Crash-safety: il lock contiene il pid del possessore; se quel processo
// non e' piu' vivo (crash senza cleanup) il lock STANTIO viene reclamato invece
// di bloccare per sempre i riavvii. Con DATA_DIR inutilizzabile il lock viene
// SALTATO: il server gira gia' in modalita' degradata senza persistenza.
// ============================================================
const lockIstanzaPath = path.join(config.persist.dir, 'server.lock');

function acquisisciLockIstanza() {
  if (!ensureDir()) return { ok: true, saltato: 'DATA_DIR inutilizzabile: lock non applicabile' };
  for (let tentativo = 0; tentativo < 2; tentativo += 1) {
    try {
      const fd = fs.openSync(lockIstanzaPath, 'wx', 0o600);
      try {
        fs.writeSync(fd, JSON.stringify({ pid: process.pid, bootId: eventBus.bootId, at: new Date().toISOString() }));
      } finally {
        fs.closeSync(fd);
      }
      return { ok: true };
    } catch (err) {
      if (err.code !== 'EEXIST') {
        return { ok: true, saltato: `lock non scrivibile (${err.message}): nessun blocco` };
      }
      let possessore = null;
      try {
        possessore = JSON.parse(fs.readFileSync(lockIstanzaPath, 'utf8'));
      } catch (_) {
        possessore = null;
      }
      const pidValido = possessore && Number.isInteger(possessore.pid) && possessore.pid > 0;
      if (pidValido && possessore.pid !== process.pid) {
        let vivo = true;
        try {
          process.kill(possessore.pid, 0);
        } catch (e) {
          vivo = e.code === 'EPERM';
        }
        if (vivo) {
          return { ok: false, reason: `istanza già in uso (pid ${possessore.pid}) su ${config.persist.dir}` };
        }
      }
      // Lock stantio (possessore morto o lock illeggibile): si riconquista.
      try {
        fs.unlinkSync(lockIstanzaPath);
      } catch (_) {
        return { ok: false, reason: `istanza già in uso: lock non eliminabile (${lockIstanzaPath})` };
      }
    }
  }
  return { ok: false, reason: `istanza già in uso: impossibile reclamare il lock (${lockIstanzaPath})` };
}

function rilasciaLockIstanza() {
  try {
    const contenuto = JSON.parse(fs.readFileSync(lockIstanzaPath, 'utf8'));
    if (contenuto && contenuto.pid !== process.pid) return false;
  } catch (err) {
    if (err.code === 'ENOENT') return false;
  }
  try {
    fs.unlinkSync(lockIstanzaPath);
    return true;
  } catch (err) {
    return false;
  }
}

function registerCollector(name, fn) {
  collectors.set(name, fn);
}

function registerValidator(name, fn) {
  validators.set(name, fn);
}

function ensureDir() {
  if (dirReady) return true;
  try {
    fs.mkdirSync(config.persist.dir, { recursive: true, mode: 0o700 });
    dirReady = true;
    return true;
  } catch (err) {
    return false;
  }
}

function readJson(file) {
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (err) {
    return { missing: err.code === 'ENOENT', raw: null, parseError: null };
  }
  try {
    return { missing: false, raw: JSON.parse(raw), parseError: null };
  } catch (err) {
    return { missing: false, raw: null, parseError: err.message };
  }
}

function checksumValid(candidate) {
  return Boolean(
    candidate &&
    typeof candidate.checksum === 'string' &&
    typeof candidate.payload === 'string' &&
    sha256(candidate.payload) === candidate.checksum
  );
}

function writeAtomic(file, content) {
  const tmp = `${file}.tmp`;
  const fd = fs.openSync(tmp, 'w', 0o600);
  try {
    fs.writeSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

// FSYNC DELLA DIRECTORY (Fase 17, limitazione individuata in Fase 16): dopo il
// rename atomico, il fsync della directory rende la rinomina stessa durevole
// su filesystem POSIX, riducendo la perdita in caso di crash del SO o perdita
// di alimentazione. BEST-EFFORT e PORTABILE: su piattaforme/filesystem che non
// supportano fsync sulle directory l'errore viene ignorato senza blocchi (la
// garanzia di base — fsync del file + rename atomico — resta invariata).
function fsyncDir(dir) {
  try {
    const flags = fs.constants.O_RDONLY | (fs.constants.O_DIRECTORY || 0);
    const fd = fs.openSync(dir, flags);
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    // Non supportato (es. alcuni filesystem/macOS/Windows): nessun blocco.
  }
}

function findAnchorInChain(anchor, registry) {
  if (!Array.isArray(registry)) return false;
  return registry.some((entry) => entry && entry.seq === anchor.seq && entry.hash === anchor.hash);
}

// ============================================================
// AUTENTICAZIONE HMAC DELL'ANCORA ESTERNA (Fase 20): l'ancora e' l'ultimo
// elemento che un attaccante con accesso al disco puo' riscrivere per
// fabbricare una catena coerente (state.json + anchor.json + checksum).
// Con PERSIST_HMAC_KEY configurata l'ancora viene firmata con HMAC-SHA256
// del CANONE (seq, hash, stateChecksum, savedAt: nessun campo libero),
// usando la STESSA chiave esterna dello stato, mai persistita ne' loggata.
// Confronto SEMPRE timing-safe. ANCORA LEGACY (senza firma, e' il formato
// pre-Fase 20): accettata solo come DOWNGRADE SEGNALATO (finding esplicito,
// il prossimo salvataggio la ri-firma): e' il percorso di migrazione degli
// stati esistenti, che NON vengono persi. Un'ancora con firma INVALIDA
// invece e' manomissione -> verdict 'tamper', nessun ripristino.
// ============================================================
function canoneAncora(anchor) {
  return JSON.stringify({
    seq: anchor.seq,
    hash: anchor.hash,
    stateChecksum: anchor.stateChecksum,
    savedAt: anchor.savedAt
  });
}

function hmacAncoraDi(anchor, chiave) {
  return hmacDi(canoneAncora(anchor), chiave);
}

function ancoraFirmataCon(anchor, chiave) {
  return confrontoSicuroHex(hmacAncoraDi(anchor, chiave), anchor.hmac);
}

function verificaAncoraEsterna(anchor, fileChecksum, registry, findings) {
  if (anchor.hmac === undefined || anchor.hmac === null) {
    findings.push({
      type: 'persist_incomplete',
      detail:
        'ancora esterna legacy senza firma HMAC (formato pre-Fase 20): accettata come migrazione segnalata, il prossimo salvataggio la firma'
    });
    return true;
  }
  if (typeof anchor.hmac !== 'string') return false;
  if (hmacDisponibile() && ancoraFirmataCon(anchor, config.persist.hmacKey.value)) return true;
  const precedente = config.persist.hmacKeyPrevious;
  if (precedente && precedente.value && ancoraFirmataCon(anchor, precedente.value)) {
    findings.push({
      type: 'persist_incomplete',
      detail:
        'ancora esterna firmata con la chiave HMAC precedente: accettata per la rotazione, il prossimo salvataggio la ri-firma'
    });
    return true;
  }
  return false;
}

function load() {
  const result = { verdict: 'fresh', data: null, findings: [] };
  if (!ensureDir()) {
    lastVerdict = 'degradato: filesystem non disponibile';
    result.verdict = 'degradato';
    result.findings.push({
      type: 'persist_error',
      detail: `DATA_DIR inutilizzabile (${config.persist.dir}): il server funziona senza persistenza`
    });
    return result;
  }

  // FAIL-CLOSED (Fase 19): con PERSIST_HMAC_REQUIRED=true e chiave assente o
  // non configurata nessuno stato viene ripristinato e nessun salvataggio non
  // autenticato viene scritto (save() rifiuta): il server resta operativo in
  // modalita' degradata senza mai fidarsi di dati non autenticabili.
  if (config.persist.hmacRequired && !hmacDisponibile()) {
    lastVerdict = 'degradato: HMAC obbligatorio ma chiave non configurata';
    result.verdict = 'degradato';
    result.findings.push({
      type: 'persist_error',
      detail:
        'PERSIST_HMAC_REQUIRED attivo ma PERSIST_HMAC_KEY assente: nessuno stato ripristinato (fail-closed), salvataggi non autenticati disabilitati'
    });
    return result;
  }

  const main = readJson(statePath);
  let source = statePath;
  let candidate = null;
  let verdict = 'fresh';
  let tamperFinding = null;

  if (main.missing) {
    const tmp = readJson(`${statePath}.tmp`);
    if (!tmp.missing && checksumValid(tmp.raw)) {
      source = `${statePath}.tmp`;
      candidate = tmp.raw;
      verdict = 'incomplete';
    } else {
      if (!tmp.missing) {
        lastVerdict = 'fresh (tmp non recuperabile)';
        result.findings.push({
          type: 'persist_incomplete',
          detail: 'file temporaneo non valido scartato: nessun dato ripristinato'
        });
      }
      lastVerdict = result.verdict = 'fresh';
      return result;
    }
  } else if (!main.parseError && checksumValid(main.raw)) {
    candidate = main.raw;
  } else {
    const tmp = readJson(`${statePath}.tmp`);
    if (!tmp.missing && checksumValid(tmp.raw)) {
      source = `${statePath}.tmp`;
      candidate = tmp.raw;
      verdict = 'incomplete';
    } else {
      const stamp = new Date().toISOString().replace(/[:.]/g, '-');
      try {
        fs.renameSync(statePath, `${statePath}.corrupt-${stamp}`);
        result.findings.push({
          type: 'persist_corrupt',
          detail: `stato non leggibile o checksum errato: copia conservata in state.json.corrupt-${stamp}`
        });
      } catch (err) {
        result.findings.push({ type: 'persist_error', detail: `stato corrotto e non rinominabile: ${err.message}` });
      }
      result.verdict = 'corrupt';
      lastVerdict = 'corrupt';
      return result;
    }
  }

  // Il payload interno e' parsato in PROTEZIONE (audit finale): un payload
  // con checksum coerente ma JSON invalido (corruzione che preserva la
  // coerenza checksum/payload, o scrittore difettoso) NON deve far lanciare
  // load() — e quindi crashare l'avvio del server — ma degradare al verdict
  // 'corrupt' gia' previsto dal ramo sottostante.
  let payload = null;
  if (candidate && typeof candidate.payload === 'string') {
    try {
      payload = JSON.parse(candidate.payload);
    } catch (err) {
      payload = null;
    }
  }
  const fileChecksum = candidate.checksum;
  const state = payload && typeof payload === 'object' ? payload : null;

  // AUTENTICAZIONE HMAC DEL CANDIDATO (Fase 19): la verifica opera sul payload
  // e sul busto effettivamente selezionati (anche quando il candidato e' il
  // file temporaneo). La presenza del campo `hmac` è dichiarata anche quando
  // il valore non è una stringa (nessun bypass di tipo verso l'accettazione
  // legacy). Nessuna accettazione silenziosa di dati non autenticati: HMAC
  // alterato/errato -> 'tamper'; file con HMAC ma senza chiave -> 'tamper'
  // (nessun downgrade automatico); file legacy senza HMAC con chiave
  // configurata -> 'tamper', salvo migrazione esplicita
  // PERSIST_HMAC_MIGRATE=legacy.
  const hmacDichiarato = Boolean(candidate) && candidate.hmac !== undefined && candidate.hmac !== null;
  if (hmacDichiarato && hmacDisponibile()) {
    const esito = hmacValido(candidate.payload, candidate.hmac);
    if (!esito.ok) {
      const esitoQuarantena = quarantaFile(source, 'suspect');
      result.findings.push({
        type: 'persist_tamper',
        detail: `HMAC dello stato non valido (chiave errata, manomissione o payload alterato): ${esitoQuarantena.detail}`
      });
      result.verdict = 'tamper';
      lastVerdict = 'tamper';
      return result;
    }
    if (esito.rotazione) {
      result.findings.push({
        type: 'persist_incomplete',
        detail:
          'stato firmato con la chiave HMAC precedente: accettato per la rotazione, il prossimo salvataggio completa la rotazione'
      });
    }
  } else if (hmacDichiarato && !hmacDisponibile()) {
    const esitoQuarantena = quarantaFile(source, 'suspect');
    result.findings.push({
      type: 'persist_tamper',
      detail: `stato autenticato HMAC ma nessuna chiave configurata: ripristino rifiutato, nessun downgrade automatico (ripristinare PERSIST_HMAC_KEY e rinominare la copia di prova): ${esitoQuarantena.detail}`
    });
    result.verdict = 'tamper';
    lastVerdict = 'tamper';
    return result;
  } else if (!hmacDichiarato && hmacDisponibile()) {
    if (config.persist.hmacMigrate === 'legacy') {
      result.findings.push({
        type: 'persist_incomplete',
        detail:
          'stato legacy senza HMAC accettato per la migrazione esplicita (PERSIST_HMAC_MIGRATE=legacy): il prossimo salvataggio firma con HMAC'
      });
    } else {
      const esitoQuarantena = quarantaFile(source, 'suspect');
      result.findings.push({
        type: 'persist_tamper',
        detail: `stato legacy senza HMAC mentre PERSIST_HMAC_KEY e' configurata: migrazione esplicita richiesta (PERSIST_HMAC_MIGRATE=legacy), nessun downgrade automatico: ${esitoQuarantena.detail}`
      });
      result.verdict = 'tamper';
      lastVerdict = 'tamper';
      return result;
    }
  }

  if (!state) {
    // La quarantena (quarantaFile) opera sul file EFFETTIVAMENTE SELEZIONATO
    // (source), non sempre su state.json (fix recupero da .tmp): quando il
    // candidato e' il file temporaneo, rinominare statePath fallirebbe (ENOENT
    // se assente) o sposterebbe il file sbagliato. Nessuna sovrascrittura di
    // prove preesistenti (suffisso progressivo) e nessuna evidenza perduta se
    // la rinomina fallisce.
    const esitoQuarantena = quarantaFile(source, 'corrupt');
    result.findings.push({
      type: 'persist_corrupt',
      detail: `payload dello stato assente o non valido: ${esitoQuarantena.detail}`
    });
    result.verdict = 'corrupt';
    lastVerdict = 'corrupt';
    return result;
  }

  const data = {};
  let sliceInvalid = false;
  for (const [name, validator] of validators) {
    const slice = state[name];
    if (slice && validator(slice)) {
      data[name] = slice;
    } else if (slice) {
      sliceInvalid = true;
      result.findings.push({
        type: 'persist_sospetto',
        detail: `sezione "${name}" incongruente con il checksum registrato`
      });
    }
  }
  if (sliceInvalid) {
    verdict = 'tamper';
    result.findings.push({
      type: 'persist_tamper',
      detail: 'sezione del registro incongruente con lo stato salvato: possibile manomissione'
    });
  }

  if (verdict === 'incomplete' && !result.findings.some((f) => f.type === 'persist_incomplete')) {
    result.findings.push({
      type: 'persist_incomplete',
      detail: `stato recuperato dal file ${path.basename(source)}: arresto avvenuto durante il salvataggio`
    });
  }

  if (data.guard && Array.isArray(data.guard.registry) && data.guard.registry.length > 0) {
    if (verdict === 'fresh') {
      const anchor = readJson(anchorPath).raw;
      if (!anchor) {
        verdict = 'incomplete';
        result.findings.push({
          type: 'persist_incomplete',
          detail: 'ancora esterna assente: possibile interruzione del salvataggio'
        });
      } else if (anchor.stateChecksum !== fileChecksum) {
        if (findAnchorInChain(anchor, data.guard.registry)) {
          verdict = 'incomplete';
          result.findings.push({
            type: 'persist_incomplete',
            detail:
              'ancora esterna precedente al salvataggio dell\u2019ultimo stato: arresto avvenuto durante la scrittura'
          });
        } else {
          verdict = 'tamper';
          tamperFinding = {
            type: 'persist_tamper',
            detail:
              'l\u2019ancora esterna non compare nella catena del registro e non corrisponde a nessuno stato salvato'
          };
          result.findings.push(tamperFinding);
        }
      } else if (!verificaAncoraEsterna(anchor, fileChecksum, data.guard.registry, result.findings)) {
        // Fase 20: ancora firmata ma firma non verificabile con le chiavi
        // configurate = manomissione o chiave sbagliata: nessun ripristino.
        verdict = 'tamper';
        tamperFinding = {
          type: 'persist_tamper',
          detail:
            "firma HMAC dell'ancora esterna non valida (manomissione o chiave errata): il registro viene bloccato in modalita' sicura"
        };
        result.findings.push(tamperFinding);
      } else {
        const head = data.guard.registry[0];
        if (anchor.seq === head.seq && anchor.hash === head.hash) {
          verdict = 'ok';
        } else if (findAnchorInChain(anchor, data.guard.registry)) {
          verdict = 'incomplete';
          result.findings.push({
            type: 'persist_incomplete',
            detail: 'ancora esterna non allineata alla testa della catena'
          });
        } else {
          verdict = 'tamper';
          tamperFinding = {
            type: 'persist_tamper',
            detail:
              'ancora esterna valida per questo stato ma il vertice registrato non \u00e8 pi\u00f9 presente nella catena: rimozioni sospette'
          };
          result.findings.push(tamperFinding);
        }
      }
    } else if (verdict === 'incomplete') {
      result.findings.push({
        type: 'persist_incomplete',
        detail: `stato recuperato dal file temporaneo (${path.basename(source)}): arresto avvenuto durante il salvataggio`
      });
    }
  }

  if (verdict === 'tamper') {
    // Quarantena condivisa (Fase 19): stesso meccanismo anti-collisione e
    // stessa semantica del ramo corrupt, sul file effettivamente selezionato.
    const esitoQuarantena = quarantaFile(source, 'suspect');
    (tamperFinding || result.findings[result.findings.length - 1]).detail +=
      ` · copia di prova: ${esitoQuarantena.detail}`;
  }

  result.verdict = verdict;
  result.data = data;
  lastVerdict = verdict;
  return result;
}

function buildState() {
  const slices = {};
  for (const [name, fn] of collectors) {
    try {
      slices[name] = fn() || null;
    } catch (err) {
      saveErrors += 1;
      console.error(`[PERSIST] errore raccogliendo "${name}": ${err.message}`);
      slices[name] = null;
    }
  }
  const payload = JSON.stringify({
    format: FORMAT,
    savedAt: new Date().toISOString(),
    bootId: eventBus.bootId,
    ...slices
  });
  return { payload, checksum: sha256(payload) };
}

function save() {
  if (!ensureDir()) return false;
  // FAIL-CLOSED (Fase 19): con HMAC obbligatorio ma chiave assente non vengono
  // scritti stati non autenticabili (il prossimo load li rifiuterebbe).
  if (config.persist.hmacRequired && !hmacDisponibile()) {
    saveErrors += 1;
    console.error('[PERSIST] salvataggio rifiutato: HMAC obbligatorio ma chiave non configurata');
    return false;
  }
  const { payload, checksum } = buildState();
  const anchor = { ...protocol.currentAnchor(), stateChecksum: checksum, savedAt: new Date().toISOString() };
  if (hmacDisponibile()) {
    // Fase 20: l'ancora esterna viene firmata con la stessa chiave dello
    // stato: senza firma un attaccante che riscrive anchor.json fabbricherebbe
    // un perimetro "coerente". La firma copre il canone (seq, hash,
    // stateChecksum, savedAt) con confronto timing-safe al load.
    anchor.hmac = hmacAncoraDi(anchor, config.persist.hmacKey.value);
  }
  try {
    const busto = { checksum, payload };
    if (hmacDisponibile()) {
      // La chiave non entra mai nel file: solo il digest HMAC del payload.
      busto.hmac = hmacDi(payload, config.persist.hmacKey.value);
    }
    // Ordine di scrittura (Fase 20): PRIMA l'ancora firmata, POI lo stato. Se
    // il processo muore in mezzo restano coerenti: o (ancora vecchia, stato
    // vecchio), o (ancora nuova, stato vecchio, verdict 'incomplete' tramite
    // la catena), o (ancora nuova, stato nuovo). Mai (stato nuovo, ancora
    // vecchia), che il load accetterebbe come "incomplete" perdendo la verifica.
    writeAtomic(anchorPath, JSON.stringify(anchor));
    writeAtomic(statePath, JSON.stringify(busto));
    fsyncDir(config.persist.dir);
    lastSavedAt = new Date().toISOString();
    return true;
  } catch (err) {
    saveErrors += 1;
    console.error(`[PERSIST] errore di scrittura: ${err.message}`);
    return false;
  }
}

function saveSoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    save();
  }, config.persist.saveMs);
  if (saveTimer.unref) saveTimer.unref();
}

function saveNow() {
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
  return save();
}

function start() {
  if (unsubscribe) return;
  if (!ensureDir()) return;
  unsubscribe = eventBus.subscribe(() => saveSoon());
}

function stop() {
  if (unsubscribe) {
    unsubscribe();
    unsubscribe = null;
  }
  if (saveTimer) {
    clearTimeout(saveTimer);
    saveTimer = null;
  }
}

function stat() {
  return {
    lastSavedAt,
    lastVerdict,
    saveErrors,
    collectors: [...collectors.keys()],
    validators: [...validators.keys()]
  };
}

module.exports = { load, save, saveSoon, saveNow, start, stop, registerCollector, registerValidator, stat };

// Funzioni esposte per i TEST (non enumerate: non fanno parte dell'API pubblica).
Object.defineProperty(module.exports, 'quarantaFile', { value: quarantaFile, enumerable: false });
Object.defineProperty(module.exports, 'hmacDi', { value: hmacDi, enumerable: false });
Object.defineProperty(module.exports, 'hmacAncoraDi', { value: hmacAncoraDi, enumerable: false });
Object.defineProperty(module.exports, 'ancoraFirmataCon', { value: ancoraFirmataCon, enumerable: false });
Object.defineProperty(module.exports, 'acquisisciLockIstanza', { value: acquisisciLockIstanza, enumerable: false });
Object.defineProperty(module.exports, 'rilasciaLockIstanza', { value: rilasciaLockIstanza, enumerable: false });
