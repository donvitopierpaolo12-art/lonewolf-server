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
// ISTANZA SINGOLA (Fase 20, protocollo atomico Fase 20.1 rev. 2): il design
// del server e' SINGLE-INSTANCE per DATA_DIR (rate limiting, revoca delle
// chiavi e stato runtime vivono nella memoria di processo). Un file di lock
// creato con O_EXCL impedisce avvii concorrenti sullo stesso DATA_DIR.
//
// GARANZIE DEL RECUPERO DEI LOCK STANTII (Fase 20.1 rev. 2):
// - NESSUN codice esegue unlink/rename sul percorso del lock dopo una semplice
//   lettura: lo schema read -> check -> unlink (vulnerabile alla corsa in cui
//   due processi leggono lo stesso lock obsoleto e il secondo cancella il lock
//   NUOVO del primo) e' stato eliminato.
// - Il recupero avviene con RENAME ATOMICO del lock verso un file-claim
//   univoco: solo UN processo per generazione di lock puo' spostare il file
//   (gli altri ottengono ENOENT e ripetono la verifica senza distruggere
//   nulla). Chi vince il rename RILEGGE il contenuto del file SPOSTATO e
//   conferma che sia davvero un lock stantio (pid valido e morto) PRIMA di
//   creare il proprio lock con O_EXCL.
// - REGOLA DI RITIRO POST-CREAZIONE: subito dopo aver creato il proprio lock
//   (caso freshness o post-reclaim) il vincitore SCANDISCE gli altri file
//   'server.lock*': se esiste un pid VIVO (in particolare un lock di un
//   altro processo dislocato temporaneamente in un claim), il neo-vincitore
//   si RITIRA (unlink del proprio lock dopo verifica del pid) e viene
//   rifiutato. Questa regola chiude la corsa in cui un reclaim disloca il
//   lock FRESCO di un altro processo (ABA) e un terzo processo occupa il
//   percorso nel vuoto transitorio: non possono esistere due credenti
//   contemporanei, perche' chi crea mentre un lock vivo e' dislocato si
//   ritira sempre.
// - RIPRISTINO ABA: se il file spostato risulta di un possessore VIVO, viene
//   RIPRISTINATO con link() atomico (mai sovrascrittura: con EEXIST nessun
//   clobber) e il tentativo fallisce senza effetti distruttivi. Se il
//   percorso e' momentaneamente occupato da un creatore che poi si ritira
//   (regola di ritiro), il ripristino viene ritentato a intervalli fissi con
//   tetto temporale; in caso di esaurimento il claim resta sul disco come
//   prova INTATTA del lock dislocato (fail-closed: nessun altro processo
//   potra' creare un lock finche' quel pid vivo esiste, quindi non possono
//   esserci due istanze).
// - Un lock con contenuto illeggibile o con pid non valido NON e' considerato
//   stantio (fail-closed): richiede rimozione manuale documentata.
// - Loop con tetto fisso: nessuna attesa infinita.
// Con DATA_DIR inutilizzabile il lock viene SALTATO: modalita' degradata
// esplicitamente segnalata (evento 'lock_istanza_saltato'), MAI presentata
// come single-instance garantita.
// ============================================================
const lockIstanzaPath = path.join(config.persist.dir, 'server.lock');
const LOCK_ATTESA_RIPRISTINO_MS = 1500;
const LOCK_TICK_RIPRISTINO_MS = 40;
const LOCK_TENTATIVI_MAX = 6;

function leggiLockIstanza(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (_) {
    return null;
  }
}

function pidLockVivo(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}

// Pubblicazione ATOMICA del contenuto del lock (Fase 1-bis).
// PRIMA (open 'wx' + writeSync) il file appariva sulla directory PRIMA del
// contenuto: un lettore concorrente (altriLockVivi, o il percorso principale
// letto da un altro aspirante possessore) poteva osservare un file VUOTO o
// PARZIALE e classificarlo malformato (fail-closed). In una contesa su un lock
// stantio questo faceva RITIRARE il creatore legittimo: la contesa poteva
// finire SENZA vincitore (race riprodotta in tests/hardening6 B2).
// ADESSO: contenuto scritto COMPLETO su un file provvisorio con nome FUORI dallo
// spazio 'server.lock*' (invisibile alla scansione degli altri lock) e
// pubblicato con fs.linkSync(), che fallisce con EEXIST se il percorso e'
// gia' occupato (STESSA semantica O_EXCL di prima) e rende il contenuto
// visibile in modo atomico: nessun lettore vede piu' un lock parziale.
// Su filesystem senza supporto hardlink (es. FAT/exFAT) si ricade alla
// creazione diretta 'wx': stessa finestra di transito di prima, nessuna
// regressione, solo su quei filesystem.
function scriviLockIstanza() {
  const contenuto = JSON.stringify({ pid: process.pid, bootId: eventBus.bootId, at: new Date().toISOString() });
  const provvisorio = path.join(
    config.persist.dir,
    `.lock-istanza-${process.pid}-${crypto.randomBytes(6).toString('hex')}`
  );
  const fd = fs.openSync(provvisorio, 'wx', 0o600);
  try {
    fs.writeSync(fd, contenuto);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    try {
      fs.linkSync(provvisorio, lockIstanzaPath);
    } catch (errLink) {
      if (errLink.code === 'EEXIST') throw errLink;
      const fdDiretto = fs.openSync(lockIstanzaPath, 'wx', 0o600);
      try {
        fs.writeSync(fdDiretto, contenuto);
      } finally {
        fs.closeSync(fdDiretto);
      }
    }
  } finally {
    try {
      fs.unlinkSync(provvisorio);
    } catch (_) {
      // provvisorio gia' rimosso: nessun impatto
    }
  }
}

function attesaLockSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Scansiona gli altri file 'server.lock*' del DATA_DIR. Ritorna un esito
// STRUTTURATO che distingue esplicitamente (Fase 20.2):
//  - ok:true  -> controllo COMPLETATO: vivi/malformati sono affidabili;
//  - ok:false -> controllo NON completabile (errore filesystem): il
//               chiamante DEVE trattare l'esito come "verifica impossibile"
//               e fail-closed, MAI come directory vuota (impossibilita' di
//               verificare = impossibilita' di confermare il lock).
// I claim orfani di un possessore morto vengono rimossi (best effort):
// nessuno puo' piu' rivendicarli e non sono prova di alcun possessore vivo.
function altriLockVivi(escludi) {
  let nomi = null;
  try {
    nomi = fs.readdirSync(config.persist.dir).filter((f) => f.startsWith('server.lock'));
  } catch (err) {
    return { ok: false, vivi: [], malformati: [], error: err.message };
  }
  const vivi = [];
  const malformati = [];
  for (const nome of nomi) {
    const pieno = path.join(config.persist.dir, nome);
    if (pieno === escludi) continue;
    const contenuto = leggiLockIstanza(pieno);
    if (!contenuto || !Number.isInteger(contenuto.pid)) {
      malformati.push(pieno);
      continue;
    }
    if (contenuto.pid === process.pid) {
      // Il NOSTRO pid in un claim: e' il nostro stesso lock dislocato in
      // transito (un reclaim lo sta ripristinando sul percorso). Non e' un
      // possessore estraneo: non blocca, il ripristino lo riporta al suo
      // posto e nel frattempo il claim con pid vivo impedisce ad altri di
      // creare (regola di ritiro).
      continue;
    }
    if (pidLockVivo(contenuto.pid) === true) {
      vivi.push({ file: pieno, pid: contenuto.pid });
      continue;
    }
    if (nome.includes('.claim-')) {
      try {
        fs.unlinkSync(pieno);
      } catch (_) {
        // claim orfano non rimuovibile: resta sul disco, nessun impatto
      }
    }
  }
  return { ok: true, vivi, malformati, error: null };
}

function ritiraLockProprio() {
  // Unlink SOLO del proprio lock, dopo verifica del contenuto: mai alla cieca.
  const contenuto = leggiLockIstanza(lockIstanzaPath);
  if (!contenuto || contenuto.pid !== process.pid) return false;
  try {
    fs.unlinkSync(lockIstanzaPath);
    return true;
  } catch (_) {
    return false;
  }
}

// REGOLA DI RITIRO POST-CREAZIONE: appena creato il proprio lock, nessun altro
// file 'server.lock*' deve contenere un pid vivo (o un file non verificabile):
// in caso contrario il lock dislocato di un altro processo e' in transizione e
// il neo-creatore si RITIRA. Garantisce che non possano esistere due credenti
// contemporanei anche durante le corse ABA del reclaim.
// FAIL-CLOSED (Fase 20.2): se la scansione della directory NON e' completabile
// (errore filesystem), l'assenza di altre istanze NON e' dimostrabile: il lock
// appena creato viene RITIRATO (solo dopo verifica che appartenga a questo
// processo) e l'acquisizione viene rifiutata. Se anche il ritiro non e'
// verificabile, il file resta sul disco con il pid del processo corrente:
// sara' un lock stantio reclamabile al prossimo avvio, mai un blocco
// permanente e mai un secondo possessore.
function confermaDopoCreazione() {
  const scanner = altriLockVivi(lockIstanzaPath);
  if (!scanner.ok) {
    ritiraLockProprio();
    return {
      ok: false,
      reason: `istanza già in uso: verifica del lock non completabile (${scanner.error}): riprovare o rimozione manuale richiesta (${lockIstanzaPath})`
    };
  }
  if (scanner.vivi.length === 0 && scanner.malformati.length === 0) return { ok: true };
  ritiraLockProprio();
  const bloccoVivo = scanner.vivi[0];
  if (bloccoVivo) {
    return { ok: false, reason: `istanza già in uso (pid ${bloccoVivo.pid}) su ${config.persist.dir}` };
  }
  return {
    ok: false,
    reason: `istanza già in uso: lock illeggibile, rimozione manuale richiesta (${scanner.malformati[0]})`
  };
}

function acquisisciLockIstanza() {
  if (!ensureDir())
    return {
      ok: true,
      saltato: 'DATA_DIR inutilizzabile: lock non applicabile (modalita degradata senza single-instance garantita)'
    };
  for (let tentativo = 0; tentativo < LOCK_TENTATIVI_MAX; tentativo += 1) {
    try {
      scriviLockIstanza();
    } catch (err) {
      if (err.code !== 'EEXIST') {
        return {
          ok: true,
          saltato: `lock non scrivibile (${err.message}): modalita degradata senza single-instance garantita`
        };
      }
      // Percorso occupato: distingui la vacanza transitoria (ENOENT: un altro
      // processo sta reclamando/ricreando il lock) dal contenuto illeggibile.
      let grezzo = null;
      try {
        grezzo = fs.readFileSync(lockIstanzaPath, 'utf8');
      } catch (errLettura) {
        if (errLettura.code === 'ENOENT') continue; // in transizione: si riverifica
        return {
          ok: true,
          saltato: `lock non leggibile (${errLettura.message}): modalita degradata senza single-instance garantita`
        };
      }
      let possessore = null;
      try {
        possessore = JSON.parse(grezzo);
      } catch (_) {
        // contenuto non JSON: gestito dal fail-closed qui sotto
      }
      if (!possessore || !Number.isInteger(possessore.pid)) {
        // FAIL-CLOSED (Fase 20.1): contenuto illeggibile: NON e' un lock
        // obsoleto dimostrabile, non viene toccato (nessuna distruzione).
        return {
          ok: false,
          reason: `istanza già in uso: lock illeggibile, rimozione manuale richiesta (${lockIstanzaPath})`
        };
      }
      if (possessore.pid === process.pid) {
        // Lock residuo dello STESSO processo: e' la stessa istanza.
        return { ok: true, giaPosseduto: true };
      }
      const vivo = pidLockVivo(possessore.pid);
      if (vivo === null) {
        // pid non valido: non dimostrabile che il possessore sia morto.
        return {
          ok: false,
          reason: `istanza già in uso: lock con pid non valido, rimozione manuale richiesta (${lockIstanzaPath})`
        };
      }
      if (vivo) {
        return { ok: false, reason: `istanza già in uso (pid ${possessore.pid}) su ${config.persist.dir}` };
      }
      // LOCK STANTIO (possessore morto): recupero ATOMICO con rename.
      const claim = `${lockIstanzaPath}.claim-${process.pid}-${crypto.randomBytes(6).toString('hex')}`;
      try {
        fs.renameSync(lockIstanzaPath, claim);
      } catch (errRename) {
        if (errRename.code === 'ENOENT') continue; // un altro processo l'ha spostato: si riverifica
        return { ok: false, reason: `istanza già in uso: lock non reclamabile (${errRename.message})` };
      }
      const spostato = leggiLockIstanza(claim);
      if (!spostato || !Number.isInteger(spostato.pid)) {
        // Il file spostato non e' verificabile: nessuna distruzione. Si
        // ripristina se il percorso e' libero, altrimenti il claim resta come
        // prova intatta e si richiede la rimozione manuale.
        try {
          fs.linkSync(claim, lockIstanzaPath);
          fs.unlinkSync(claim);
        } catch (_) {
          // ripristino impossibile: il claim resta come prova intatta
        }
        return { ok: false, reason: `istanza già in uso: lock illeggibile, rimozione manuale richiesta (${claim})` };
      }
      const vivoSpostato = pidLockVivo(spostato.pid);
      if (vivoSpostato === null) {
        // pid del file spostato non valido: obsolescenza NON dimostrabile:
        // ripristino (o claim conservato) e rifiuto.
        try {
          fs.linkSync(claim, lockIstanzaPath);
          fs.unlinkSync(claim);
        } catch (_) {
          // ripristino impossibile: il claim resta come prova intatta
        }
        return {
          ok: false,
          reason: `istanza già in uso: lock con pid non valido, rimozione manuale richiesta (${claim})`
        };
      }
      if (vivoSpostato) {
        // ABA: abbiamo spostato il lock FRESCO di un altro processo (ricreato
        // tra la nostra lettura e il rename). RIPRISTINO atomico con link (mai
        // sovrascrittura): un creatore che nel frattempo ha occupato il
        // percorso SI RITIRA, perche' la regola di ritiro post-creazione vede
        // il claim con pid vivo. Il ripristino viene ritentato a intervalli
        // fissi entro un tetto; se il tetto scade, il claim resta sul disco
        // come prova INTATTA (fail-closed: nessun altro processo potra' creare
        // un lock finche' quel pid vivo esiste, quindi mai due istanze).
        const scadenza = Date.now() + LOCK_ATTESA_RIPRISTINO_MS;
        let ripristinato = false;
        while (Date.now() < scadenza) {
          try {
            fs.linkSync(claim, lockIstanzaPath);
            ripristinato = true;
            break;
          } catch (_) {
            attesaLockSync(LOCK_TICK_RIPRISTINO_MS);
          }
        }
        if (ripristinato) {
          try {
            fs.unlinkSync(claim);
          } catch (_) {
            // claim gia' rimosso da un altro processo: nessun impatto
          }
        }
        return { ok: false, reason: `istanza già in uso (pid ${spostato.pid}) su ${config.persist.dir}` };
      }
      // Il file SPOSTATO e' davvero un lock stantio: sostituzione.
      try {
        scriviLockIstanza();
      } catch (errCreate) {
        if (errCreate.code === 'EEXIST') continue; // un altro processo ha creato il lock: si riverifica
        try {
          fs.unlinkSync(claim);
        } catch (_) {
          // claim gia' rimosso: nessun impatto
        }
        return { ok: false, reason: `istanza già in uso: lock non ricreabile (${errCreate.message})` };
      }
      try {
        fs.unlinkSync(claim); // copia verificata come stantia: solo prova storica
      } catch (_) {
        // claim gia' rimosso: nessun impatto
      }
      return confermaDopoCreazione();
    }
    // Creazione diretta riuscita: stessa regola di ritiro post-creazione.
    return confermaDopoCreazione();
  }
  return { ok: false, reason: `istanza già in uso: impossibile reclamare il lock (${lockIstanzaPath})` };
}

function rilasciaLockIstanza() {
  let contenuto = null;
  try {
    contenuto = JSON.parse(fs.readFileSync(lockIstanzaPath, 'utf8'));
  } catch (err) {
    return false; // ENOENT o illeggibile: nessun rilascio (mai unlink alla cieca)
  }
  if (!contenuto || contenuto.pid !== process.pid) return false;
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
  // ANTI-DOWNGRADE (Fase 20.1): un'ancora senza HMAC (campo assente, null o
  // stringa vuota) NON e' piu' accettata in silenzio quando una chiave e'
  // configurata: e' la stessa regola fail-closed del payload. L'accettazione
  // legacy avviene SOLO con PERSIST_HMAC_MIGRATE=legacy (migrazione esplicita,
  // una tantum: il primo salvataggio firma l'ancora e il formato legacy smette
  // di essere accettabile). Senza chiave configurata non c'e' nulla da
  // bypassare: il formato legacy resta quello nativo.
  const hmacAssente = anchor.hmac === undefined || anchor.hmac === null || anchor.hmac === '';
  if (hmacAssente) {
    if (hmacDisponibile() && config.persist.hmacMigrate !== 'legacy') {
      return false;
    }
    if (hmacDisponibile()) {
      findings.push({
        type: 'persist_incomplete',
        detail:
          'ancora esterna legacy senza firma HMAC accettata SOLO per la migrazione esplicita (PERSIST_HMAC_MIGRATE=legacy): il prossimo salvataggio la firma e il formato legacy smette di essere accettato'
      });
    }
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
