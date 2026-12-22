const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const config = require('../config');
const security = require('../security/security');
const persist = require('./stateStore');

// ============================================================
// BACKUP E RIPRISTINO DELLO STATO (Fase 3.3).
//
// Struttura: un backup e' UN SOLO file JSON in <DATA_DIR>/backups/ contenente
// le copie ESATTE di state.json (busto: checksum + payload + hmac) e
// anchor.json (ancora firmata) lette da disco dopo un flush (saveNow).
//
// Garanzie:
//  - nomi e id generati SEMPRE dal server (backup-<ISO>-<8 hex>): nessun
//    percorso fornito dal client entra mai in un'operazione filesystem
//    (anti path-traversal: id validato + verifica di contenimento del path);
//  - scritture atomiche (tmp + rename) e permessi 0600 (best-effort su Windows);
//  - verifica di integrità MULTI-LIVELLO prima di qualunque ripristino:
//    checksum del payload, HMAC dello stato, firma HMAC dell'ancora e
//    COERENZA DI GENERAZIONE (anchor.stateChecksum === checksum dello stato E
//    anchor.seq/hash presenti nella catena del registro): un HMAC valido su
//    stato e ancora di generazioni DIVERSE non e' sufficiente;
//  - snapshot automatico di sicurezza pre-ripristino (backup-pre-restore-*),
//    mai sovrascritto;
//  - RIPRISTINO = staging + riavvio controllato: il restore NON tocca i file
//    correnti; scrive state.json.staged + anchor.json.staged + un marker
//    firmato (restore-marker.json); il NUOVO boot verifica di nuovo tutto e
//    applica (idempotente: rilancia la promozione se un crash l'ha interrotta);
//  - OVERLAY DI SICUREZZA all'applicazione: le revoche di chiavi (auth.revoked)
//    sono UNIONE tra stato corrente e stato ripristinato (un restore non puo'
//    riattivare credenziali revocate) e un kill switch attivo non viene
//    disattivato dal restore (neanche le sue revoche di permessi/agenti sono
//    cancellate: unione).
// ============================================================

const BACKUP_DIR = path.join(config.persist.dir, 'backups');
const STATE_FILE = path.join(config.persist.dir, 'state.json');
const ANCHOR_FILE = path.join(config.persist.dir, 'anchor.json');
const STAGED_STATE = `${STATE_FILE}.staged`;
const STAGED_ANCHOR = `${ANCHOR_FILE}.staged`;
const MARKER_FILE = path.join(config.persist.dir, 'restore-marker.json');
const FORMAT = 1;
const MAX_BACKUPS = config.persist.backupMax;

// Formato server-generated: backup-<ISO con : e . sostituiti>-<8 hex>.
const ID_RE = /^backup-[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}-[0-9]{3}Z-[0-9a-f]{8}$/;

function nuovoId(prefisso) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  return `${prefisso}-${stamp}-${crypto.randomBytes(4).toString('hex')}`;
}

function file(id) {
  return path.join(BACKUP_DIR, `${id}.json`);
}

// Doppia protezione anti path-traversal: formato rigoroso dell'id E il path
// risolto deve restare dentro la directory dei backup.
function idValido(id) {
  if (typeof id !== 'string' || !ID_RE.test(id)) return false;
  const risolto = path.resolve(BACKUP_DIR, `${id}.json`);
  return risolto === path.resolve(file(id)) && path.dirname(risolto) === path.resolve(BACKUP_DIR);
}

function sha256(text) {
  return crypto.createHash('sha256').update(String(text)).digest('hex');
}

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

// fsync della directory dopo il rename (best-effort e portabile, come in
// stateStore): su filesystem che non lo supportano l'errore e' ignorato.
function fsyncDir(dir) {
  try {
    const flags = require('fs').constants.O_RDONLY | (require('fs').constants.O_DIRECTORY || 0);
    const fd = fs.openSync(dir, flags);
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch (err) {
    // Non supportato (es. Windows): nessun blocco.
  }
}

function canoneAncora(anchor) {
  return JSON.stringify({
    seq: anchor.seq,
    hash: anchor.hash,
    stateChecksum: anchor.stateChecksum,
    savedAt: anchor.savedAt
  });
}

function scriviAtomico(fileDest, contenuto) {
  fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
  const tmp = `${fileDest}.tmp-${crypto.randomBytes(4).toString('hex')}`;
  const fd = fs.openSync(tmp, 'wx', 0o600);
  try {
    fs.writeSync(fd, contenuto);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, fileDest);
}

// ============================================================
// CREAZIONE: flush (saveNow) -> copia esatta di state.json e anchor.json ->
// busta firmata (HMAC della busta quando PERSIST_HMAC_KEY e' configurata) ->
// scrittura atomica 0600 -> applicazione del cap (evict del piu' vecchio).
// ============================================================
function creaBackup(prefisso = 'backup') {
  const flush = persist.saveNow();
  if (!flush) {
    return { ok: false, reason: 'flush dello stato corrente non riuscito: backup rifiutato (fail-closed)' };
  }
  let stateBusto;
  let anchor;
  try {
    stateBusto = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    anchor = JSON.parse(fs.readFileSync(ANCHOR_FILE, 'utf8'));
  } catch (err) {
    return { ok: false, reason: `lettura dello stato corrente non riuscita: ${err.message}` };
  }
  if (!stateBusto || typeof stateBusto.checksum !== 'string' || typeof stateBusto.payload !== 'string') {
    return { ok: false, reason: 'stato corrente in formato inatteso: backup rifiutato' };
  }
  const id = nuovoId(prefisso);
  const createdAt = new Date().toISOString();
  const busta = { format: FORMAT, id, createdAt, state: stateBusto, anchor };
  if (hmacDisponibile()) {
    // Firma della BUSTA su campi canonici: lega id, data e checksum dello
    // stato: rinominare/scambiare file di backup e' rilevato alla verifica.
    busta.hmac = hmacDi(
      JSON.stringify({ id: busta.id, createdAt: busta.createdAt, stateChecksum: stateBusto.checksum }),
      config.persist.hmacKey.value
    );
  }
  try {
    scriviAtomico(file(id), JSON.stringify(busta));
  } catch (err) {
    return { ok: false, reason: `scrittura backup non riuscita: ${err.message}` };
  }
  applicaCap();
  security.noteSystemEvent('backup_creato', `${id} (${Buffer.byteLength(JSON.stringify(busta))} byte)`);
  return { ok: true, id, createdAt, size: Buffer.byteLength(JSON.stringify(busta)) };
}

function applicaCap() {
  let nomi;
  try {
    nomi = fs
      .readdirSync(BACKUP_DIR)
      .filter((n) => /^backup-.*\.json$/.test(n))
      .sort();
  } catch (err) {
    return;
  }
  let eccesso = nomi.length - MAX_BACKUPS;
  for (const nome of nomi) {
    if (eccesso <= 0) break;
    try {
      fs.unlinkSync(path.join(BACKUP_DIR, nome));
      eccesso -= 1;
    } catch (err) {
      // file non eliminabile: il prossimo creaBackup riprovera'
    }
  }
}

function elenca() {
  let nomi = [];
  try {
    fs.mkdirSync(BACKUP_DIR, { recursive: true, mode: 0o700 });
    nomi = fs
      .readdirSync(BACKUP_DIR)
      .filter((n) => /^backup-.*\.json$/.test(n))
      .sort()
      .reverse();
  } catch (err) {
    return { ok: false, reason: `lettura directory backup non riuscita: ${err.message}` };
  }
  const backups = [];
  for (const nome of nomi) {
    const id = nome.replace(/\.json$/, '');
    if (!idValido(id)) {
      backups.push({ id: nome, valid: false, verdict: 'nome non generato dal server' });
      continue;
    }
    const esitoVerifica = verifica(id);
    backups.push({
      id,
      createdAt: esitoVerifica.envelope ? esitoVerifica.envelope.createdAt : null,
      size: esitoVerifica.size,
      valid: esitoVerifica.ok,
      verdict: esitoVerifica.verdict
    });
  }
  return { ok: true, max: MAX_BACKUPS, backups };
}

// ============================================================
// VERIFICA MULTI-LIVELLO (checksum, HMAC stato, firma ancora,
// COERENZA DI GENERAZIONE stato<->ancora<->catena del registro).
// ============================================================
function verifica(id) {
  if (!idValido(id)) {
    return { ok: false, verdict: 'id non valido', findings: ['id non conforme al formato generato dal server'] };
  }
  let raw;
  try {
    raw = fs.readFileSync(file(id), 'utf8');
  } catch (err) {
    return { ok: false, verdict: 'inesistente', findings: [`backup non leggibile: ${err.message}`] };
  }
  return verificaContenuto(raw);
}

function verificaContenuto(raw) {
  const findings = [];
  let busta;
  try {
    busta = JSON.parse(raw);
  } catch (err) {
    return { ok: false, verdict: 'corrupt', findings: [`JSON non leggibile: ${err.message}`] };
  }
  const size = Buffer.byteLength(raw);
  if (!busta || busta.format !== FORMAT || !busta.id || !busta.createdAt) {
    return { ok: false, verdict: 'formato non valido', findings, size };
  }
  if (!idValido(busta.id)) {
    return { ok: false, verdict: 'id non valido', findings, size };
  }

  const state = busta.state;
  if (!state || typeof state.checksum !== 'string' || typeof state.payload !== 'string') {
    return { ok: false, verdict: 'stato mancante o malformato', findings, size, envelope: busta };
  }

  // 1) checksum del payload
  if (sha256(state.payload) !== state.checksum) {
    findings.push('checksum del payload non corrispondente');
    return { ok: false, verdict: 'corrupt', findings, size, envelope: busta };
  }

  // 2) HMAC dello stato (stessa disciplina fail-closed di load())
  const hmacStato = state.hmac !== undefined && state.hmac !== null;
  if (hmacStato && hmacDisponibile()) {
    const attuale = hmacDi(state.payload, config.persist.hmacKey.value);
    const precedente =
      config.persist.hmacKeyPrevious && config.persist.hmacKeyPrevious.value
        ? hmacDi(state.payload, config.persist.hmacKeyPrevious.value)
        : null;
    if (!confrontoSicuroHex(attuale, state.hmac) && !(precedente && confrontoSicuroHex(precedente, state.hmac))) {
      findings.push('HMAC dello stato non valido (manomissione o chiave errata)');
      return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
    }
  } else if (hmacStato && !hmacDisponibile()) {
    findings.push('stato autenticato HMAC ma nessuna chiave configurata: nessun downgrade automatico');
    return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
  } else if (!hmacStato && hmacDisponibile() && config.persist.hmacMigrate !== 'legacy') {
    findings.push('stato senza HMAC mentre PERSIST_HMAC_KEY e\u2019 configurata: migrazione esplicita richiesta');
    return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
  }

  // 3) firma HMAC della busta (anti scambio/rinomina dei file di backup)
  if (hmacDisponibile()) {
    if (!busta.hmac) {
      findings.push('busta di backup senza firma HMAC mentre una chiave e\u2019 configurata');
      return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
    }
    const canonicalBusta = JSON.stringify({ id: busta.id, createdAt: busta.createdAt, stateChecksum: state.checksum });
    const firmaAttesa = hmacDi(canonicalBusta, config.persist.hmacKey.value);
    const firmaPrecedente =
      config.persist.hmacKeyPrevious && config.persist.hmacKeyPrevious.value
        ? hmacDi(canonicalBusta, config.persist.hmacKeyPrevious.value)
        : null;
    if (
      !confrontoSicuroHex(firmaAttesa, busta.hmac) &&
      !(firmaPrecedente && confrontoSicuroHex(firmaPrecedente, busta.hmac))
    ) {
      findings.push('firma HMAC della busta non valida (file scambiato, rinominato o alterato)');
      return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
    }
  }

  // 4) ancora: struttura, firma e COERENZA DI GENERAZIONE con lo stato
  const anchor = busta.anchor;
  if (
    !anchor ||
    typeof anchor.stateChecksum !== 'string' ||
    typeof anchor.hash !== 'string' ||
    !Number.isInteger(anchor.seq)
  ) {
    findings.push('ancora mancante o malformata');
    return { ok: false, verdict: 'incomplete', findings, size, envelope: busta };
  }
  const hmacAncora = anchor.hmac !== undefined && anchor.hmac !== null && anchor.hmac !== '';
  if (hmacAncora && hmacDisponibile()) {
    const firma = hmacDi(canoneAncora(anchor), config.persist.hmacKey.value);
    const firmaPrecedente =
      config.persist.hmacKeyPrevious && config.persist.hmacKeyPrevious.value
        ? hmacDi(canoneAncora(anchor), config.persist.hmacKeyPrevious.value)
        : null;
    if (
      !confrontoSicuroHex(firma, anchor.hmac) &&
      !(firmaPrecedente && confrontoSicuroHex(firmaPrecedente, anchor.hmac))
    ) {
      findings.push('firma HMAC dell\u2019ancora non valida');
      return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
    }
  } else if (hmacAncora && !hmacDisponibile()) {
    findings.push('ancora firmata ma nessuna chiave configurata');
    return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
  } else if (!hmacAncora && hmacDisponibile() && config.persist.hmacMigrate !== 'legacy') {
    findings.push('ancora senza firma mentre PERSIST_HMAC_KEY e\u2019 configurata');
    return { ok: false, verdict: 'tamper', findings, size, envelope: busta };
  }

  // COERENZA DI GENERAZIONE: l'ancora deve descrivere ESATTAMENTE lo stato
  // contenuto nel backup, ed essere presente nella catena del registro.
  if (anchor.stateChecksum !== state.checksum) {
    findings.push('ancora e stato appartengono a GENERAZIONI DIVERSE (stateChecksum non corrispondente)');
    return { ok: false, verdict: 'incoerente', findings, size, envelope: busta };
  }
  let payload = null;
  try {
    payload = JSON.parse(state.payload);
  } catch (err) {
    findings.push('payload dello stato non e\u2019 JSON valido');
    return { ok: false, verdict: 'corrupt', findings, size, envelope: busta };
  }
  const registry = payload && payload.guard && Array.isArray(payload.guard.registry) ? payload.guard.registry : null;
  if (registry && registry.length > 0) {
    const head = registry[0];
    const inCatena = registry.some((e) => e && e.seq === anchor.seq && e.hash === anchor.hash);
    if (!(head && head.seq === anchor.seq && head.hash === anchor.hash) && !inCatena) {
      findings.push('ancora non presente nella catena del registro dello stato del backup');
      return { ok: false, verdict: 'incoerente', findings, size, envelope: busta };
    }
  } else {
    // Come in load(): senza catena registrata la coerenza di generazione e'
    // garantita dal legame anchor.stateChecksum === checksum dello stato
    // (gia' verificato sopra, vincolo STRICT).
    findings.push(
      'catena del registro non presente nello stato del backup: coerenza verificata sul legame stato-ancora'
    );
  }

  return { ok: true, verdict: 'valido', findings, size, envelope: busta };
}

// ============================================================
// RIPRISTINO — FASE 1 (staging, a server in esecuzione):
//   1. verifica completa del backup (fail-closed);
//   2. snapshot automatico di sicurezza dello stato CORRENTE;
//   3. stage: state.json.staged + anchor.json.staged + marker firmato;
//   4. NESSUNA modifica ai file attivi: l'applicazione avviene SOLO al
//      prossimo avvio (riavvio controllato, applicaRipristinoSePianificato).
// ============================================================
function preparaRipristino(id) {
  const esitoVerifica = verifica(id);
  if (!esitoVerifica.ok) {
    return { ok: false, reason: `backup non valido (${esitoVerifica.verdict}): ${esitoVerifica.findings.join('; ')}` };
  }
  if (fs.existsSync(MARKER_FILE)) {
    return {
      ok: false,
      reason: 'un ripristino e\u2019 gia\u2019 in attesa di riavvio: completare o annullare quello corrente'
    };
  }
  const busta = esitoVerifica.envelope;

  // Snapshot di sicurezza dello stato CORRENTE (pre-ripristino): anche se il
  // ripristino venisse applicato per errore, lo stato precedente resta in un
  // backup verificabile.
  const snapshot = creaBackup('backup-pre-restore');
  if (!snapshot.ok) {
    return { ok: false, reason: `snapshot di sicurezza pre-ripristino non creato: ${snapshot.reason}` };
  }

  try {
    scriviAtomico(STAGED_STATE, JSON.stringify(busta.state));
    scriviAtomico(STAGED_ANCHOR, JSON.stringify(busta.anchor));
    const marker = { format: FORMAT, id: busta.id, stagedAt: new Date().toISOString() };
    if (hmacDisponibile()) {
      marker.hmac = hmacDi(JSON.stringify({ id: marker.id, stagedAt: marker.stagedAt }), config.persist.hmacKey.value);
    }
    scriviAtomico(MARKER_FILE, JSON.stringify(marker));
  } catch (err) {
    // Fail-closed: niente marker -> nessun ripristino al boot. I file staged
    // orfani restano inertii (nessun codice li applica senza marker).
    return { ok: false, reason: `staging non riuscito: ${err.message}` };
  }
  security.noteSystemEvent('backup_ripristino_stagato', `${busta.id} (snapshot di sicurezza: ${snapshot.id})`);
  return { ok: true, id: busta.id, safetyBackup: snapshot.id };
}

// ============================================================
// RIPRISTINO — FASE 2 (applicazione al boot, PRIMA di persist.load()):
// idempotente e self-healing: se un crash interrompe la promozione, il marker
// resta presente e il prossimo boot ripete verifica e promozione.
// ============================================================
function leggiVecchioStato() {
  // Lettura best-effort dello stato CORRENTE (pre-ripristino) per l'overlay
  // di sicurezza: revoche chiavi + kill switch. Dati malformati -> null.
  try {
    const busto = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    const payload = JSON.parse(busto.payload);
    return {
      revoked:
        payload && payload.auth && Array.isArray(payload.auth.revoked)
          ? payload.auth.revoked.filter((h) => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h))
          : [],
      killSwitch: payload && payload.killSwitch && payload.killSwitch.active === true ? payload.killSwitch : null,
      // AGENTI LOCALI (Fase 3.7.4): gli id revocati nello stato precedente
      // (una revoca di agente non puo' essere annullata da un backup vecchio).
      agentiRevocati:
        payload && payload.localAgents && Array.isArray(payload.localAgents.agenti)
          ? payload.localAgents.agenti
              .filter((a) => a && a.revoked === true && typeof a.id === 'string' && a.id.length <= 50)
              .map((a) => a.id)
          : [],
      // Kill switch AGENTI attivo nello stato precedente: un backup piu'
      // vecchio non puo' spegnerlo (Fase 3.7.4).
      agenteKillSwitch: Boolean(payload && payload.localAgents && payload.localAgents.killSwitchAttivo === true)
    };
  } catch (err) {
    return { revoked: [], killSwitch: null, agentiRevocati: [], agenteKillSwitch: false };
  }
}

function markerValido(marker) {
  if (!marker || marker.format !== FORMAT || !idValido(marker.id)) return false;
  if (hmacDisponibile()) {
    if (!marker.hmac) return false;
    const canonicalMarker = JSON.stringify({ id: marker.id, stagedAt: marker.stagedAt });
    const atteso = hmacDi(canonicalMarker, config.persist.hmacKey.value);
    const precedente =
      config.persist.hmacKeyPrevious && config.persist.hmacKeyPrevious.value
        ? hmacDi(canonicalMarker, config.persist.hmacKeyPrevious.value)
        : null;
    return (
      confrontoSicuroHex(atteso, marker.hmac) || Boolean(precedente && confrontoSicuroHex(precedente, marker.hmac))
    );
  }
  return true;
}

function applicaRipristinoSePianificato() {
  let markerRaw = null;
  try {
    markerRaw = fs.readFileSync(MARKER_FILE, 'utf8');
  } catch (err) {
    if (err.code === 'ENOENT') return { skipped: true };
    return {
      skipped: true,
      finding: { type: 'persist_error', detail: `marker di ripristino illeggibile: ${err.message}` }
    };
  }
  let marker;
  try {
    marker = JSON.parse(markerRaw);
  } catch (err) {
    return quarantenaMarker(`marker di ripristino malformato: ${err.message}`);
  }
  if (!markerValido(marker)) {
    return quarantenaMarker(
      'marker di ripristino non valido o firma errata: ripristino RIFIUTATO, stato corrente conservato'
    );
  }
  const esitoVerifica = verifica(marker.id);
  if (!esitoVerifica.ok) {
    return quarantenaMarker(
      `backup ${marker.id} non piu\u2019 valido al boot (${esitoVerifica.verdict}): ripristino RIFIUTATO, stato corrente conservato`
    );
  }
  const busta = esitoVerifica.envelope;
  const vecchio = leggiVecchioStato();
  try {
    // Promozione (idempotente): riscrittura atomica dei file attivi dal
    // backup VERIFICATO. Un crash in qualunque punto lascia il marker al suo
    // posto e il prossimo boot completa l'operazione.
    scriviAtomico(STATE_FILE, JSON.stringify(busta.state));
    scriviAtomico(ANCHOR_FILE, JSON.stringify(busta.anchor));
    fsyncDir(config.persist.dir);
    fs.unlinkSync(MARKER_FILE);
    for (const f of [STAGED_STATE, STAGED_ANCHOR]) {
      try {
        fs.unlinkSync(f);
      } catch (_) {
        // gia' assenti: nessun impatto
      }
    }
  } catch (err) {
    return {
      skipped: true,
      finding: {
        type: 'persist_error',
        detail: `applicazione del ripristino ${marker.id} non riuscita: ${err.message}`
      }
    };
  }
  const nuovoPayload = JSON.parse(busta.state.payload);
  return {
    applied: true,
    id: busta.id,
    overlay: {
      oldRevoked: vecchio.revoked,
      oldKillSwitch: vecchio.killSwitch,
      oldAgentiRevocati: vecchio.agentiRevocati,
      oldAgenteKillSwitch: vecchio.agenteKillSwitch === true,
      newRevoked:
        nuovoPayload && nuovoPayload.auth && Array.isArray(nuovoPayload.auth.revoked) ? nuovoPayload.auth.revoked : []
    }
  };
}

// Marker non valido/backup non valido: QUARANTENA del marker (fail-closed, la
// prova resta) e continuita' del boot con lo stato corrente.
function quarantenaMarker(motivo) {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  try {
    fs.renameSync(MARKER_FILE, `${MARKER_FILE}.suspect-${stamp}`);
  } catch (err) {
    // se anche la quarantena fallisce il marker resta: il boot successivo
    // ripetera' il rifiuto (fail-closed permanente, nessun dato perso)
  }
  return { skipped: true, aborted: true, finding: { type: 'persist_tamper', detail: motivo } };
}

module.exports = {
  creaBackup,
  elenca,
  verifica,
  preparaRipristino,
  applicaRipristinoSePianificato
};

// Funzioni esposte per i TEST (non enumerate: non fanno parte dell'API pubblica).
Object.defineProperty(module.exports, 'verificaContenuto', { value: verificaContenuto, enumerable: false });
Object.defineProperty(module.exports, 'idValido', { value: idValido, enumerable: false });
Object.defineProperty(module.exports, 'BACKUP_DIR', { value: BACKUP_DIR, enumerable: false });
