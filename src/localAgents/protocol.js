// PROTOCOLLO SICURO AGENTI LOCALI (Fase 3.5, lato server).
//
// Ogni richiesta dell'agente (poll, stato, esito) e' firmata con Ed25519 e
// accompagnata da:
//   - x-agent-id:      id assegnato all'approvazione del pairing;
//   - x-agent-ts:      timestamp in ms (finestra di tolleranza 60 s);
//   - x-agent-nonce:   valore unico per richiesta (cache anti-replay);
//   - x-agent-sign:    firma Ed25519 su "id\nts\nnonce\nsha256(corpo)".
//
// La verifica e' FAIL-CLOSED: qualunque verifica fallita produce rifiuto 401
// e audit. Il nonce e' conservato con ritenzione di 120 s (il doppio della
// finestra dei timestamp) ed e' PERSISTITO (Fase 3.7.2): la garanzia combinata
// e' che un replay e' bloccato in OGNI caso:
//   - entro 60 s dal primo invio: dal nonce (sopravvissuto al riavvio);
//   - oltre 60 s: dalla finestra dei timestamp (rifiuto in condizione).
// Il salvataggio avviene con persist.saveNow() SINCRONO dopo la verifica
// completa: una richiesta registrata e' anti-replay gia' dopo un SIGKILL del
// processo. LIMITE DICHIARATO (non una garanzia): il salvataggio e' su
// filesystem; un crash del sistema operativo o una perdita di alimentazione
// prima del fsync puo' comunque perdere l'ultimo nonce registrato.

const crypto = require('crypto');
const registry = require('./registry');
const security = require('../security/security');
const persist = require('../persist/stateStore');

const FINESTRA_TS_MS = 60 * 1000;
const RITENZIONE_NONCE_MS = 120 * 1000;
const MAX_CACHE_NONCE = 10000;

// Formati rigorosi (Fase 3.7.2): il timestamp deve essere una stringa DECIMALE
// PURA (Number.parseInt accetta "123abc" = 123: un valore parziale potrebbe
// spostare la richiesta dentro la finestra); il nonce ha alfabeto e lunghezza
// chiusi; la firma Ed25519 e' SEMPRE 64 byte (un decodificato diverso e'
// rifiutato prima di crypto.verify).
const TS_VALIDO_RE = /^\d{1,16}$/;
const NONCE_VALIDO_RE = /^[A-Za-z0-9_-]{8,64}$/;

const vistiNonces = new Map(); // chiave "agentId:nonce" -> ts di scadenza

function scadenzeNonces() {
  const ora = Date.now();
  for (const [chiave, scadenza] of vistiNonces) {
    if (scadenza < ora) vistiNonces.delete(chiave);
  }
}

function verificaRichiestaFirmata(req, corpoRaw) {
  const agentId = String(req.get('x-agent-id') || '');
  const tsRaw = String(req.get('x-agent-ts') || '');
  const nonce = String(req.get('x-agent-nonce') || '');
  const firma = String(req.get('x-agent-sign') || '');

  if (!agentId || agentId.length > 50 || !nonce || !firma) {
    return { ok: false, status: 401, reason: 'header di firma dell agente mancanti o non validi' };
  }
  if (!TS_VALIDO_RE.test(tsRaw)) {
    return { ok: false, status: 401, reason: 'timestamp dell agente mancante o non valido' };
  }
  const ts = Number(tsRaw);
  if (!Number.isSafeInteger(ts)) {
    return { ok: false, status: 401, reason: 'timestamp dell agente fuori intervallo' };
  }
  if (!NONCE_VALIDO_RE.test(nonce)) {
    return { ok: false, status: 401, reason: 'nonce dell agente con formato non valido' };
  }

  const verdict = registry.operativo(agentId);
  if (!verdict.ok) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: ${verdict.reason}`);
    return { ok: false, status: 403, reason: verdict.reason };
  }

  const ora = Date.now();
  if (Math.abs(ora - ts) > FINESTRA_TS_MS) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: timestamp fuori finestra`);
    return { ok: false, status: 401, reason: 'timestamp fuori finestra di tolleranza' };
  }

  scadenzeNonces();
  const chiaveNonce = `${agentId}:${nonce}`;
  if (vistiNonces.has(chiaveNonce)) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: nonce gia utilizzato (replay)`);
    return { ok: false, status: 401, reason: 'nonce gia utilizzato: possibile replay' };
  }

  const improntaCorpo = crypto
    .createHash('sha256')
    .update(corpoRaw || '')
    .digest('hex');
  const messaggio = `${agentId}\n${ts}\n${nonce}\n${improntaCorpo}`;
  const firmaBuffer = Buffer.from(firma, 'base64');
  if (firmaBuffer.length !== 64) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: firma con lunghezza non valida`);
    return { ok: false, status: 401, reason: 'firma non valida' };
  }
  let firmaValida = false;
  try {
    firmaValida = crypto.verify(null, Buffer.from(messaggio, 'utf8'), verdict.entry.publicKeyPem, firmaBuffer);
  } catch (err) {
    firmaValida = false;
  }
  if (!firmaValida) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: firma non valida`);
    return { ok: false, status: 401, reason: 'firma non valida' };
  }

  // Registrazione del nonce SOLO a verifiche completate (nessuno stato e'
  // mutato prima: identita', finestra, nonce e firma sono gia' verificati).
  // Il salvataggio e' SINCRONO (saveNow): se la risposta parte, il nonce e'
  // gia' sopravvissuto a un eventuale SIGKILL (Fase 3.7.2).
  vistiNonces.set(chiaveNonce, ora + RITENZIONE_NONCE_MS);
  if (vistiNonces.size > MAX_CACHE_NONCE) {
    // Eviction FIFO: la chiave piu' vecchia e' la prima della Map.
    vistiNonces.delete(vistiNonces.keys().next().value);
  }
  persist.saveNow();
  registry.notaContatto(agentId);
  return { ok: true, agentId, entry: verdict.entry };
}

// Firma di prova lato test: stessa costruzione del messaggio.
function messaggioDa(agentId, ts, nonce, corpoRaw) {
  const improntaCorpo = crypto
    .createHash('sha256')
    .update(corpoRaw || '')
    .digest('hex');
  return `${agentId}\n${ts}\n${nonce}\n${improntaCorpo}`;
}

// --- PERSISTENZA NONCE (Fase 3.7.2) ------------------------------------------

function collect() {
  scadenzeNonces();
  const nonces = [];
  for (const [chiave, scadenza] of vistiNonces) {
    nonces.push({ k: chiave, exp: scadenza });
  }
  return { nonces };
}

function restore(data) {
  if (!data || !Array.isArray(data.nonces)) return { ripristinati: 0, scartati: 0 };
  let ripristinati = 0;
  let scartati = 0;
  const ora = Date.now();
  for (const item of data.nonces) {
    if (ripristinati >= MAX_CACHE_NONCE) break;
    if (!item || typeof item.k !== 'string' || !Number.isFinite(item.exp)) {
      scartati += 1;
      continue;
    }
    // Solo nonci ANCORA validi: la chiave deve avere la forma
    // "agentId:nonce" con agentId noto al registry (un id sconosciuto
    // sarebbe comunque rifiutato da operativo()); le scadenze passate sono
    // inutili (il timestamp della richiesta replay sarebbe fuori finestra).
    const sep = item.k.indexOf(':');
    if (sep <= 0) {
      scartati += 1;
      continue;
    }
    const agentId = item.k.slice(0, sep);
    const nonce = item.k.slice(sep + 1);
    if (agentId.length > 50 || !NONCE_VALIDO_RE.test(nonce) || item.exp <= ora) {
      scartati += 1;
      continue;
    }
    if (vistiNonces.has(item.k)) {
      scartati += 1;
      continue;
    }
    vistiNonces.set(item.k, item.exp);
    ripristinati += 1;
  }
  return { ripristinati, scartati };
}

persist.registerCollector('agentNonces', collect);
persist.registerValidator('agentNonces', (data) =>
  Boolean(data && Array.isArray(data.nonces) && data.nonces.length <= MAX_CACHE_NONCE)
);

function reset() {
  vistiNonces.clear();
}

module.exports = { verificaRichiestaFirmata, messaggioDa, FINESTRA_TS_MS, collect, restore, reset };
