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
// e audit. Il nonce e' conservato in memoria con ritenzione di 120 s (il
// doppio della finestra dei timestamp: fuori finestra la firma e' comunque
// rifiutata, dentro la finestra il nonce impedisce il replay). Al riavvio la
// cache dei nonce e' vuota ma la finestra dei timestamp resta il limite
// effettivo: un replay di una richiesta vecchia e' bloccato dal timestamp.

const crypto = require('crypto');
const registry = require('./registry');
const security = require('../security/security');

const FINESTRA_TS_MS = 60 * 1000;
const RITENZIONE_NONCE_MS = 120 * 1000;

const vistiNonces = new Map(); // chiave "agentId:nonce" -> ts di scadenza

function scadenzeNonces() {
  const ora = Date.now();
  for (const [chiave, scadenza] of vistiNonces) {
    if (scadenza < ora) vistiNonces.delete(chiave);
  }
}

function verificaRichiestaFirmata(req, corpoRaw) {
  const agentId = req.get('x-agent-id') || '';
  const ts = Number.parseInt(req.get('x-agent-ts') || '', 10);
  const nonce = req.get('x-agent-nonce') || '';
  const firma = req.get('x-agent-sign') || '';

  if (!agentId || !nonce || !firma) {
    return { ok: false, status: 401, reason: 'header di firma dell agente mancanti' };
  }
  if (!Number.isFinite(ts)) {
    return { ok: false, status: 401, reason: 'timestamp dell agente mancante o non valido' };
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
  let firmaValida = false;
  try {
    firmaValida = crypto.verify(
      null,
      Buffer.from(messaggio, 'utf8'),
      verdict.entry.publicKeyPem,
      Buffer.from(firma, 'base64')
    );
  } catch (err) {
    firmaValida = false;
  }
  if (!firmaValida) {
    security.noteSystemEvent('agent_link_negato', `${agentId}: firma non valida`);
    return { ok: false, status: 401, reason: 'firma non valida' };
  }

  vistiNonces.set(chiaveNonce, ora + RITENZIONE_NONCE_MS);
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

function reset() {
  vistiNonces.clear();
}

module.exports = { verificaRichiestaFirmata, messaggioDa, FINESTRA_TS_MS, reset };
