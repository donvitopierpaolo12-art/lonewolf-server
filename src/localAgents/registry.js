// REGISTRO AGENTI LOCALI (Fase 3.5, lato server).
//
// Gestisce l'associazione sicura tra account admin del server e agente
// Windows installato sulla macchina (Fase 5): richieste di pairing MAI
// auto-approvate, identita' Ed25519 dell'agente, ruolo separato, stati
// enabled/revoked, kill switch globale, audit completo.
//
// Regole:
// - il pairing richiede APPROVAZIONE ADMIN esplicita: nessun agente puo'
//   collegarsi da solo;
// - la chiave pubblica dell'agente e' conservata solo per la verifica delle
//   firme (e' materiale pubblico: nessun segreto server in gioco);
// - le richieste di pairing NON sopravvivono al riavvio (chi vuole collegarsi
//   le ripresenta: approvazioni esplicite, niente stato ereditato);
// - gli agenti approvati sono persistiti e la revoca sopravvive al riavvio;
// - il kill switch blocca TUTTI gli agenti locali e sopravvive al riavvio
//   (a differenza delle sessioni web: e' una decisione di sicurezza
//   amministrativa, non uno stato volatile).

const crypto = require('crypto');
const persist = require('../persist/stateStore');
const eventBus = require('../events/eventBus');

const richieste = new Map(); // requestId -> richiesta pending
const agenti = new Map(); // agentId -> entry approvata
const audit = [];
const MAX_AUDIT = 200;

// Limiti anti-spam sul pairing (bootstrap senza credenziali, ma solo
// creazione di richieste pending che nessuno legge se non l'admin).
const MAX_PENDING = 20;
const MAX_PENDING_PER_IP = 3;

let killSwitchAttivo = false;

function registra(tipo, dettaglio) {
  audit.unshift({ ts: new Date().toISOString(), tipo, dettaglio: String(dettaglio).slice(0, 200) });
  if (audit.length > MAX_AUDIT) audit.pop();
}

function richiestePendingPerIp(ip) {
  let conteggio = 0;
  for (const r of richieste.values()) if (r.ip === ip) conteggio += 1;
  return conteggio;
}

// --- PAIRING -----------------------------------------------------------------

// Richiesta di pairing: l'agente presenta la sua chiave pubblica Ed25519.
// La richiesta resta PENDING: nessuna credenziale, nessun accesso finche'
// un admin non approva. Rifiuta PEM non-Ed25519 (fail-closed).
function richiediPairing({ publicKeyPem, nome, ip }) {
  if (typeof publicKeyPem !== 'string' || publicKeyPem.length === 0 || publicKeyPem.length > 4096) {
    return { ok: false, reason: 'chiave pubblica mancante o non valida' };
  }
  let chiave;
  try {
    chiave = crypto.createPublicKey(publicKeyPem);
  } catch (err) {
    return { ok: false, reason: 'chiave pubblica non interpretabile' };
  }
  if (chiave.asymmetricKeyType !== 'ed25519') {
    return { ok: false, reason: 'solo chiavi Ed25519 sono accettate' };
  }
  const pemNormale = chiave.export({ type: 'spki', format: 'pem' }).trim();
  const impronta = crypto.createHash('sha256').update(pemNormale).digest('hex').slice(0, 16);
  for (const a of agenti.values()) {
    if (a.impronta === impronta && !a.revoked) {
      return { ok: false, reason: 'agente gia associato con questa identita' };
    }
  }
  if (richieste.size >= MAX_PENDING) {
    return { ok: false, reason: 'troppe richieste di pairing in attesa: contattare un admin' };
  }
  if (richiestePendingPerIp(String(ip || '?')) >= MAX_PENDING_PER_IP) {
    return { ok: false, reason: 'troppe richieste di pairing da questa sorgente' };
  }
  const requestId = 'pair-' + crypto.randomBytes(8).toString('hex');
  richieste.set(requestId, {
    id: requestId,
    nome: String(nome || 'agente locale').slice(0, 60),
    publicKeyPem: pemNormale,
    impronta,
    ip: String(ip || '?').slice(0, 50),
    richiesteAlle: new Date().toISOString()
  });
  registra('pairing_richiesto', `${requestId} impronta ${impronta}`);
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'localAgents', action: 'pairing_richiesto', requestId });
  return { ok: true, requestId, impronta };
}

function getRichiesta(requestId) {
  return richieste.get(String(requestId || '')) || null;
}

function elencoRichieste() {
  return [...richieste.values()].map((r) => ({
    id: r.id,
    nome: r.nome,
    impronta: r.impronta,
    ip: r.ip,
    richiesteAlle: r.richiesteAlle
  }));
}

function approva(requestId, caller) {
  if (!caller || caller.role !== 'admin') {
    registra('pairing_negato', 'approvazione senza autorita admin');
    return { ok: false, reason: 'solo un admin puo approvare il pairing' };
  }
  const richiesta = richieste.get(String(requestId || ''));
  if (!richiesta) return { ok: false, reason: 'richiesta di pairing inesistente o gia processata' };
  richieste.delete(richiesta.id);
  const agentId = 'agt-' + crypto.randomBytes(8).toString('hex');
  agenti.set(agentId, {
    id: agentId,
    nome: richiesta.nome,
    publicKeyPem: richiesta.publicKeyPem,
    impronta: richiesta.impronta,
    ip: richiesta.ip,
    enabled: true,
    revoked: false,
    approvatoDa: caller.id || 'admin',
    approvatoAlle: new Date().toISOString(),
    ultimoContatto: null
  });
  registra('pairing_approvato', `${agentId} (impronta ${richiesta.impronta}) da ${caller.id || 'admin'}`);
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'localAgents', action: 'pairing_approvato', agentId });
  return { ok: true, agentId };
}

function nega(requestId, caller) {
  if (!caller || caller.role !== 'admin') {
    registra('pairing_negato', 'rifiuto senza autorita admin');
    return { ok: false, reason: 'solo un admin puo negare il pairing' };
  }
  const richiesta = richieste.get(String(requestId || ''));
  if (!richiesta) return { ok: false, reason: 'richiesta di pairing inesistente o gia processata' };
  richieste.delete(richiesta.id);
  registra('pairing_rifiutato', `${richiesta.id} (impronta ${richiesta.impronta})`);
  persist.saveSoon();
  return { ok: true };
}

// --- AGENTI APPROVATI --------------------------------------------------------

function get(agentId) {
  return agenti.get(String(agentId || '')) || null;
}

// Agente utilizzabile: esistente, approvato, enabled, non revocato e con
// kill switch globale spento (fail-closed).
function operativo(agentId) {
  if (killSwitchAttivo) return { ok: false, reason: 'kill switch agenti attivo: tutte le operazioni bloccate' };
  const entry = get(agentId);
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  if (entry.revoked) return { ok: false, reason: 'agente revocato' };
  if (!entry.enabled) return { ok: false, reason: 'agente disattivato' };
  return { ok: true, entry };
}

function revoca(agentId, caller) {
  if (!caller || caller.role !== 'admin') {
    registra('revoca_negata', 'revoca senza autorita admin');
    return { ok: false, reason: 'solo un admin puo revocare un agente' };
  }
  const entry = get(agentId);
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  entry.revoked = true;
  entry.enabled = false;
  registra('agente_revocato', `${entry.id} da ${caller.id || 'admin'}`);
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'localAgents', action: 'revocato', agentId: entry.id });
  return { ok: true, agentId: entry.id };
}

// Riapplica le revoche preservate dall'overlay di un ripristino backup: se lo
// stato ripristinato contiene un agente che era stato revocato DOPO la creazione
// del backup, la revoca piu' recente deve prevalere (il restore non puo'
// riattivare un agente revocato). Le entry gia' revocate o inesistenti sono
// ignorate: nessun effetto collaterale su id sconosciuti.
function riapplicaRevocate(agentiRevocati) {
  let riapplicate = 0;
  if (!Array.isArray(agentiRevocati)) return { riapplicate };
  for (const item of agentiRevocati) {
    const id = typeof item === 'string' ? item.slice(0, 50) : null;
    if (!id) continue;
    const entry = agenti.get(id);
    if (!entry || entry.revoked) continue;
    entry.revoked = true;
    entry.enabled = false;
    riapplicate += 1;
    registra('revoca_preservata', `${id} resta revocato dopo ripristino backup (overlay)`);
  }
  if (riapplicate > 0) persist.saveSoon();
  return { riapplicate };
}

function vistaPubblica(a) {
  return {
    id: a.id,
    nome: a.nome,
    impronta: a.impronta,
    ip: a.ip,
    enabled: a.enabled,
    revoked: a.revoked,
    approvatoDa: a.approvatoDa,
    approvatoAlle: a.approvatoAlle,
    ultimoContatto: a.ultimoContatto
  };
}

function elenco() {
  return [...agenti.values()].map(vistaPubblica);
}

function notaContatto(agentId) {
  const entry = get(agentId);
  if (entry) entry.ultimoContatto = new Date().toISOString();
}

// --- KILL SWITCH -------------------------------------------------------------

function setKillSwitch(attivo, caller) {
  if (!caller || caller.role !== 'admin') {
    registra('killswitch_negato', 'mutazione senza autorita admin');
    return { ok: false, reason: 'solo un admin puo mutare il kill switch' };
  }
  killSwitchAttivo = Boolean(attivo);
  registra('killswitch', killSwitchAttivo ? 'ATTIVATO: agenti locali bloccati' : 'disattivato');
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'localAgents', action: 'kill_switch', attivo: killSwitchAttivo });
  return { ok: true, attivo: killSwitchAttivo };
}

function isKillSwitchAttivo() {
  return killSwitchAttivo;
}

// SOLO BOOT/OVERLAY (Fase 3.7.4): riasserisce il kill switch agenti dopo un
// ripristino di backup che lo mostrava spento. Strengthening unidirezionale
// (true): mai usato per disattivare; l'admin passa dal canale normale.
function ripristinaKillSwitch(attivo) {
  if (attivo !== true) return { ok: false, reason: 'uso riservato alla preservazione del kill switch attivo' };
  killSwitchAttivo = true;
  registra('killswitch', 'PRESERVATO dopo ripristino backup: agenti locali bloccati');
  persist.saveSoon();
  return { ok: true, attivo: true };
}

// --- PERSISTENZA -------------------------------------------------------------

// Persistenza: la chiave PUBBLICA dell'agente e' materiale pubblico e va
// conservata (serve per le firme dopo un riavvio); nessuna chiave privata o
// segreto del server e' mai incluso. Le viste API (elenco) NON espongono la
// chiave pubblica: solo il layer di persistenza la utilizza.
function collect() {
  return {
    agenti: [...agenti.values()].map((a) => ({
      ...vistaPubblica(a),
      publicKeyPem: a.publicKeyPem
    })),
    killSwitchAttivo
  };
}

function restore(data) {
  if (!data || typeof data !== 'object') return;
  if (Array.isArray(data.agenti)) {
    for (const item of data.agenti) {
      if (!item || typeof item.id !== 'string' || typeof item.publicKeyPem !== 'string') continue;
      let chiave;
      try {
        chiave = crypto.createPublicKey(item.publicKeyPem);
      } catch (err) {
        continue;
      }
      if (chiave.asymmetricKeyType !== 'ed25519') continue;
      agenti.set(item.id, {
        id: item.id,
        nome: String(item.nome || item.id).slice(0, 60),
        publicKeyPem: chiave.export({ type: 'spki', format: 'pem' }).trim(),
        impronta: String(item.impronta || '').slice(0, 16),
        ip: String(item.ip || '?').slice(0, 50),
        enabled: item.enabled === true && item.revoked !== true,
        revoked: item.revoked === true,
        approvatoDa: String(item.approvatoDa || '?').slice(0, 50),
        approvatoAlle: typeof item.approvatoAlle === 'string' ? item.approvatoAlle : new Date().toISOString(),
        ultimoContatto: typeof item.ultimoContatto === 'string' ? item.ultimoContatto : null
      });
    }
  }
  if (data.killSwitchAttivo === true) {
    killSwitchAttivo = true;
  }
}

persist.registerCollector('localAgents', collect);
persist.registerValidator('localAgents', (data) => Boolean(data && Array.isArray(data.agenti)));

function snapshotAudit() {
  return audit.slice(0, 50);
}

function reset() {
  richieste.clear();
  agenti.clear();
  audit.length = 0;
  killSwitchAttivo = false;
}

module.exports = {
  richiediPairing,
  getRichiesta,
  elencoRichieste,
  approva,
  nega,
  get,
  operativo,
  revoca,
  elenco,
  notaContatto,
  setKillSwitch,
  isKillSwitchAttivo,
  ripristinaKillSwitch,
  riapplicaRevocate,
  collect,
  restore,
  snapshotAudit,
  reset
};
