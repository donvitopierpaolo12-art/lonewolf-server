// CODA COMANDI AGENTI LOCALI (Fase 3.5, lato server).
//
// Stati: pending -> delivered -> running -> executed | failed
//                 \-> expired (scaduto senza consegna)   \-> cancelled
//
// - TTL fisso di 5 minuti dai vincoli della Fase 2.1: un comando non
//   consegnato entro la scadenza passa a 'expired' (stato terminale).
// - Gli stati TERMINALI sono immutabili: executed, failed, expired, cancelled.
// - ID univoci CSPRNG: l'agente firma le sue risposte riferendosi all'id,
//   rendendo inutile il replay (stesso id = rifiutato come gia' terminato).
//
// GARANZIA DI CONSEGNA (documentata, non enfatizzata): la coda e' IN MEMORIA
// e la consegna e' AT-MOST-ONCE per id. In caso di crash del server tra
// l'esecuzione di un comando sull'agente e la registrazione del risultato,
// il comando (e il suo risultato) e' perso: nessuna garanzia exactly-once
// e' dichiarata perche' non sarebbe tecnicamente dimostrabile senza
// persistenza transazionale bidirezionale. Mitigazioni:
//   - le operazioni dell'agente sono idempotenti per design (Fase 5);
//   - l'admin puo' riemettere il comando (nuovo id, nuovo TTL);
//   - l'agente registra localmente gli id dei comandi eseguiti e rifiuta un
//     id gia' eseguito (protezione replay lato agente).

const crypto = require('crypto');
const persist = require('../persist/stateStore');
const eventBus = require('../events/eventBus');

const TTL_MS = 5 * 60 * 1000; // 5 minuti: vincolo della Fase 2.1
const TERMINALI = new Set(['executed', 'failed', 'expired', 'cancelled']);
const MAX_CODA = 200;

const coda = new Map(); // id -> comando

function termina(comando, stato, dettaglio) {
  comando.stato = stato;
  comando.chiusoAlle = new Date().toISOString();
  if (dettaglio !== undefined) comando.esito = String(dettaglio).slice(0, 300);
}

function scadute() {
  const ora = Date.now();
  for (const comando of coda.values()) {
    if (comando.stato === 'pending' || comando.stato === 'delivered' || comando.stato === 'running') {
      if (ora > comando.scadeAlle) {
        termina(comando, 'expired', 'TTL di 5 minuti superato senza esito');
      }
    }
  }
}

function crea({ agentId, operazione, args, critica, issuedBy }) {
  scadute();
  if (coda.size >= MAX_CODA) {
    return { ok: false, reason: 'coda comandi piena: attendere lo svuotamento' };
  }
  const id = 'cmd-' + crypto.randomBytes(8).toString('hex');
  const comando = {
    id,
    agentId: String(agentId),
    operazione: String(operazione),
    args: args || {},
    critica: critica === true,
    issuedBy: String(issuedBy || 'admin').slice(0, 50),
    stato: 'pending',
    creataAlle: new Date().toISOString(),
    scadeAlle: Date.now() + TTL_MS,
    ttlMs: TTL_MS
  };
  coda.set(id, comando);
  eventBus.publish('agents', { scope: 'localAgents', action: 'comando_creato', commandId: id, operazione });
  persist.saveSoon();
  return { ok: true, comando: vista(comando) };
}

// Consegna all'agente: i comandi pending e non scaduti passano a 'delivered'.
function poll(agentId) {
  scadute();
  const consegnabili = [];
  for (const comando of coda.values()) {
    if (comando.agentId === agentId && comando.stato === 'pending') {
      comando.stato = 'delivered';
      comando.consegnatoAlle = new Date().toISOString();
      consegnabili.push(vista(comando));
    }
  }
  return consegnabili;
}

function get(id) {
  return coda.get(String(id || '')) || null;
}

// Transizione dichiarata dall'agente: 'running' e poi esito finale.
function segnaRunning(id, agentId) {
  scadute();
  const comando = get(id);
  if (!comando) return { ok: false, reason: 'comando inesistente' };
  if (comando.agentId !== agentId) return { ok: false, reason: 'comando di un altro agente' };
  if (TERMINALI.has(comando.stato)) return { ok: false, reason: `comando gia' terminale (${comando.stato})` };
  if (comando.stato !== 'delivered') return { ok: false, reason: `transizione non consentita da ${comando.stato}` };
  comando.stato = 'running';
  comando.avviatoAlle = new Date().toISOString();
  persist.saveSoon();
  return { ok: true, comando: vista(comando) };
}

function registraEsito(id, agentId, esito) {
  scadute();
  const comando = get(id);
  if (!comando) return { ok: false, reason: 'comando inesistente' };
  if (comando.agentId !== agentId) return { ok: false, reason: 'comando di un altro agente' };
  if (TERMINALI.has(comando.stato)) return { ok: false, reason: `comando gia' terminale (${comando.stato})` };
  if (comando.stato !== 'delivered' && comando.stato !== 'running') {
    return { ok: false, reason: `esito non accettabile dallo stato ${comando.stato}` };
  }
  if (esito && esito.ok === true) {
    termina(comando, 'executed', esito.detail || 'eseguito');
  } else {
    termina(comando, 'failed', (esito && esito.detail) || 'esecuzione fallita');
  }
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'localAgents', action: 'comando_' + comando.stato, commandId: comando.id });
  return { ok: true, comando: vista(comando) };
}

// Annullamento admin: solo se non ancora terminale e non in esecuzione.
function cancella(id, caller) {
  if (!caller || caller.role !== 'admin') return { ok: false, reason: 'solo un admin puo annullare un comando' };
  scadute();
  const comando = get(id);
  if (!comando) return { ok: false, reason: 'comando inesistente' };
  if (TERMINALI.has(comando.stato)) return { ok: false, reason: `comando gia' terminale (${comando.stato})` };
  if (comando.stato === 'running') return { ok: false, reason: 'comando in esecuzione: attenderne esito' };
  termina(comando, 'cancelled', `annullato da ${caller.id || 'admin'}`);
  persist.saveSoon();
  return { ok: true, comando: vista(comando) };
}

// Vista senza dettagli sensibili: nessun segreto entra nella coda (gli
// argomenti sono gia' validati contro l'allowlist).
function vista(comando) {
  return {
    id: comando.id,
    agentId: comando.agentId,
    operazione: comando.operazione,
    args: comando.args,
    critica: comando.critica,
    issuedBy: comando.issuedBy,
    stato: comando.stato,
    creataAlle: comando.creataAlle,
    scadeAlle: comando.scadeAlle,
    ttlMs: comando.ttlMs,
    consegnatoAlle: comando.consegnatoAlle,
    avviatoAlle: comando.avviatoAlle,
    chiusoAlle: comando.chiusoAlle,
    esito: comando.esito
  };
}

function elenco(filtro) {
  scadute();
  let lista = [...coda.values()];
  if (filtro && filtro.agentId) lista = lista.filter((c) => c.agentId === filtro.agentId);
  if (filtro && filtro.stato) lista = lista.filter((c) => c.stato === filtro.stato);
  return lista.map(vista);
}

function snapshot() {
  scadute();
  const tutti = [...coda.values()];
  return {
    totale: tutti.length,
    byStato: tutti.reduce((acc, c) => {
      acc[c.stato] = (acc[c.stato] || 0) + 1;
      return acc;
    }, {}),
    ttlMs: TTL_MS
  };
}

function reset() {
  coda.clear();
}

module.exports = { crea, poll, get, segnaRunning, registraEsito, cancella, elenco, snapshot, reset, TTL_MS, TERMINALI };
