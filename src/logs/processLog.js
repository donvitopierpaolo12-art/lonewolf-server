// LOG DI PROCESSO (Fase 3.4)
// Ring buffer in memoria di stdout/stderr del server con redazione
// preventiva di segreti. NON e' il flusso eventi SSE (eventBus): qui viene
// registrata l'attivita' diagnostica del processo Node (console.*).
//
// Regole di sicurezza:
// - nessun token, password, chiave privata, ID di sessione o segreto viene
//   conservato: la redazione avviene PRIMA dell'inserimento nel buffer;
// - il buffer e' solo in memoria (come le sessioni): al riavvio non resta
//   nulla;
// - le righe oltre la capacita' vengono scartate in FIFO con contatore.
const util = require('util');
const config = require('../config');

const LIVELLI = new Set(['log', 'info', 'warn', 'error']);

const buffer = [];
const stato = {
  installed: false,
  totali: 0,
  scartate: 0,
  redazioni: 0,
  prossimaId: 1
};

const originali = {};

// --- REDAZIONE ---------------------------------------------------------------

function regexpFuga(valore) {
  return String(valore).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const SCHEDE_SEGRETI = [
  // Chiavi private PEM: blocco completo fino a END.
  {
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    sostituto: '[REDACTED:private-key]'
  },
  // Token prefissati noti (provider, provider git, AWS).
  { re: /\bsk-[A-Za-z0-9_-]{8,}\b/g, sostituto: '[REDACTED:sk]' },
  { re: /\bghp_[A-Za-z0-9]{20,}\b/g, sostituto: '[REDACTED:ghp]' },
  { re: /\bAKIA[0-9A-Z]{16}\b/g, sostituto: '[REDACTED:aws]' },
  // JWT: tre segmenti base64url.
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, sostituto: '[REDACTED:jwt]' },
  // Cookie di sessione web (valore del token, mai persistito nei log).
  {
    re: new RegExp(`${config.session.cookieName}=[^;\\s]+`, 'g'),
    sostituto: `${config.session.cookieName}=[REDACTED]`
  },
  // Identificativo pubblico di sessione (mascherato): mai nei log.
  { re: /\bsess-[0-9a-f]{12}\b/gi, sostituto: 'sess-[REDACTED]' },
  // Assegnamenti chiave=valore con nomi sensibili. Il valore non puo'
  // contenere '=' (evita la ri-redazione di chiavi gia' mascherate come
  // lw_session=[REDACTED], preservando il nome della chiave interna).
  {
    re: /\b(password|passwd|secret|token|api[-_]?key|authorization)\b(\s*[:=]\s*)(["']?)([^\s"'=]{4,})\3/gi,
    sostituto: '$1$2$3[REDACTED]$3'
  },
  // Header di autenticazione lonewolf con valore inline.
  { re: /\bx-lonewolf-(key|admin)(\s*[:=]\s*)(["']?)([^\s"']{4,})\3/gi, sostituto: 'x-lonewolf-$1$2$3[REDACTED]$3' }
];

function redigi(riga) {
  let testo = riga;
  // ADMIN_TOKEN configurato: mai in chiaro nel ring buffer.
  if (config.adminToken && config.adminToken.length >= 4) {
    const re = new RegExp(regexpFuga(config.adminToken), 'g');
    if (re.test(testo)) {
      testo = testo.replace(new RegExp(regexpFuga(config.adminToken), 'g'), '[REDACTED:admin-token]');
      stato.redazioni += 1;
    }
  }
  for (const scheda of SCHEDE_SEGRETI) {
    if (scheda.re.test(testo)) {
      scheda.re.lastIndex = 0;
      testo = testo.replace(scheda.re, scheda.sostituto);
      stato.redazioni += 1;
    }
    scheda.re.lastIndex = 0;
  }
  return testo;
}

// --- REGISTRAZIONE -----------------------------------------------------------

function registra(livello, argomenti) {
  if (!LIVELLI.has(livello)) return;
  const riga = util.format(...argomenti);
  const troncata =
    riga.length > config.logs.maxLineLength
      ? `${riga.slice(0, config.logs.maxLineLength)}...[troncata ${riga.length} caratteri]`
      : riga;
  const voce = {
    id: stato.prossimaId,
    ts: new Date().toISOString(),
    level: livello,
    message: redigi(troncata)
  };
  stato.prossimaId += 1;
  stato.totali += 1;
  buffer.push(voce);
  while (buffer.length > config.logs.bufferMax) {
    buffer.shift();
    stato.scartate += 1;
  }
}

// --- INSTALLAZIONE (SOLO server.js) ------------------------------------------

function install() {
  if (stato.installed) return { alreadyInstalled: true };
  stato.installed = true;
  for (const livello of LIVELLI) {
    originali[livello] = console[livello];
    console[livello] = (...argomenti) => {
      try {
        registra(livello, argomenti);
      } catch (err) {
        // La registrazione non deve mai rompere il logging reale.
        originali.error(`[LOG] errore registrazione: ${err && err.message ? err.message : err}`);
      }
      originali[livello](...argomenti);
    };
  }
  return { alreadyInstalled: false };
}

// --- LETTURA -----------------------------------------------------------------

// Elenco delle voci con paginazione: `since` = primo id richiesto (esclusi gli
// id minori), `limit` = numero massimo di voci. Le righe restituite sono gia'
// redatte; nessun id di sessione o segreto puo' comparire.
function leggi(opzioni) {
  const opts = opzioni || {};
  let since = Number.parseInt(opts.since, 10);
  if (!Number.isFinite(since) || since < 0) since = 0;
  let limit = Number.parseInt(opts.limit, 10);
  if (!Number.isFinite(limit) || limit < 1) limit = 200;
  if (limit > config.logs.maxLimit) limit = config.logs.maxLimit;
  const voci = buffer.filter((voce) => voce.id > since).slice(0, limit);
  // lastId per la paginazione: ultimo id RESTITUITO (il client ripollera' da
  // qui); se nessuna voce, l'ultimo id visto dal client (o 0 al primo uso).
  const ultimaId = voci.length > 0 ? voci[voci.length - 1].id : since > 0 ? since : 0;
  return {
    entries: voci,
    lastId: ultimaId,
    total: stato.totali,
    dropped: stato.scartate,
    redactions: stato.redazioni,
    capacity: config.logs.bufferMax
  };
}

function snapshot() {
  return {
    installed: stato.installed,
    size: buffer.length,
    total: stato.totali,
    dropped: stato.scartate,
    redactions: stato.redazioni,
    capacity: config.logs.bufferMax
  };
}

function reset() {
  buffer.length = 0;
  stato.totali = 0;
  stato.scartate = 0;
  stato.redazioni = 0;
  stato.prossimaId = 1;
}

function ripristinaConsole() {
  for (const livello of LIVELLI) {
    if (originali[livello]) console[livello] = originali[livello];
  }
  stato.installed = false;
}

module.exports = {
  install,
  leggi,
  snapshot,
  reset,
  ripristinaConsole,
  redigi,
  registra
};
