const app = require('./src/app');
const config = require('./src/config');
const metrics = require('./src/metrics/metrics');
const security = require('./src/security/security');
const auth = require('./src/auth/auth');
const agents = require('./src/agents');
const persist = require('./src/persist/stateStore');
const backup = require('./src/persist/backup');
const sseClients = require('./src/sse/clients');
const ai = require('./src/ai');
const tools = require('./src/tools');
const orchestrator = require('./src/agents/orchestrator');
const monitoring = require('./src/monitoring/alerts');

// LOG DI PROCESSO (Fase 3.4): il ring buffer stdout/stderr viene installato
// PRIMA di qualunque output, cosi' anche l'avvio e gli eventuali errori di
// lock restano consultabili via GET /api/logs (con redazione dei segreti).
const processLog = require('./src/logs/processLog');
processLog.install();
const localAgentQueue = require('./src/localAgents/queue');
const localAgentProtocol = require('./src/localAgents/protocol');
const localAgentRegistry = require('./src/localAgents/registry');

// SINGLE-INSTANCE (Fase 20): un solo processo per DATA_DIR. Il lock contiene il
// pid del possessore: dopo un crash senza cleanup il lock stantio viene
// reclamato, quindi i riavvii non restano mai bloccati.
const lockIstanza = persist.acquisisciLockIstanza();
if (!lockIstanza.ok) {
  console.error(`[ERRORE] ${lockIstanza.reason}: LONEWOLF SERVER supporta una sola istanza per DATA_DIR.`);
  process.exit(1);
}
if (lockIstanza.saltato) {
  // Modalita' degradata SEGNALE (Fase 20.1): senza lock non c'e' single-instance
  // garantita; lo stato degradato resta visibile negli eventi di sicurezza.
  console.warn(`[AVVISO] lock istanza saltato: ${lockIstanza.saltato}`);
  security.noteSystemEvent('lock_istanza_saltato', lockIstanza.saltato);
}

// RIPRISTINO PIANIFICATO (Fase 3.3): se esiste un marker di ripristino
// (staging di un backup autorizzato) viene verificato e applicato PRIMA del
// load normale, con overlay di sicurezza: le revoche di chiavi sono UNIONE
// tra stato corrente e stato ripristinato (un restore non puo' riattivare
// credenziali revocate) e un kill switch attivo non viene disattivato
// (neanche le sue revoche di permessi/agenti sono cancellate: unione).
const ripristino = backup.applicaRipristinoSePianificato();

const persisted = persist.load();
if (ripristino && ripristino.finding) {
  persisted.findings.push(ripristino.finding);
}
if (ripristino && ripristino.applied && persisted.data) {
  const overlay = ripristino.overlay;
  if (persisted.data.auth && Array.isArray(persisted.data.auth.revoked)) {
    const revocheUnion = [...new Set([...(overlay.oldRevoked || []), ...persisted.data.auth.revoked])];
    const aggiunte = revocheUnion.length - persisted.data.auth.revoked.length;
    persisted.data.auth.revoked = revocheUnion;
    if (aggiunte > 0) {
      persisted.findings.push({
        type: 'persist_incomplete',
        detail: `overlay sicurezza ripristino: ${aggiunte} revoche di chiavi preservate dallo stato precedente (un restore non riattiva credenziali revocate)`
      });
    }
  }
  if (overlay.oldKillSwitch) {
    if (!persisted.data.killSwitch || persisted.data.killSwitch.active !== true) {
      persisted.data.killSwitch = overlay.oldKillSwitch;
      persisted.findings.push({
        type: 'persist_incomplete',
        detail: 'overlay sicurezza ripristino: kill switch attivo PRESERVATO dallo stato precedente'
      });
    } else {
      // Unione delle revoche di permessi/agenti del kill switch (mai meno
      // restrittivi dello stato precedente).
      persisted.data.killSwitch.revokedPermissions = [
        ...new Set([
          ...(overlay.oldKillSwitch.revokedPermissions || []),
          ...(persisted.data.killSwitch.revokedPermissions || [])
        ])
      ];
      persisted.data.killSwitch.revokedAgents = [
        ...new Set([...(overlay.oldKillSwitch.revokedAgents || []), ...(persisted.data.killSwitch.revokedAgents || [])])
      ];
    }
  }
  persisted.findings.push({
    type: 'persist_incomplete',
    detail: `ripristino del backup ${ripristino.id} applicato al riavvio (verifica integrita' superata)`
  });
}
if (persisted.data) {
  security.restore(persisted.data.security);
  metrics.restore(persisted.data.metrics);
  agents.restore(persisted.data, persisted.verdict);
  ai.restoreMemory(persisted.data.aiMemory);
  tools.restore(persisted.data);
  orchestrator.restore(persisted.data.orchestrator);
  monitoring.restore(persisted.data.alerts);
  if (persisted.data.auth) auth.restore(persisted.data.auth);
  // REGISTRO AGENTI (Fase 3.7.1): senza questo restore un riavvio avrebbe
  // perso ogni pairing approvato, rendendo inutilizzabili coda e protocollo.
  localAgentRegistry.restore(persisted.data.localAgents);
  // CODA AGENTI LOCALI (Fase 3.7.1): ripristino rigoroso con scadenze
  // originali (il riavvio non rinnova i TTL) e stati terminali conservati.
  localAgentQueue.restore(persisted.data.localAgentQueue);
  // ANTI-REPLAY (Fase 3.7.2): i nonce visti sopravvivono al riavvio.
  localAgentProtocol.restore(persisted.data.agentNonces);
}
if (ripristino && ripristino.applied) {
  // OVERLAY DI SICUREZZA DEL RIPRISTINO SUGLI AGENTI LOCALI (Fase 3.7.4):
  // (a) un agente revocato PRIMA del backup resta revocato anche dopo il
  // ripristino di uno stato piu' vecchio che lo mostrava abilitato;
  // (b) la coda comandi proveniente dal backup e' ANNULLATA (non terminale):
  // un backup non puo' rimettere in moto operazioni di una generazione
  // precedente.
  const overlayAgente = localAgentRegistry.riapplicaRevocate(ripristino.overlay.oldAgentiRevocati || []).riapplicate;
  if (overlayAgente > 0) {
    persisted.findings.push({
      type: 'persist_incomplete',
      detail: `overlay sicurezza ripristino: ${overlayAgente} agenti locali con revoca PRESERVATA dallo stato precedente`
    });
  }
  if (ripristino.overlay.oldAgenteKillSwitch === true && !localAgentRegistry.isKillSwitchAttivo()) {
    // Il kill switch agenti era ATTIVO nello stato sostituito dal backup: un
    // backup piu' vecchio non puo' spegnerlo (mai meno restrittivi).
    localAgentRegistry.ripristinaKillSwitch(true);
    persisted.findings.push({
      type: 'persist_incomplete',
      detail: 'overlay sicurezza ripristino: kill switch AGENTI attivo PRESERVATO dallo stato precedente'
    });
  }
  const annullati = localAgentQueue.annullaPerRipristino(`backup ${ripristino.id}`);
  if (annullati > 0) {
    persisted.findings.push({
      type: 'persist_incomplete',
      detail: `overlay sicurezza ripristino: ${annullati} comandi agente non terminali ANNULLATI (provengono dal backup, non vengono rieseguiti)`
    });
  }
}
persisted.findings.forEach((finding) => security.noteSystemEvent(finding.type, finding.detail));

tools.start();
agents.start();
agents.startPublisher();
orchestrator.start();
monitoring.start();
metrics.start();
security.startCleanup();
tools.confirmations.startCleanup();
persist.start();

const server = app.listen(config.port, config.host, () => {
  console.log('========================================');
  console.log('  LONEWOLF SERVER');
  console.log('  Stato     : ONLINE');
  console.log(`  URL       : http://localhost:${config.port}`);
  console.log(`  Avviato   : ${new Date().toLocaleString('it-IT')}`);
  console.log(`  Stato salvato: ${persisted.data ? `ripristinato (${persisted.verdict})` : 'nessuno: avvio pulito'}`);
  console.log(`  AI Core   : ${ai.snapshot().engine.mode}`);
  console.log('========================================');
});

let shuttingDown = false;
let lockRilasciato = false;

// IL LOCK VIENE RILASCIATO SOLO ALLA FINE (Fase 20.1): finché il processo sta
// chiudendo servizi, scrivendo lo stato finale o drenando le connessioni, un
// eventuale secondo processo NON puo' acquisire il lock e partire. Il rilascio
// avviene in un unico punto, subito prima di exit, protetto da un flag
// idempotente (chiamate multiple a shutdown / timeout di sicurezza non
// causano doppio rilascio); se il rilascio stesso fallisce, l'errore viene
// registrato MA il lock stantio verra' comunque reclamato dal prossimo avvio
// (il pid del possessore non sara' piu' vivo).
function rilasciaLockEdEsci(exitCode, messaggio) {
  if (!lockRilasciato) {
    lockRilasciato = true;
    try {
      persist.rilasciaLockIstanza();
    } catch (err) {
      console.error(`[ARRESTO] rilascio lock istanza: ${err.message}`);
    }
  }
  if (messaggio) console.log(messaggio);
  process.exit(exitCode);
}

function shutdown(signal, options = {}) {
  const exitCode = options.exitCode || 0;
  if (shuttingDown) {
    // Secondo segnale: uscita forzata; il lock viene rilasciato in questo
    // punto perche' il processo sta per cessare OGNI attivita' (il flag
    // idempotente evita doppio rilascio se il primo percorso lo avesse gia'
    // fatto).
    rilasciaLockEdEsci(exitCode);
    return;
  }
  shuttingDown = true;
  console.log(`\n[${signal}]${options.reason ? ` (${options.reason})` : ''} Chiusura del server in corso...`);
  try {
    orchestrator.stop();
  } catch (err) {
    console.error(`[ARRESTO] orchestratore: ${err.message}`);
  }
  try {
    monitoring.stop();
  } catch (err) {
    console.error(`[ARRESTO] alert engine: ${err.message}`);
  }
  try {
    agents.stop();
  } catch (err) {
    console.error(`[ARRESTO] agenti: ${err.message}`);
  }
  try {
    agents.stopPublisher();
  } catch (err) {
    console.error(`[ARRESTO] publisher: ${err.message}`);
  }
  try {
    metrics.stop();
  } catch (err) {
    console.error(`[ARRESTO] metriche: ${err.message}`);
  }
  try {
    sseClients.closeAll();
  } catch (err) {
    console.error(`[ARRESTO] SSE: ${err.message}`);
  }
  try {
    persist.saveNow();
  } catch (err) {
    console.error(`[ARRESTO] persistenza: ${err.message}`);
  }
  try {
    persist.stop();
  } catch (err) {
    console.error(`[ARRESTO] timer persistenza: ${err.message}`);
  }
  server.close(() => {
    rilasciaLockEdEsci(exitCode, 'Server chiuso correttamente.');
  });
  setTimeout(
    () => rilasciaLockEdEsci(exitCode, `Timeout di arresto (${config.persist.shutdownTimeoutMs}ms): uscita forzata.`),
    config.persist.shutdownTimeoutMs
  ).unref();
}

server.on('error', (err) => {
  if (err && err.code === 'EADDRINUSE') {
    console.error(`[ERRORE] Porta ${config.port} già in uso: impossibile avviare il server.`);
    try {
      persist.rilasciaLockIstanza();
    } catch (_) {
      // rilascio best-effort prima dell'exit per porta occupata
    }
    process.exit(1);
  }
  console.error(`[ERRORE] Server HTTP: ${err && err.message ? err.message : err}`);
  process.exit(2);
});

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

// SHUTDOWN CONTROLLATO VIA STDIN (Fase 3.6, opt-in con AGENT_STDIN=1).
// Motivazione Windows: SIGINT non e' consegnabile in modo affidabile a un
// processo figlio con pipe su Windows; il canale stdin e' invece nativo e
// robusto su entrambe le piattaforme. L'agente locale (Fase 5) che possiede
// il processo scrive una riga sullo stdin.
//
// Sicurezza:
// - il canale NON e' raggiungibile via HTTP: nessuna richiesta di rete puo'
//   provocare lo shutdown (stdin richiede accesso locale al processo);
// - attivo SOLO con AGENT_STDIN=1 esplicito a runtime (default: disattivo);
// - una sola riga valida: 'LONEWOLF_SHUTDOWN'; qualunque altra riga e'
//   ignorata (nessuna esecuzione arbitraria di comandi da stdin);
// - l'idempotenza e' garantita dal flag shuttingDown: una seconda riga
//   durante l'arresto percorre il ramo di uscita forzata gia' previsto per
//   il secondo segnale, senza doppio rilascio del lock;
// - la chiusura della pipe (padre/agent morto) NON arresta il server:
//   un arresto implicito sarebbe un vettore di denial of service locale;
//   l'agente usa esplicitamente LONEWOLF_SHUTDOWN quando appropriato.
if (process.env.AGENT_STDIN === '1') {
  const readline = require('readline');
  const rlStdin = readline.createInterface({ input: process.stdin, terminal: false });
  let stdinChiuso = false;
  rlStdin.on('line', (riga) => {
    if (stdinChiuso || shuttingDown) return;
    const comando = String(riga).trim();
    if (comando === 'LONEWOLF_SHUTDOWN') {
      security.noteSystemEvent('shutdown_stdin', 'arresto controllato richiesto via stdin');
      shutdown('stdin', { reason: 'richiesta di arresto via stdin (agente locale)' });
    } else if (comando.length > 0) {
      console.warn('[STDIN] riga non riconosciuta ignorata (comandi accettati: LONEWOLF_SHUTDOWN)');
    }
  });
  rlStdin.on('close', () => {
    stdinChiuso = true;
    console.warn(
      "[STDIN] pipe di stdin chiusa: il server resta attivo (l'arresto richiede LONEWOLF_SHUTDOWN esplicito)"
    );
  });
}
process.on('uncaughtException', (err) => {
  console.error(`[FATALE] uncaughtException: ${err && err.message ? err.message : err}`);
  shutdown('uncaughtException', { exitCode: 1, reason: 'eccezione non gestita' });
});
process.on('unhandledRejection', (reason) => {
  const message = reason instanceof Error ? reason.message : String(reason);
  console.error(`[FATALE] unhandledRejection: ${message}`);
  shutdown('unhandledRejection', { exitCode: 1, reason: 'rifiuto non gestito' });
});

module.exports = server;
