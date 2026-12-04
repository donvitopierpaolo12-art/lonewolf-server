const app = require('./src/app');
const config = require('./src/config');
const metrics = require('./src/metrics/metrics');
const security = require('./src/security/security');
const auth = require('./src/auth/auth');
const agents = require('./src/agents');
const persist = require('./src/persist/stateStore');
const sseClients = require('./src/sse/clients');
const ai = require('./src/ai');
const tools = require('./src/tools');
const orchestrator = require('./src/agents/orchestrator');
const monitoring = require('./src/monitoring/alerts');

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

const persisted = persist.load();
if (persisted.data) {
  security.restore(persisted.data.security);
  metrics.restore(persisted.data.metrics);
  agents.restore(persisted.data, persisted.verdict);
  ai.restoreMemory(persisted.data.aiMemory);
  tools.restore(persisted.data);
  orchestrator.restore(persisted.data.orchestrator);
  monitoring.restore(persisted.data.alerts);
  if (persisted.data.auth) auth.restore(persisted.data.auth);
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
