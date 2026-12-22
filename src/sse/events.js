const eventBus = require('../events/eventBus');
const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const sseClients = require('./clients');
const { createClientWriter } = require('./writer');
const webSessions = require('../auth/session');
const webAuth = require('../auth/auth');
const sessionRegistry = require('./sessionRegistry');

// FASE 4.7 (SSE-1): notifica immediata di revoca. UN SOLO listener a livello
// di modulo: ogni revoca chiude gli stream della sessione interessata (e solo
// quelli). La chiusura passa dal cleanup idempotente del client, che rimuove
// il registro, il listener bus, il timer e la voce dal set dei client.
// FASE 4.8: la chiave del registro e' l'idHash COMPLETO della sessione
// (nessuna collisione da prefisso troncato); il listener non espone idHash.
webSessions.onRevocation((idHash) => {
  const closedCount = sessionRegistry.closeForSession(idHash);
  if (closedCount > 0) {
    eventBus.publish('sse_session_closed', { streams: closedCount });
  }
});

// FASE 4.8 (F-4.7-02): registro dedicato per gli stream header-auth via API
// key (credenziali revocabili). La revoca della chiave (o la sua scomparsa da
// LONEWOLF_API_KEYS dopo un reload) chiude gli stream aperti con quella
// chiave. Lo stream admin-token NON e' registrato: il token non e' revocabile
// a runtime (costante d'ambiente), limite documentato.
webAuth.onKeyRevocation((keyHash) => {
  const closedCount = sessionRegistry.closeForSession(keyHash);
  if (closedCount > 0) {
    eventBus.publish('sse_key_closed', { streams: closedCount });
  }
});

function buildSnapshot() {
  return {
    metrics: metrics.current(),
    security: security.snapshot(),
    agents: agents.snapshot(),
    sseClients: sseClients.count()
  };
}

function handler(req, res) {
  // FASE 4.9 (F-4.8-05): ADMIN_TOKEN non e' revocabile a runtime (env, letta a
  // boot): uno stream aperto con questa identita' resterebbe valido fino a
  // riavvio, senza chiusura alla revoca. Policy fail-closed: l'apertura SSE
  // richiede una credenziale revocabile (sessione cookie o api key). Il
  // controllo e' sull'identita' prodotta dal middleware, non sugli header
  // grezzi: nessun aggiramento via header alternativi, cookie o parametri URL.
  if (req.identity && req.identity.via === 'admin_token') {
    security.noteSystemEvent('sse_admin_token_rifiutato', 'admin');
    res.writeHead(403, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        success: false,
        error: 'Apertura SSE non consentita con ADMIN_TOKEN: usare sessione web o api key'
      })
    );
    return;
  }
  // Cap connessioni (Fase 18): oltre il limite la connessione viene rifiutata
  // prima di allocare listener e buffer (fail-closed, HTTP 503).
  if (!sseClients.canAccept()) {
    res.writeHead(503, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ success: false, error: "Troppe connessioni SSE attive: riprovare piu' tardi" }));
    return;
  }
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no'
  });

  let closed = false;
  // Fase 18.2/18.3: dichiarati PRIMA di qualunque scrittura per evitare TDZ in
  // cleanup() quando un client lento viene scartato dal writer durante il
  // retry o lo snapshot iniziale (prima che subscription e timer esistano).
  let heartbeat = null;
  let unsubscribe = null;
  // FASE 5.0 (F-5.0-03): dichiarati PRIMA della creazione del writer: cleanup()
  // e' richiamabile dal writer durante writeRetry/snapshot iniziale (overflow),
  // prima che le dichiarazioni originali (post-add) siano valutate (TDZ).
  let sessionEntry = null;
  let registryKey = null;
  let registryCheck = null;

  // Fase 18.3-B: UN SOLO writer per client. Retry, snapshot iniziale, eventi
  // del bus, heartbeat e messaggi di sistema passano tutti da qui: lo stesso
  // controllo writableLength + byte reali del frame vale per ogni scrittura
  // (difetto 18.3: l'heartbeat valutava solo il buffer corrente).
  const writer = createClientWriter(res, {
    onOverflow({ bufferedBytes, droppedBytes }) {
      cleanup();
      // Pubblicazione asincrona DOPO il cleanup: il listener di questo
      // client e' gia' stato rimosso e la catena di pubblicazioni sincrone
      // e' interrotta (Fase 18.2: niente ricorsione sse_slow_client).
      setImmediate(() => {
        eventBus.publish('sse_slow_client', { bufferedBytes, droppedBytes });
      });
    },
    onBackpressure({ bufferedBytes }) {
      // Fase 18.2: UNA sola notifica per episodio, pubblicazione ASINCRONA
      // per escludere ricorsioni bus/client. Il flag si azzera su 'drain'
      // (gestito dal writer). Nessuna coda, nessuna espulsione immediata.
      setImmediate(() => {
        if (!closed) eventBus.publish('sse_backpressure', { bufferedBytes });
      });
    },
    onWriteError() {
      cleanup();
    }
  });

  writer.writeRetry(3000);

  let lastSeq = 0;
  unsubscribe = eventBus.subscribe((event) => {
    if (closed) return;
    if (event.seq <= lastSeq) return;
    lastSeq = event.seq;
    writer.writeEvent(event);
  });

  const snapshotEvent = {
    seq: eventBus.seq,
    boot: eventBus.bootId,
    type: 'snapshot',
    ts: new Date().toISOString(),
    data: buildSnapshot()
  };
  lastSeq = snapshotEvent.seq;
  writer.writeEvent(snapshotEvent);
  // Fase 18.2/18.3: se retry o snapshot iniziale hanno saturato il buffer,
  // cleanup() e' gia' stato eseguito: il client scartato NON deve essere
  // aggiunto al set.
  if (writer.closed || closed) return;

  const connectedAt = sseClients.add(res);
  eventBus.publish('sse_connect', { sseClients: connectedAt });

  // FASE 4.7 (SSE-1): associazione stream <-> credenziale. FASE 4.8: chiave
  // di registro = idHash completo (sessioni cookie) oppure keyHash completo
  // (api key header); admin-token non revocabile a runtime -> non registrato
  // (limite documentato). Le voci sono rimosse dal cleanup (nessun leak).
  if (req.identity && req.identity.via === 'session' && typeof req.identity.idHash === 'string') {
    registryKey = req.identity.idHash;
    registryCheck = () => webSessions.isIdHashAlive(registryKey);
    sessionEntry = { close: () => cleanup() };
    sessionRegistry.register(registryKey, sessionEntry);
  } else if (req.identity && req.identity.via === 'api_key' && typeof req.identity.keyHash === 'string') {
    registryKey = req.identity.keyHash;
    registryCheck = () => webAuth.isKeyAlive(registryKey);
    sessionEntry = { close: () => cleanup() };
    sessionRegistry.register(registryKey, sessionEntry);
  }

  heartbeat = setInterval(() => {
    if (closed) return;
    // FASE 4.7: safety-net periodico. Copre scadenza naturale, idle expiry,
    // evict e qualunque percorso di revoca che non abbia notificato. FASE 4.8:
    // vale anche per le api key header (revoca, ricaricamento env). Se la
    // credenziale non e' piu' valida il client viene chiuso in modo pulito.
    if (registryKey && registryCheck && !registryCheck()) {
      eventBus.publish('sse_session_closed', { reason: 'safety_net' });
      cleanup();
      return;
    }
    writer.writeHeartbeat();
  }, 15000);

  function cleanup() {
    if (closed) return;
    closed = true;
    writer.close();
    if (heartbeat) clearInterval(heartbeat);
    if (unsubscribe) unsubscribe();
    if (registryKey && sessionEntry) {
      sessionRegistry.unregister(registryKey, sessionEntry);
      sessionEntry = null;
    }
    const remaining = sseClients.remove(res);
    eventBus.publish('sse_disconnect', { sseClients: remaining });
    try {
      res.end();
    } catch (err) {
      res.destroy();
    }
  }

  req.on('close', cleanup);
  res.on('close', cleanup);
  req.on('error', cleanup);
  res.on('error', cleanup);
}

module.exports = { handler };
