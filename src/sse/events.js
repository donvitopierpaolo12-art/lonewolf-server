const eventBus = require('../events/eventBus');
const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const sseClients = require('./clients');
const { createClientWriter } = require('./writer');

function buildSnapshot() {
  return {
    metrics: metrics.current(),
    security: security.snapshot(),
    agents: agents.snapshot(),
    sseClients: sseClients.count()
  };
}

function handler(req, res) {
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

  heartbeat = setInterval(() => {
    if (closed) return;
    writer.writeHeartbeat();
  }, 15000);

  function cleanup() {
    if (closed) return;
    closed = true;
    writer.close();
    if (heartbeat) clearInterval(heartbeat);
    if (unsubscribe) unsubscribe();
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
