const eventBus = require('../events/eventBus');
const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const sseClients = require('./clients');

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
  res.write('retry: 3000\n\n');

  let lastSeq = 0;
  let closed = false;

  // POLITICA BACKPRESSURE (Fase 18.1), documentata e verificabile:
  //   - client congestionato: si scrive ancora finche' writableLength resta
  //     sotto MAX_BUFFER_BYTES (nessun blocco del bus per gli altri client);
  //   - buffer oltre MAX_BUFFER_BYTES: il client lento viene DISCONNESSO con
  //     procedura pulita (cleanup) e auditabile (evento 'sse_slow_client');
  //     niente code illimitate in memoria;
  //   - 'drain': nessuna azione necessaria, la politica e' drop-on-overflow e
  //     ogni write successiva ricontrolla writableLength;
  //   - evento non consegnabile/errore di scrittura: eccezione -> cleanup
  //     (rimozione listener, timer, client) come per la disconnessione;
  //   - disconnessione: 'close'/'error' su req e res -> cleanup (giu' presente).
  const send = (event) => {
    if (closed) return;
    try {
      if (res.writableLength > sseClients.MAX_BUFFER_BYTES) {
        eventBus.publish('sse_slow_client', { bufferedBytes: res.writableLength });
        cleanup();
        return;
      }
      res.write(`id: ${event.seq}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`);
    } catch (err) {
      cleanup();
    }
  };

  const unsubscribe = eventBus.subscribe((event) => {
    if (event.seq <= lastSeq) return;
    lastSeq = event.seq;
    send(event);
  });

  const snapshotEvent = {
    seq: eventBus.seq,
    boot: eventBus.bootId,
    type: 'snapshot',
    ts: new Date().toISOString(),
    data: buildSnapshot()
  };
  lastSeq = snapshotEvent.seq;
  send(snapshotEvent);

  const connectedAt = sseClients.add(res);
  eventBus.publish('sse_connect', { sseClients: connectedAt });

  const heartbeat = setInterval(() => {
    if (closed) return;
    try {
      if (res.writableLength > sseClients.MAX_BUFFER_BYTES) {
        eventBus.publish('sse_slow_client', { bufferedBytes: res.writableLength });
        cleanup();
        return;
      }
      res.write(': ping\n\n');
    } catch (err) {
      cleanup();
    }
  }, 15000);

  function cleanup() {
    if (closed) return;
    closed = true;
    clearInterval(heartbeat);
    unsubscribe();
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
