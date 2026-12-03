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
  // Fase 18.2: dichiarato PRIMA di send() per evitare TDZ in cleanup() quando
  // un client lento viene scartato durante lo snapshot iniziale (prima che la
  // riga setInterval sia stata eseguita).
  let heartbeat = null;
  // Fase 18.2: stato di backpressure per client. 'sse_backpressure' viene
  // pubblicato SOLO sulla transizione normale->congestionato (una notifica
  // per episodio) e in modo ASINCRONO: un evento pubblicato sincronamente
  // raggiungerebbe il listener dello stesso client congestionato, il cui
  // write() restituirebbe di nuovo false ripubblicando l'evento all'infinito
  // (ricorsione sincrona della stessa classe del ciclo 'sse_slow_client').
  let inBackpressure = false;

  // POLITICA BACKPRESSURE (Fase 18.1, limite EFFETTIVO in byte Fase 18.2),
  // documentata e verificabile:
  //   - il limite considera la dimensione REALE del messaggio codificato in
  //     BYTE (Buffer.byteLength, non caratteri) SOMMATA al buffer gia'
  //     presente: buffer corrente + nuovo evento > MAX_BUFFER_BYTES -> drop;
  //   - evento SINGOLO troppo grande per il cap residuo: non viene scritto e
  //     il client viene disconnesso (non puo' riceverlo in sicurezza);
  //   - res.write() che restituisce false: backpressure segnalata dallo
  //     stream; nessuna coda e nessun'azione immediata, il controllo
  //     writableLength del messaggio successivo decide il drop;
  //   - 'drain': reset del flag di backpressure (fine episodio di congestione);
  //   - buffer saturo: client disconnesso con procedura pulita e auditabile
  //     (evento 'sse_slow_client' pubblicato ASINCRONO DOPO il cleanup,
  //     Fase 18.2: il client colpevole e' gia' disiscritto e la pubblicazione
  //     non e' sincrona -> NESSUNA ricorsione bus/client);
  //   - errore di scrittura/eccezione: cleanup completo (listener, timer,
  //     client) come per la disconnessione;
  //   - disconnessione: 'close'/'error' su req e res -> cleanup.
  const send = (event) => {
    if (closed) return;
    try {
      const payload = `id: ${event.seq}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
      const byteLunghezza = Buffer.byteLength(payload);
      if (res.writableLength + byteLunghezza > sseClients.MAX_BUFFER_BYTES) {
        cleanup();
        // Pubblicazione asincrona DOPO il cleanup: il listener di questo
        // client e' gia' stato rimosso e la catena di pubblicazioni sincrone
        // e' interrotta (Fase 18.2: niente ricorsione sse_slow_client).
        setImmediate(() => {
          eventBus.publish('sse_slow_client', { bufferedBytes: res.writableLength, droppedBytes: byteLunghezza });
        });
        return;
      }
      const consegnato = res.write(payload);
      if (!consegnato && !inBackpressure) {
        // Backpressure: transizione di stato (una sola notifica per episodio),
        // pubblicazione ASINCRONA per escludere ricorsioni bus/client. Il flag
        // si azzera su 'drain'. Nessuna coda, nessuna espulsione immediata:
        // la politica drop-on-overflow valuta writableLength al prossimo
        // messaggio e decide l'eventuale disconnessione.
        inBackpressure = true;
        setImmediate(() => {
          if (!closed) eventBus.publish('sse_backpressure', { bufferedBytes: res.writableLength });
        });
      }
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
  // Fase 18.2: se lo snapshot iniziale ha saturato il buffer, cleanup() e'
  // gia' stato eseguito: il client scartato NON deve essere aggiunto al set.
  if (closed) return;

  const connectedAt = sseClients.add(res);
  eventBus.publish('sse_connect', { sseClients: connectedAt });

  heartbeat = setInterval(() => {
    if (closed) return;
    try {
      if (res.writableLength > sseClients.MAX_BUFFER_BYTES) {
        cleanup();
        setImmediate(() => {
          eventBus.publish('sse_slow_client', { bufferedBytes: res.writableLength });
        });
        return;
      }
      res.write(': ping\n\n');
    } catch (err) {
      cleanup();
    }
  }, 15000);

  // Fine dell'episodio di congestione: il buffer si e' svuotato, il prossimo
  // write() false riapre (una sola volta) la notifica di backpressure.
  res.on('drain', () => {
    inBackpressure = false;
  });

  function cleanup() {
    if (closed) return;
    closed = true;
    if (heartbeat) clearInterval(heartbeat);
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
