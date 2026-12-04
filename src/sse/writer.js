const sseClients = require('./clients');

// ============================================================
// WRITER SSE CENTRALIZZATO (Fase 18.3-B)
// OGNI scrittura su un client SSE (retry, snapshot iniziale, eventi del bus,
// heartbeat, messaggi di sistema) passa da questo writer: nessun percorso
// puo' aggirare il controllo del limite. Il limite e' calcolato SEMPRE come
// writableLength + dimensione REALE UTF-8 del frame (Buffer.byteLength, non
// caratteri): lo stesso criterio per eventi normali, heartbeat, retry e
// snapshot, cosi' nessun tipo di frame puo' saturare il buffer senza essere
// valutato (difetto 18.3: l'heartbeat controllava solo il buffer corrente).
//
// Politica (continua la Fase 18.1/18.2, qui unificata):
//   - frame oltre il cap residuo: NON scritto, client scartato (onOverflow);
//   - write() === false: backpressure, UNA notifica per episodio (onBackpressure,
//     pubblicazione asincrona a carico del chiamante: niente ricorsione bus);
//   - 'drain': fine episodio, il flag si azzera e il listener viene rimosso
//     alla chiusura (nessun listener duplicato, nessun timer qui dentro);
//   - eccezione di scrittura: client chiuso (onWriteError) — il cleanup
//     completo (listener bus, timer, set client) resta di competenza del
//     chiamante, che possiede il ciclo di vita della connessione;
//   - close() idempotente: dopo la chiusura ogni scrittura e' rifiutata e il
//     listener 'drain' e' rimosso.
// ============================================================

function frameEvento(event) {
  return `id: ${event.seq}\nevent: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
}

function createClientWriter(res, opts = {}) {
  const maxBufferBytes = opts.maxBufferBytes || sseClients.MAX_BUFFER_BYTES;
  const onOverflow = opts.onOverflow || (() => {});
  const onBackpressure = opts.onBackpressure || (() => {});
  const onWriteError = opts.onWriteError || (() => {});

  let closed = false;
  let inBackpressure = false;
  let drainAttached = false;

  const drainHandler = () => {
    // Fine dell'episodio di congestione: il prossimo write() false riapre
    // (una sola volta) la notifica di backpressure.
    inBackpressure = false;
  };

  function staccaDrain() {
    if (drainAttached) {
      drainAttached = false;
      try {
        res.removeListener('drain', drainHandler);
      } catch (err) {
        // res gia' irraggiungibile: nessun listener residuo da gestire.
      }
    }
  }

  function close() {
    if (closed) {
      staccaDrain();
      return;
    }
    closed = true;
    staccaDrain();
  }

  function writeRaw(payload) {
    if (closed) return { ok: false, reason: 'closed', bytes: 0 };
    try {
      const bytes = Buffer.byteLength(payload);
      if (res.writableLength + bytes > maxBufferBytes) {
        // Il client non puo' ricevere in sicurezza nemmeno questo frame:
        // nessuna scrittura ulteriore e' ammessa, la disconnessione pulita e
        // auditabile e' del chiamante (via onOverflow).
        close();
        onOverflow({ bufferedBytes: res.writableLength, droppedBytes: bytes });
        return { ok: false, reason: 'overflow', bytes };
      }
      const delivered = res.write(payload);
      if (!delivered && !inBackpressure) {
        inBackpressure = true;
        if (!drainAttached) {
          drainAttached = true;
          res.on('drain', drainHandler);
        }
        onBackpressure({ bufferedBytes: res.writableLength + bytes });
      }
      return { ok: true, bytes, delivered };
    } catch (err) {
      close();
      onWriteError(err);
      return { ok: false, reason: 'error', bytes: 0 };
    }
  }

  return {
    // Eventi normali, snapshot iniziale e messaggi di sistema: tutti passano
    // da writeEvent con lo stesso frame e lo stesso controllo del limite.
    writeEvent(event) {
      return writeRaw(frameEvento(event));
    },
    writeRetry(ms) {
      const value = Number(ms);
      const valido = Number.isFinite(value) && value >= 0 ? Math.floor(value) : 3000;
      return writeRaw(`retry: ${valido}\n\n`);
    },
    writeHeartbeat() {
      return writeRaw(': ping\n\n');
    },
    writeSystemMessage(type, data, seq) {
      return writeRaw(
        frameEvento({
          seq: Number.isFinite(seq) ? seq : 0,
          type: typeof type === 'string' && type ? type : 'system',
          data: data && typeof data === 'object' ? data : {}
        })
      );
    },
    close,
    get closed() {
      return closed;
    },
    get backpressure() {
      return inBackpressure;
    }
  };
}

module.exports = { createClientWriter, frameEvento };
