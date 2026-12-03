const clients = new Set();

// CAP CONNESSIONI SSE (Fase 18): un flood di connessioni (o client lenti che
// non si disconnettono) non deve poter esaurire la memoria del server: ogni
// client trattiene un listener sull'event bus e un buffer di scrittura.
// Oltre il cap la nuova connessione viene rifiutata (fail-closed).
const MAX_CLIENTS = 200;

// BACKPRESSURE (Fase 18.1): limite del buffer di scrittura PER CLIENT. Node
// bufferizza in memoria ogni res.write() verso un socket congestionato: senza
// limite un client lento (o malevole) che non legge puo' far crescere il
// buffer senza tetto. Politica: oltre MAX_BUFFER_BYTES il client lento viene
// DISCONNESSO con procedura pulita e auditabile (evento 'sse_slow_client'),
// niente code illimitate, gli altri client non subiscono ritardi.
const MAX_BUFFER_BYTES = 1024 * 1024; // 1 MB per client

module.exports = {
  MAX_CLIENTS,
  MAX_BUFFER_BYTES,
  canAccept() {
    return clients.size < MAX_CLIENTS;
  },
  add(res) {
    if (clients.size >= MAX_CLIENTS) return -1;
    clients.add(res);
    return clients.size;
  },
  remove(res) {
    clients.delete(res);
    return clients.size;
  },
  count() {
    return clients.size;
  },
  closeAll() {
    const list = [...clients];
    list.forEach((res) => {
      try {
        res.end();
      } catch (err) {
        try {
          res.destroy();
        } catch (destroyErr) {
          // Il client è già irreperibile: nessun'altra azione è possibile.
          console.error('[SSE] chiusura forzata fallita:', destroyErr && destroyErr.message);
        }
      }
    });
    return list.length;
  }
};
