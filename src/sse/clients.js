const clients = new Set();

// CAP CONNESSIONI SSE (Fase 18): un flood di connessioni (o client lenti che
// non si disconnettono) non deve poter esaurire la memoria del server: ogni
// client trattiene un listener sull'event bus e un buffer di scrittura.
// Oltre il cap la nuova connessione viene rifiutata (fail-closed).
const MAX_CLIENTS = 200;

module.exports = {
  MAX_CLIENTS,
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
