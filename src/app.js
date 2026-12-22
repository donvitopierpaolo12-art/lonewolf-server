const path = require('path');
const express = require('express');
const helmet = require('helmet');
const apiRouter = require('./routes/api');
const security = require('./security/security');
const tracker = require('./middleware/requestTracker');
const cors = require('./middleware/cors');
const { notFoundHandler, errorHandler } = require('./middleware/errors');
const aiRouter = require('./routes/ai');
const toolsRouter = require('./routes/tools');
const orchestratorRouter = require('./routes/orchestrator');
const monitoringRouter = require('./routes/monitoring');
const authRouter = require('./routes/auth');
const backupRouter = require('./routes/backup');
const logsRouter = require('./routes/logs');
const agentLinkRouter = require('./routes/agentLink');
const csrf = require('./auth/csrf');
const format = require('./middleware/format');
const config = require('./config');

const app = express();

if (config.security.trustProxy) {
  // Dietro reverse proxy: fa derivare req.ip da X-Forwarded-For solo da hop fidati
  app.set('trust proxy', config.security.trustProxy === 'loopback' ? 'loopback' : config.security.trustProxy);
}

app.disable('x-powered-by');
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        styleSrc: ["'self'"],
        scriptSrc: ["'self'"],
        connectSrc: ["'self'"],
        imgSrc: ["'self'", 'data:']
      }
    }
  })
);

// Limite payload configurabile via MAX_PAYLOAD_BYTES (Fase 17): prima la
// variabile era validata ma IGNORATA (limit cablato a '100kb').
// Il hook verify conserva il corpo raw: le firme Ed25519 degli agenti locali
// (Fase 3.5) coprono il body esatto e non la sua ri-serializzazione.
app.use(
  express.json({
    limit: config.security.maxPayloadBytes,
    verify: (req, res, buf) => {
      req.rawBodyChunks = [buf];
    }
  })
);

// LAYER XML (Security Foundation): corpo grezzo per content-type XML con lo
// stesso limite del JSON, poi parse sicuro (no DTD, no entita' esterne, limiti
// profondita'/elementi). Output XML solo su Accept esplicito. Gli stessi
// controlli di sicurezza (auth, RBAC, CSRF, rate limiting, audit) si applicano
// a entrambi i formati: nessun percorso parallelo.
app.use(
  express.text({
    type: ['application/xml', 'text/xml'],
    limit: config.security.maxPayloadBytes,
    verify: (req, res, buf) => {
      req.rawBodyChunks = [buf];
    }
  })
);
app.use(format.xmlResponseNegotiator);
app.use(format.xmlBodyParser);

app.use(cors.middleware);
app.use(security.guard);
app.use(tracker.middleware);
// PROTEZIONE CSRF (Fase 3.2): policy Origin/Referer su tutte le richieste
// mutanti + token CSRF obbligatorio per quelle autenticate a cookie (le
// richieste via header x-lonewolf-* validi sono esenti: un header presente ma
// non valido e' rifiutato; un sito cross-site non puo' forgiare header
// personalizzati senza preflight CORS approvato).
app.use(csrf.middleware);

// LONEWOLF WEBSITE (Ecosystem v1.0): sito statico same-origin servito dalla
// stessa app Express, senza CORS e senza un secondo processo. La dashboard
// resta su "/" e i suoi asset su "/css" e "/js" (test di integrazione): il
// sito vive interamente sotto "/website".
app.use('/website', express.static(path.join(__dirname, '..', 'frontend')));

app.use(express.static(path.join(__dirname, '..', 'public')));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.use('/api', apiRouter);
app.use('/api/ai', aiRouter);
app.use('/api/tools', toolsRouter);
app.use('/api/orchestrator', orchestratorRouter);
app.use('/api/monitoring', monitoringRouter);
app.use('/api/auth', authRouter);
app.use('/api/backups', backupRouter);
app.use('/api/logs', logsRouter);
app.use('/api/agent-link', agentLinkRouter);

app.use(notFoundHandler);
app.use(errorHandler);

module.exports = app;
