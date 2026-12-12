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
app.use(express.json({ limit: config.security.maxPayloadBytes }));

app.use(cors.middleware);
app.use(security.guard);
app.use(tracker.middleware);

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

app.use(notFoundHandler);
app.use(errorHandler);

module.exports = app;
