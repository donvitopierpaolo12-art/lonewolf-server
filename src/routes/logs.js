const express = require('express');
const { requireRole } = require('../auth/auth');
const processLog = require('../logs/processLog');

const router = express.Router();

// LOG DI PROCESSO (Fase 3.4): lettura autorizzata del ring buffer
// stdout/stderr gia' redatto. Distinto dagli eventi SSE (/api/events).
// Ruolo minimo viewer: la lettura non richiede privilegi amministrativi ma
// resta dietro autenticazione. GET = richiesta non mutante (esente CSRF).
router.get('/', requireRole('viewer'), (req, res) => {
  const lettura = processLog.leggi({ since: req.query.since, limit: req.query.limit });
  res.json({
    success: true,
    ...lettura,
    note: 'log di processo redatti; gli eventi in tempo reale sono su /api/events'
  });
});

module.exports = router;
