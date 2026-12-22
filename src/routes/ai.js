const express = require('express');
const config = require('../config');
const ai = require('../ai');
const { requireRole } = require('../auth/auth');
const security = require('../security/security');

const router = express.Router();

// STATUS AI (Fase 18, R1: protetto, ruolo minimo viewer): solo aggregati (modalita', statistiche numeriche,
// provider senza errori grezzi, totale memoria). Nessuna lezione privata,
// nessun identificativo di sessione, nessun dettaglio dei provider.
router.get('/status', requireRole('viewer'), (req, res) => {
  res.json({ success: true, ...ai.publicSnapshot() });
});

// DETTAGLIO AMMINISTRATIVO: include contesto/sessioni, estratti di memoria e
// lastError dei provider. Solo per ruoli con privilegi elevati.
router.get('/status/detail', requireRole('admin'), (req, res) => {
  res.json({ success: true, ...ai.snapshot() });
});

router.get('/memory', requireRole('viewer'), (req, res) => {
  const limit = Math.min(100, Number(req.query.limit) || 20);
  res.json({ success: true, memory: ai.memoryManager.list(limit) });
});

router.post('/memory/clear', requireRole('admin'), (req, res) => {
  ai.memoryManager.clear();
  security.noteSystemEvent('ai_memory_clear', 'memoria AI azzerata da amministratore');
  res.json({ success: true, cleared: true });
});

router.post('/reason', requireRole('operator'), (req, res) => {
  const body = req.body || {};
  const goalProvided = Object.prototype.hasOwnProperty.call(body, 'goal');
  const textProvided = Object.prototype.hasOwnProperty.call(body, 'text');
  if (goalProvided && typeof body.goal !== 'string') {
    return res.status(400).json({ success: false, error: 'campo "goal" deve essere una stringa' });
  }
  if (textProvided && typeof body.text !== 'string') {
    return res.status(400).json({ success: false, error: 'campo "text" deve essere una stringa' });
  }
  const goal = (body.goal || body.text || '').trim();
  if (!goal) {
    return res.status(400).json({ success: false, error: 'campo "goal" obbligatorio' });
  }
  if (goal.length > config.ai.goalMaxChars) {
    return res
      .status(413)
      .json({ success: false, error: `campo "goal" oltre il limite di ${config.ai.goalMaxChars} caratteri` });
  }
  ai.reason({
    goal,
    sessionId: body.sessionId,
    correction: typeof body.correction === 'string' ? body.correction : undefined
  })
    .then((result) => res.json({ success: result.ok, ...result }))
    .catch((err) => {
      security.noteSystemEvent('ai_error', err.message);
      res.status(500).json({ success: false, error: 'errore interno del reasoning engine' });
    });
});

module.exports = router;
