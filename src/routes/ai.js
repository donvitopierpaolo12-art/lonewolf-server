const express = require('express');
const ai = require('../ai');
const { requireRole } = require('../auth/auth');
const security = require('../security/security');

const router = express.Router();

// STATUS PUBBLICO (Fase 18): solo aggregati (modalita', statistiche numeriche,
// provider senza errori grezzi, totale memoria). Nessuna lezione privata,
// nessun identificativo di sessione, nessun dettaglio dei provider.
router.get('/status', (req, res) => {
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
  if (!body.goal && !body.text) {
    return res.status(400).json({ success: false, error: 'campo "goal" obbligatorio' });
  }
  ai.reason({
    goal: body.goal || body.text,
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
