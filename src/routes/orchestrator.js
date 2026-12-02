const express = require('express');
const orchestrator = require('../agents/orchestrator');
const { requireRole } = require('../auth/auth');
const security = require('../security/security');

const router = express.Router();

router.get('/status', (req, res) => {
  res.json({ success: true, ...orchestrator.snapshot() });
});

router.post('/task', requireRole('operator'), (req, res) => {
  const description = typeof (req.body || {}).description === 'string' ? req.body.description.trim() : '';
  if (!description) {
    return res.status(400).json({ success: false, error: 'campo "description" obbligatorio' });
  }
  if (!orchestrator.snapshot().online) {
    return res.status(503).json({ success: false, error: 'orchestratore non attivo' });
  }
  orchestrator
    .run(description)
    .then((result) => res.json({ success: result.ok, ...result }))
    .catch((err) => {
      security.noteSystemEvent('orchestrator_error', err.message);
      res.status(500).json({ success: false, error: 'errore interno dell\u2019orchestratore' });
    });
});

module.exports = router;
