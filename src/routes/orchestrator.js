const express = require('express');
const orchestrator = require('../agents/orchestrator');
const taskPlanner = require('../agents/taskPlanner');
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

// TASK PLANNER (Fase 15.2): creazione e consultazione dei piani. La creazione
// valida il piano (duplicati, dipendenze sconosciute, cicli) prima di
// restituirlo; un piano non valido e rifiutato con motivazione.
router.post('/plan', requireRole('operator'), (req, res) => {
  const description = typeof (req.body || {}).description === 'string' ? req.body.description.trim() : '';
  if (!description) {
    return res.status(400).json({ success: false, error: 'campo "description" obbligatorio' });
  }
  const verdict = taskPlanner.createPlan(description);
  if (!verdict.ok) return res.status(400).json({ success: false, error: verdict.reason });
  res.json({ success: true, planId: verdict.plan.planId, plan: verdict.plan });
});

router.get('/plans/:planId', requireRole('viewer'), (req, res) => {
  const plan = taskPlanner.getPlan(req.params.planId);
  if (!plan) return res.status(404).json({ success: false, error: 'piano inesistente' });
  res.json({ success: true, plan, readyTasks: taskPlanner.readyTasks(plan.planId).map((t) => t.id) });
});

module.exports = router;
