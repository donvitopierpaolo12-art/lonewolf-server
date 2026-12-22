const express = require('express');
const orchestrator = require('../agents/orchestrator');
const taskPlanner = require('../agents/taskPlanner');
const planRunner = require('../agents/planRunner');
const { requireRole } = require('../auth/auth');
const security = require('../security/security');

const router = express.Router();

router.get('/status', requireRole('viewer'), (req, res) => {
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

// ESECUZIONE DI UN PIANO (Fase 15.2): collega il piano all'orchestrator.
// La richiesta e operator-only; il ciclo di esecuzione applica controllo
// governance, dipendenze, retry con backoff e prevenzione doppia esecuzione.
router.post('/plans/:planId/execute', requireRole('operator'), async (req, res) => {
  const planId = String(req.params.planId || '');
  if (!orchestrator.snapshot().online) {
    return res.status(503).json({ success: false, error: 'orchestratore non attivo' });
  }
  try {
    const result = await planRunner.executePlan(planId);
    if (!result.ok && result.reason === 'piano inesistente') {
      return res.status(404).json({ success: false, error: result.reason });
    }
    if (!result.ok && result.conflict) {
      return res.status(409).json({ success: false, error: result.reason });
    }
    if (!result.ok) return res.status(400).json({ success: false, error: result.reason });
    res.json({ success: true, ...result });
  } catch (err) {
    security.noteSystemEvent('plan_runner_error', err.message);
    res.status(500).json({ success: false, error: 'errore interno del plan runner' });
  }
});

// Cancellazione controllata di un piano in esecuzione (operator).
router.post('/plans/:planId/cancel', requireRole('operator'), (req, res) => {
  const verdict = planRunner.cancelPlan(String(req.params.planId || ''));
  if (!verdict.ok) return res.status(400).json({ success: false, error: verdict.reason });
  security.noteSystemEvent('plan_runner', `piano ${verdict.planId} cancellato da ${req.identity.id}`);
  res.json({ success: true, ...verdict });
});

module.exports = router;
