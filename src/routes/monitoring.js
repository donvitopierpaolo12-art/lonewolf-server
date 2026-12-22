const express = require('express');
const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const ai = require('../ai');
const tools = require('../tools');
const orchestrator = require('../agents/orchestrator');
const alerts = require('../monitoring/alerts');
const prometheus = require('../monitoring/prometheus');

const { requireRole } = require('../auth/auth');

const router = express.Router();

router.get('/', requireRole('viewer'), (req, res) => {
  const agentsSnap = agents.snapshot();
  const aiSnap = ai.snapshot();
  res.json({
    success: true,
    server: {
      uptime: metrics.current().uptime,
      requests: metrics.current().requests,
      system: metrics.current().system,
      process: metrics.current().process,
      sseClients: metrics.current().sseClients
    },
    security: { counters: security.snapshot().counters },
    agents: {
      core: agentsSnap.core ? { status: agentsSnap.core.status, errors: agentsSnap.core.errors } : null,
      guard: agentsSnap.guard ? { status: agentsSnap.guard.status, threatLevel: agentsSnap.guard.threatLevel } : null,
      orchestrator: { stats: orchestrator.snapshot().stats },
      governance: agentsSnap.governance
        ? {
            total: agentsSnap.governance.total,
            enabled: agentsSnap.governance.enabled,
            revoked: agentsSnap.governance.revoked,
            byStatus: agentsSnap.governance.byStatus
          }
        : null,
      taskPlanner: agentsSnap.taskPlanner,
      crossReview: agentsSnap.crossReview
        ? {
            totalReviews: agentsSnap.crossReview.totalReviews,
            byClassification: agentsSnap.crossReview.byClassification,
            openConflicts: agentsSnap.crossReview.openConflicts
          }
        : null
    },
    ai: { mode: aiSnap.engine.mode, providers: aiSnap.engine.providers.chain, totals: aiSnap.engine.providers.totals },
    tools: { executed: tools.runner.snapshot().runner.executed, failed: tools.runner.snapshot().runner.failed },
    alerts: alerts.snapshot()
  });
});

router.get('/prometheus', requireRole('viewer'), (req, res) => {
  res.type('text/plain; version=0.0.4; charset=utf-8');
  res.send(prometheus.render());
});

router.get('/alerts', requireRole('viewer'), (req, res) => {
  res.json({ success: true, ...alerts.snapshot() });
});

module.exports = router;
