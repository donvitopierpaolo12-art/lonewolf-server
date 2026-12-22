const express = require('express');
const crypto = require('crypto');
const config = require('../config');
const agents = require('../agents');
const { requireRole, revokeKey, reloadKeys, createKey, keysSnapshot } = require('../auth/auth');
const metrics = require('../metrics/metrics');
const security = require('../security/security');
const sse = require('../sse/events');
const { isValidIp } = require('../utils/netip');
const { uptime } = require('../utils/runtime');

const router = express.Router();

const startedAtMs = Date.parse(config.startedAt);

router.get('/status', (req, res) => {
  res.json({
    success: true,
    server: 'LONEWOLF SERVER',
    status: 'online',
    uptime: uptime(startedAtMs),
    timestamp: new Date().toISOString()
  });
});

router.get('/time', (req, res) => {
  const now = new Date();
  res.json({
    success: true,
    iso: now.toISOString(),
    date: now.toLocaleDateString('it-IT'),
    time: now.toLocaleTimeString('it-IT'),
    unix: now.getTime()
  });
});

router.get('/metrics', requireRole('viewer'), (req, res) => {
  res.json({
    success: true,
    ...metrics.sample(),
    security: security.snapshot()
  });
});

router.get('/security', requireRole('viewer'), (req, res) => {
  res.json({
    success: true,
    ...security.snapshot()
  });
});

router.get('/events', requireRole('viewer'), sse.handler);

router.get('/agents', requireRole('viewer'), (req, res) => {
  res.json({
    success: true,
    ...agents.snapshot()
  });
});

// GOVERNANCE (Fase 15.1): registro degli agenti in sola lettura per i viewer;
// attivazione/disattivazione riservata agli admin. Le stesse regole sono
// applicate a livello di servizio: un chiamante non admin e rifiutato anche
// chiamando direttamente il modulo.
router.get('/agents/governance', requireRole('viewer'), (req, res) => {
  res.json({ success: true, ...agents.governance.snapshot() });
});

router.post('/agents/governance/:id/disable', requireRole('admin'), (req, res) => {
  const verdict = agents.governance.setEnabled(req.params.id, false, req.identity);
  if (!verdict.ok) return res.status(400).json({ success: false, error: verdict.reason });
  security.noteSystemEvent('agent_governance', `agente ${verdict.id} disattivato da ${req.identity.id}`);
  res.json({ success: true, ...verdict });
});

router.post('/agents/governance/:id/enable', requireRole('admin'), (req, res) => {
  const verdict = agents.governance.setEnabled(req.params.id, true, req.identity);
  if (!verdict.ok) return res.status(400).json({ success: false, error: verdict.reason });
  security.noteSystemEvent('agent_governance', `agente ${verdict.id} riattivato da ${req.identity.id}`);
  res.json({ success: true, ...verdict });
});

// CROSS-REVIEW (Fase 15.3): revisioni ed esiti consultabili; l'arbitraggio in
// caso di disaccordo e riservato agli admin (anche a livello di servizio).
router.get('/agents/cross-review', requireRole('viewer'), (req, res) => {
  const taskId = typeof req.query.taskId === 'string' ? req.query.taskId : null;
  if (taskId) {
    return res.json({
      success: true,
      taskId,
      verdict: agents.crossReview.verdictFor(taskId),
      reviews: agents.crossReview.reviewsFor(taskId)
    });
  }
  res.json({ success: true, ...agents.crossReview.snapshot() });
});

router.post('/agents/cross-review/arbitrate', requireRole('admin'), (req, res) => {
  const body = req.body || {};
  const verdict = agents.crossReview.arbitrate({
    taskId: typeof body.taskId === 'string' ? body.taskId : '',
    arbiterId: `admin:${req.identity.id}`,
    classification: typeof body.classification === 'string' ? body.classification : '',
    motivation: typeof body.motivation === 'string' ? body.motivation : ''
  });
  if (!verdict.ok) return res.status(400).json({ success: false, error: verdict.reason });
  security.noteSystemEvent('cross_review', `arbitraggio task ${verdict.taskId} da ${req.identity.id}`);
  res.json({ success: true, ...verdict });
});

router.post('/security/unblock', (req, res) => {
  if (!config.adminToken) {
    return res.status(403).json({
      success: false,
      error: 'Endpoint amministratore non abilitato (ADMIN_TOKEN non configurato)'
    });
  }

  // LIMITER DEDICATO (Fase 17.2): l'eccezione adminEscape nel guard bypassa
  // rate limiting generale e controllo dei blocchi IP; senza questo gate la
  // sorgente potrebbe tentare brute force del token senza limiti. Il gate è
  // per IP normalizzato e vale indipendentemente dal token fornito.
  const gate = security.adminAuthGate(req.ip);
  if (gate.blocked) {
    return res.status(429).json({
      success: false,
      error: 'Too Many Requests',
      retryAfterMs: gate.retryAfterMs
    });
  }

  const provided = req.get('x-lonewolf-admin') || '';
  const expected = config.adminToken || '';
  const safeEqual = (a, b) => {
    const bufA = Buffer.from(a);
    const bufB = Buffer.from(b);
    if (bufA.length !== bufB.length) {
      crypto.timingSafeEqual(bufA, bufA);
      return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
  };
  if (!safeEqual(provided, expected)) {
    const verdict = security.noteAdminAuthFailure(req.ip);
    security.noteInvalidPayload(req);
    if (verdict.blocked) {
      // Soglia raggiunta con questo tentativo: blocco immediato (HTTP 429).
      return res.status(429).json({
        success: false,
        error: 'Too Many Requests',
        retryAfterMs: verdict.retryAfterMs
      });
    }
    return res.status(401).json({
      success: false,
      error: 'Token amministratore mancante o non valido'
    });
  }

  // Autenticazione valida: il contatore dei fallimenti della sorgente si azzera.
  security.resetAdminAuthFailures(req.ip);

  const ip = typeof req.body.ip === 'string' ? req.body.ip.trim() : '';
  // Validazione IPv4 e IPv6 (le sorgenti bloccate possono essere IPv6: lo sblocco deve seguirle)
  if (!isValidIp(ip)) {
    return res.status(400).json({
      success: false,
      error: 'Campo "ip" mancante o non valido (IPv4 o IPv6)'
    });
  }

  const removed = security.unblock(ip);
  res.json({
    success: true,
    unblocked: removed,
    ip,
    activeBlocks: security.snapshot().counters.activeBlocks
  });
});

// ============================================================
// GESTIONE RUNTIME DELLE CHIAVI API (Fase 19): revoca immediata e reload
// dell'ambiente SENZA riavvio. Endpoint NON pubblici: richiedono ruolo admin
// (RBAC + autenticazione) e restano coperti dal limiter di mutazione per
// identita' (mutationLimit in requireRole). Le risposte contengono solo id
// pubblici (prefisso hash) e conteggi: nessuna chiave in chiaro mai.
// ============================================================
// CREAZIONE DI CHIAVI (Fase 20): endpoint NON pubblico, admin only (RBAC +
// autenticazione + limiter di mutazione). Il valore in chiaro generato dal
// server viene restituito SOLO in questa risposta (unica occasione per
// salvarlo): da qui in avanti esiste solo l'hash. Negli audit log solo l'id
// pubblico.
router.post('/security/keys/create', requireRole('admin'), (req, res) => {
  const ruolo = typeof req.body.role === 'string' ? req.body.role.trim() : '';
  const esito = createKey(ruolo);
  if (!esito.ok) {
    return res.status(400).json({ success: false, error: esito.reason });
  }
  res.json({ success: true, id: esito.id, role: esito.role, key: esito.key });
});

router.post('/security/keys/reload', requireRole('admin'), (req, res) => {
  const esito = reloadKeys();
  if (!esito.ok) {
    return res.status(400).json({ success: false, error: esito.reason });
  }
  res.json({ success: true, version: esito.version, active: esito.active });
});

router.post('/security/keys/revoke', requireRole('admin'), (req, res) => {
  const id = typeof req.body.id === 'string' ? req.body.id.trim() : '';
  if (!id) {
    return res.status(400).json({
      success: false,
      error: 'Campo "id" mancante o non valido (formato atteso: key-<prefisso hash> o hash completo)'
    });
  }
  const ripristina = req.body.ripristina === true;
  const esito = revokeKey(id, { ripristina });
  if (!esito.ok) {
    return res.status(404).json({ success: false, error: esito.reason });
  }
  res.json({ success: true, ...esito, chiavi: keysSnapshot() });
});

module.exports = router;
