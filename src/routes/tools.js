const express = require('express');
const tools = require('../tools');
const { requireRole } = require('../auth/auth');
const security = require('../security/security');

const router = express.Router();

router.get('/', requireRole('viewer'), (req, res) => {
  res.json({ success: true, ...tools.snapshot() });
});

router.get('/confirmations', requireRole('admin'), (req, res) => {
  res.json({ success: true, pending: tools.confirmations.list(), history: tools.confirmations.snapshot().history });
});

router.post('/kill-switch', requireRole('admin'), (req, res) => {
  const reason = typeof (req.body || {}).reason === 'string' ? req.body.reason : '';
  const snapshot = tools.killSwitch.engage(reason);
  security.noteSystemEvent('kill_switch_engaged', `kill switch attivato: ${snapshot.reason}`);
  res.json({ success: true, killSwitch: snapshot });
});

router.delete('/kill-switch', requireRole('admin'), (req, res) => {
  const snapshot = tools.killSwitch.release();
  security.noteSystemEvent('kill_switch_released', 'kill switch rilasciato');
  res.json({ success: true, killSwitch: snapshot });
});

// APPROVAZIONE: passa la richiesta a "approved" ma NON la consuma e NON esegue
// il tool. L'esecuzione avviene solo al consumo da parte del richiedente.
router.post('/confirmations/:id/confirm', requireRole('admin'), (req, res) => {
  const verdict = tools.confirmations.approve(req.params.id, req.identity);
  if (!verdict.ok) {
    return res.status(400).json({ success: false, error: verdict.reason });
  }
  res.json({ success: true, ...verdict });
});

// RIFIUTO ESPLICITO: pending -> rejected (solo admin, verificato anche nel servizio).
router.post('/confirmations/:id/reject', requireRole('admin'), (req, res) => {
  const verdict = tools.confirmations.reject(req.params.id, req.identity);
  if (!verdict.ok) {
    return res.status(400).json({ success: false, error: verdict.reason });
  }
  res.json({ success: true, ...verdict });
});

router.post('/:name/execute', requireRole('operator'), async (req, res) => {
  const name = String(req.params.name);
  const tool = tools.registry.get(name);
  if (!tool) {
    return res.status(404).json({ success: false, error: `tool "${name}" non registrato` });
  }
  if (!tool.enabled) {
    return res.status(409).json({ success: false, error: `tool "${name}" disattivato` });
  }
  const args = req.body && typeof req.body.args === 'object' && req.body.args !== null ? req.body.args : {};
  const schemaErrors = tools.registry.validateSchema(args, tool.args);
  if (schemaErrors.length > 0) {
    return res.status(400).json({ success: false, error: schemaErrors.join('; ') });
  }

  // Operazioni ad alto impatto: macchina a stati delle conferme.
  // 1. senza confirmationId -> crea la richiesta (pending) e NON esegue;
  // 2. con confirmationId -> consuma l'autorizzazione (solo se "approved" da un
  //    amministratore, con tool/parametri/richiedente identici) e poi esegue.
  // Il consumo è atomico: la stessa autorizzazione non può essere usata due volte.
  if (tool.dangerLevel === 'high') {
    const confirmationId = req.body && typeof req.body.confirmationId === 'string' ? req.body.confirmationId : null;
    if (!confirmationId) {
      const pendingRequest = tools.confirmations.request(name, args, req.identity);
      if (pendingRequest.error) {
        // Saturazione del sistema di conferme (Fase 18): fail-closed, niente
        // creazione silenziosa oltre il cap.
        return res.status(503).json({ success: false, error: pendingRequest.error });
      }
      return res.status(409).json({
        success: false,
        requiresConfirmation: true,
        ...pendingRequest
      });
    }
    // LIFECYCLE ATOMICO (Fase 18.1): le precondizioni di esecuzione (kill
    // switch, tool ancora registrato e abilitato, permessi) sono verificate
    // DENTRO il claim, nello stesso blocco sincrono che consuma
    // l'autorizzazione. Se una precondizione fallisce PRIMA dell'avvio, la
    // conferma NON viene consumata (niente approvazioni sprecate); dopo il
    // claim un errore dell'esecuzione non la rende riutilizzabile.
    const verdict = tools.confirmations.claim(confirmationId, {
      tool: name,
      args,
      identity: req.identity,
      verify: () => {
        const attuale = tools.registry.get(name);
        if (!attuale) return { ok: false, reason: `tool "${name}" non registrato` };
        if (!attuale.enabled) return { ok: false, reason: `tool "${name}" disattivato` };
        const kill = tools.killSwitch.canExecute('tools', attuale.permissions);
        if (!kill.allowed) return { ok: false, reason: kill.reason };
        const perm = tools.registry.checkPermission(attuale, req.identity ? req.identity.role : null);
        if (!perm.allowed) return { ok: false, reason: perm.reason };
        return { ok: true };
      }
    });
    if (!verdict.ok) {
      return res.status(403).json({ success: false, error: verdict.reason });
    }
  }

  const result = await tools.runner.execute(name, args, req.identity);
  if (!result.ok && (result.outcome === 'denied' || result.outcome === 'invalid_args')) {
    return res.status(result.outcome === 'denied' ? 403 : 400).json({ success: false, error: result.error });
  }
  if (!result.ok && result.outcome === 'timeout') {
    return res.status(504).json({ success: false, error: result.error });
  }
  res.json({ success: result.ok, ...result });
});

module.exports = router;
