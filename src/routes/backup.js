const express = require('express');
const security = require('../security/security');
const { requireRole } = require('../auth/auth');
const tools = require('../tools');
const backup = require('../persist/backup');

// ============================================================
// BACKUP E RIPRISTINO (Fase 3.3) — endpoint riservati agli ADMIN.
//
// Il ripristino usa la macchina a stati delle conferme ToolPlus (conferma
// umana obbligatoria):
//   1. POST /:id/restore senza confirmationId -> 409 requiresConfirmation
//      (crea la richiesta pending, NON esegue nulla);
//   2. un amministratore approva (POST /api/tools/confirmations/:id/confirm);
//   3. il RICHIEDENTE originale consuma l'autorizzazione con confirmationId:
//      il claim verifica atomicamente (kill switch, validita' del backup,
//      assenza di ripristini gia' in attesa) e poi esegue lo STAGING.
// Lo staging NON tocca i file attivi: l'applicazione avviene SOLO al
// prossimo riavvio controllato (restore-marker.json + files .staged).
// ============================================================

const router = express.Router();

router.get('/', requireRole('admin'), (req, res) => {
  const elenco = backup.elenca();
  if (!elenco.ok) {
    return res.status(500).json({ success: false, error: elenco.reason });
  }
  res.json({ success: true, ...elenco });
});

router.post('/', requireRole('admin'), (req, res) => {
  const esito = backup.creaBackup();
  if (!esito.ok) {
    return res.status(500).json({ success: false, error: esito.reason });
  }
  res.json({ success: true, ...esito });
});

router.get('/:id/verify', requireRole('admin'), (req, res) => {
  const esito = backup.verifica(req.params.id);
  res.json({
    success: esito.ok,
    id: typeof req.params.id === 'string' ? req.params.id : '',
    valid: Boolean(esito.ok),
    verdict: esito.verdict || 'id non valido',
    findings: esito.findings || []
  });
});

router.post('/:id/restore', requireRole('admin'), (req, res) => {
  const body = req.body || {};
  const id = typeof req.params.id === 'string' ? req.params.id.trim() : '';
  if (!idValido(id)) {
    return res
      .status(400)
      .json({ success: false, error: 'id backup non valido (formato generato dal server richiesto)' });
  }
  const args = { backupId: id };
  const confirmationId = typeof body.confirmationId === 'string' ? body.confirmationId : null;

  if (!confirmationId) {
    // Operazione ad alto impatto: creazione della richiesta di conferma.
    const richiesta = tools.confirmations.request('backup_restore', args, req.identity);
    if (richiesta.error) {
      return res.status(503).json({ success: false, error: richiesta.error });
    }
    return res.status(409).json({
      success: false,
      requiresConfirmation: true,
      ...richiesta
    });
  }

  // Consumo atomico dell'autorizzazione (solo se approvata da un admin,
  // stessi tool/parametri/richiedente) con precondizioni verificate DENTRO
  // il claim, nello stesso blocco sincrono.
  const verdict = tools.confirmations.claim(confirmationId, {
    tool: 'backup_restore',
    args,
    identity: req.identity,
    verify: () => {
      if (tools.killSwitch.snapshot().active) {
        return { ok: false, reason: 'kill switch attivo: ripristino bloccato' };
      }
      const verifica = backup.verifica(id);
      if (!verifica.ok) {
        return { ok: false, reason: `backup non valido (${verifica.verdict})` };
      }
      return { ok: true };
    }
  });
  if (!verdict.ok) {
    return res.status(403).json({ success: false, error: verdict.reason });
  }

  const esito = backup.preparaRipristino(id);
  if (!esito.ok) {
    return res.status(500).json({ success: false, error: esito.reason });
  }
  security.noteSystemEvent('backup_ripristino_pianificato', `${id} da ${req.identity.id}`);
  res.json({
    success: true,
    restoreScheduled: true,
    id,
    safetyBackup: esito.safetyBackup,
    message:
      'ripristino in attesa: sara\u2019 applicato al prossimo riavvio controllato del server (verifica finale e overlay di sicurezza al boot)'
  });
});

function idValido(id) {
  return backup.idValido(id);
}

module.exports = router;
