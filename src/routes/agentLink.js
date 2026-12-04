const express = require('express');
const { requireRole } = require('../auth/auth');
const registry = require('../localAgents/registry');
const queue = require('../localAgents/queue');
const allowlist = require('../localAgents/allowlist');
const protocol = require('../localAgents/protocol');
const security = require('../security/security');

const router = express.Router();

// AGENTI LOCALI — SOLO LATO SERVER (Fase 3.5).
// Il servizio Windows dell'agente appartiene alla Fase 5: qui esistono
// pairing, governance, coda comandi e verifica delle firme.
//
// Bootstrap: POST /pair-requests e' l'UNICO endpoint senza autenticazione
// (l'agente non ha ancora identita' riconosciuta): crea solo una richiesta
// PENDING, che non da' nessun accesso; il servizio e' limitato da rate
// limiting globale e da limiti interni. Tutto il resto richiede admin
// (governance) o firma Ed25519 dell'agente (canale comandi).

router.post('/pair-requests', (req, res) => {
  const verdict = registry.richiediPairing({
    publicKeyPem: req.body && req.body.publicKeyPem,
    nome: req.body && req.body.nome,
    ip: req.ip
  });
  if (!verdict.ok) {
    return res.status(400).json({ success: false, error: verdict.reason });
  }
  security.noteSystemEvent('agent_pairing_richiesto', `impronta ${verdict.impronta}`);
  res.json({ success: true, requestId: verdict.requestId, impronta: verdict.impronta, stato: 'pending' });
});

router.get('/pair-requests', requireRole('admin'), (req, res) => {
  res.json({ success: true, richieste: registry.elencoRichieste(), audit: registry.snapshotAudit() });
});

router.post('/pair-requests/:id/approve', requireRole('admin'), (req, res) => {
  const verdict = registry.approva(req.params.id, req.identity);
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true, agentId: verdict.agentId });
});

router.post('/pair-requests/:id/deny', requireRole('admin'), (req, res) => {
  const verdict = registry.nega(req.params.id, req.identity);
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true });
});

router.get('/allowlist', requireRole('viewer'), (req, res) => {
  res.json({ success: true, operazioni: allowlist.elenco() });
});

router.get('/agents', requireRole('admin'), (req, res) => {
  res.json({
    success: true,
    agenti: registry.elenco(),
    killSwitchAttivo: registry.isKillSwitchAttivo(),
    coda: queue.snapshot()
  });
});

router.post('/agents/:id/revoke', requireRole('admin'), (req, res) => {
  const verdict = registry.revoca(req.params.id, req.identity);
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true, agentId: verdict.agentId, revoked: true });
});

router.post('/kill-switch', requireRole('admin'), (req, res) => {
  const verdict = registry.setKillSwitch(Boolean(req.body && req.body.attivo), req.identity);
  if (!verdict.ok) return res.status(403).json({ success: false, error: verdict.reason });
  res.json({ success: true, attivo: verdict.attivo });
});

// EMISSIONE COMANDO (admin): allowlist chiusa + schema argomenti verificati
// server-side; le operazioni critiche richiedono conferma esplicita
// (confirm: true) come gate umano minimo a livello API.
router.post('/commands', requireRole('admin'), (req, res) => {
  const body = req.body || {};
  const operazione = typeof body.operazione === 'string' ? body.operazione : '';
  if (!allowlist.esiste(operazione)) {
    return res.status(400).json({ success: false, error: 'operazione non prevista dalla allowlist' });
  }
  const validazione = allowlist.validaArgomenti(operazione, body.args);
  if (!validazione.ok) {
    return res.status(400).json({ success: false, error: validazione.reason });
  }
  if (allowlist.isCritica(operazione) && body.confirm !== true) {
    return res.status(409).json({
      success: false,
      error: 'operazione critica: richiede conferma esplicita',
      requiresConfirmation: true
    });
  }
  const verdict = registry.operativo(body.agentId);
  if (!verdict.ok) {
    return res.status(409).json({ success: false, error: verdict.reason });
  }
  const comando = queue.crea({
    agentId: body.agentId,
    operazione,
    args: body.args,
    critica: allowlist.isCritica(operazione),
    issuedBy: (req.identity && req.identity.id) || 'admin'
  });
  if (!comando.ok) return res.status(409).json({ success: false, error: comando.reason });
  security.noteSystemEvent('agent_comando_creato', `${comando.comando.operazione} per ${comando.comando.agentId}`);
  res.json({ success: true, comando: comando.comando });
});

router.get('/commands', requireRole('admin'), (req, res) => {
  res.json({
    success: true,
    comandi: queue.elenco({ agentId: req.query.agentId, stato: req.query.stato }),
    coda: queue.snapshot()
  });
});

router.post('/commands/:id/cancel', requireRole('admin'), (req, res) => {
  const verdict = queue.cancella(req.params.id, req.identity);
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true, comando: verdict.comando });
});

// --- CANALE AGENTE (richieste firmate Ed25519) --------------------------------

function corpoRaw(req) {
  return Buffer.concat(req.rawBodyChunks || []).toString('utf8');
}

router.get('/commands/poll', (req, res) => {
  const verifica = protocol.verificaRichiestaFirmata(req, '');
  if (!verifica.ok) return res.status(verifica.status).json({ success: false, error: verifica.reason });
  const consegnabili = queue.poll(verifica.agentId);
  res.json({ success: true, comandi: consegnabili });
});

router.post('/commands/:id/state', (req, res) => {
  const verifica = protocol.verificaRichiestaFirmata(req, corpoRaw(req));
  if (!verifica.ok) return res.status(verifica.status).json({ success: false, error: verifica.reason });
  const stato = req.body && req.body.stato;
  if (stato !== 'running') {
    return res.status(400).json({ success: false, error: 'unico stato dichiarabile dall agente: running' });
  }
  const verdict = queue.segnaRunning(req.params.id, verifica.agentId);
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true, comando: verdict.comando });
});

router.post('/commands/:id/result', (req, res) => {
  const verifica = protocol.verificaRichiestaFirmata(req, corpoRaw(req));
  if (!verifica.ok) return res.status(verifica.status).json({ success: false, error: verifica.reason });
  const body = req.body || {};
  const verdict = queue.registraEsito(req.params.id, verifica.agentId, { ok: body.ok === true, detail: body.detail });
  if (!verdict.ok) return res.status(409).json({ success: false, error: verdict.reason });
  res.json({ success: true, comando: verdict.comando });
});

module.exports = router;
