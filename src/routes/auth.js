const express = require('express');
const config = require('../config');
const security = require('../security/security');
const { requireRole, authenticateRaw } = require('../auth/auth');
const webSessions = require('../auth/session');
const csrf = require('../auth/csrf');

// ============================================================
// AUTENTICAZIONE WEB (Fase 3.1): login/logout a sessione per il Control
// Center. Il browser NON conserva token amministrativi: riceve un cookie
// HttpOnly, SameSite=Strict, Path=/ (Secure solo in modalita' remota HTTPS).
// Il cookie di sessione viene accettato da TUTTI gli endpoint protetti
// (identityFromRequest) come alternativa agli header x-lonewolf-*.
//
// Note di sicurezza:
//  - rotazione dell'ID dopo il login: una sessione pre-login presentata via
//    cookie viene revocata dopo l'emissione della nuova sessione (previene
//    session fixation);
//  - bruteforce: il login riusa il limiter dedicato alle autenticazioni
//    amministrative (per IP, finestra e blocco temporaneo, fail-closed);
//  - NESSUN token di sessione nel corpo delle risposte: vive solo nel cookie;
//  - la protezione CSRF sulle richieste mutanti autenticate a cookie arriva
//    con la Fase 3.2 (token autenticato legato alla sessione).
// ============================================================

const router = express.Router();

router.post('/login', (req, res) => {
  // Limiter dedicato (stessa filosofia di /api/security/unblock): i fallimenti
  // di autenticazione alimentano un contatore per IP con blocco temporaneo.
  const gate = security.adminAuthGate(req.ip);
  if (gate.blocked) {
    return res.status(429).json({
      success: false,
      error: 'Too Many Requests',
      retryAfterMs: gate.retryAfterMs
    });
  }

  const body = req.body || {};
  const credenziale = typeof body.key === 'string' ? body.key : '';
  const auth = credenziale ? authenticateRaw(credenziale) : null;
  if (!auth) {
    const verdict = security.noteAdminAuthFailure(req.ip);
    security.noteSystemEvent('web_login_fallito', `sorgente ${req.ip}`);
    if (verdict.blocked) {
      return res.status(429).json({
        success: false,
        error: 'Too Many Requests',
        retryAfterMs: verdict.retryAfterMs
      });
    }
    return res.status(401).json({
      success: false,
      error: 'Credenziali mancanti o non valide'
    });
  }

  security.resetAdminAuthFailures(req.ip);

  // Rotazione post-login: la vecchia sessione (se il client ne presentava una)
  // viene revocata DOPO aver creato quella nuova: l'ID cambia sempre al login.
  const precedente = webSessions.fromRequest(req);
  const creata = webSessions.create({ role: auth.role, keyHash: auth.keyHash });
  if (precedente) webSessions.revokeByIdHash(precedente.idHash);

  security.noteSystemEvent('web_login', `ruolo ${auth.role} via ${auth.via}`);
  res.setHeader('Set-Cookie', webSessions.cookieHeader(creata.token));
  // TOKEN CSRF (Fase 3.2): consegnato UNA VOLTA qui (mai in cookie): tutte le
  // successive richieste mutanti della sessione devono presentarlo nell'header
  // x-lonewolf-csrf. E' HMAC col segreto di sessione: ruota a ogni login.
  const sessioneCreata = webSessions.resolve(creata.token);
  res.json({
    success: true,
    role: creata.role,
    via: auth.via,
    expiresAt: new Date(creata.expiresAt).toISOString(),
    csrfToken: csrf.tokenFor(sessioneCreata)
  });
});

// Token CSRF della sessione corrente (ri-ricambio senza re-login): SOLO
// lettura, richiede il cookie di sessione.
router.get('/csrf', (req, res) => {
  const session = webSessions.fromRequest(req);
  if (!session) {
    return res.status(401).json({ success: false, error: 'Nessuna sessione web attiva' });
  }
  res.json({ success: true, role: session.role, csrfToken: csrf.tokenFor(session) });
});

router.post('/logout', (req, res) => {
  const session = webSessions.fromRequest(req);
  if (!session) {
    return res.status(401).json({ success: false, error: 'Nessuna sessione web attiva' });
  }
  webSessions.revokeByIdHash(session.idHash);
  security.noteSystemEvent('web_logout', webSessions.maskedId(session.idHash));
  res.setHeader('Set-Cookie', webSessions.cookieHeader('', { clear: true }));
  res.json({ success: true });
});

// Stato della sessione corrente (solo via cookie): metadati, MAI l'ID.
router.get('/session', (req, res) => {
  const session = webSessions.fromRequest(req);
  if (!session) {
    return res.status(401).json({ success: false, error: 'Nessuna sessione web attiva' });
  }
  res.json({
    success: true,
    role: session.role,
    createdAt: new Date(session.createdAt).toISOString(),
    absoluteExpiry: new Date(session.createdAt + config.session.ttlMs).toISOString(),
    idleExpiry: new Date(session.lastSeen + config.session.idleTtlMs).toISOString()
  });
});

// Amministrazione delle sessioni (solo admin, anche via sessione admin):
// elenco in sola lettura con id mascherati, nessun token.
router.get('/sessions', requireRole('admin'), (req, res) => {
  res.json({ success: true, ...webSessions.snapshot() });
});

// Revoca individuale per id pubblico (sess-<12 caratteri>).
router.post('/sessions/:id/revoke', requireRole('admin'), (req, res) => {
  const esito = webSessions.revokeByMaskedId(req.params.id);
  if (!esito.ok) {
    return res.status(404).json({ success: false, error: esito.reason });
  }
  res.json({ success: true, id: esito.id });
});

// REVOCA GLOBALE: invalida tutte le sessioni web, inclusa quella del chiamante.
router.post('/sessions/revoke-all', requireRole('admin'), (req, res) => {
  const revocate = webSessions.revokeAll();
  res.json({ success: true, revocate });
});

module.exports = router;
