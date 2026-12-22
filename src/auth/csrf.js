const crypto = require('crypto');
const config = require('../config');
const security = require('../security/security');
const webSessions = require('./session');
const { identityFromRequest } = require('./auth');

// ============================================================
// PROTEZIONE CSRF (Fase 3.2): token autenticato vincolato alla sessione.
//
// Requisiti (decisioni vincolanti Fase 2.1):
//  - token = HMAC-SHA256(segretoDiSessione, idSessione): il segreto e' un
//    valore CASUALE da 32 byte generato alla creazione della sessione,
//    INDIPENDENTE dall'ID di sessione e conservato SOLO in memoria insieme
//    ad essa (muore con la sessione: mai persistito, mai loggato);
//  - generazione e verifica SOLO server-side; confronto timing-safe;
//  - rotazione automatica con la sessione: ogni sessione ha il proprio
//    segreto, quindi ogni login produce un token diverso;
//  - il token viene consegnato UNA volta nel corpo della risposta di login
//    (mai in cookie, mai in localStorage: non e' un valore persistente);
//  - OBBLIGATORIO su tutte le richieste MUTATIVE autenticate a cookie;
//  - le richieste autenticate via header valido (x-lonewolf-admin / x-lonewolf-key)
//    sono ESENTI: un header presente ma non valido e' rifiutato, tranne
//    /api/security/unblock che gestisce il proprio limiter; un sito cross-site
//    non puo' forgiare header personalizzati senza approvazione CORS preflight;
//  - policy Origin/Referer esplicita su tutte le richieste mutanti: se
//    presenti, devono appartenere alla allowlist (loopback locale + origini
//    CORS configurate); assenti (client non-browser) -> consentite.
// ============================================================

const HEADER = 'x-lonewolf-csrf';

// Token CSRF della sessione: HMAC col segreto di sessione sull'id (hash)
// della sessione. Il segreto non lascia mai il processo.
function tokenFor(session) {
  if (!session || !session.secret) return null;
  return crypto.createHmac('sha256', session.secret).update(session.idHash).digest('base64url');
}

function verify(session, provided) {
  if (!session || typeof provided !== 'string' || provided === '') return false;
  const expected = Buffer.from(tokenFor(session));
  const actual = Buffer.from(provided);
  if (actual.length !== expected.length) {
    // Stessa disciplina timing-safe di auth.js: equal su se stesso per
    // mantenere costante il tempo di risposta sui length mismatch.
    crypto.timingSafeEqual(expected, expected);
    return false;
  }
  return crypto.timingSafeEqual(expected, actual);
}

// ALLOWLIST ORIGINI: loopback locale (http su HOST/PORT configurati) piu'
// le origini CORS esplicitamente configurate (mai '*'). La modalita' remota
// HTTPS (Fase 8) estendera' questa lista con l'origine remota configurata.
function originiConsentite() {
  const lista = [`http://127.0.0.1:${config.port}`, `http://localhost:${config.port}`, `http://[::1]:${config.port}`];
  const cors = config.security.corsOrigin;
  if (cors && cors !== '*') {
    for (const o of cors.split(',')) {
      const t = o.trim();
      if (t) lista.push(t);
    }
  }
  return lista;
}

// Verifica che l'header Origin/Referer appartenga alla allowlist: confronto
// su protocollo+host+porta (la path dell'header Referer e' irrilevante).
function origineConsentita(headerValue) {
  let url;
  try {
    url = new URL(headerValue);
  } catch (err) {
    return false;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  return originiConsentite().includes(`${url.protocol}//${url.host}`);
}

function isMutante(method) {
  return method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS';
}

// MIDDLEWARE: applicato a TUTTE le richieste mutanti prima dei router.
function middleware(req, res, next) {
  if (!isMutante(req.method)) return next();

  // 1) Header-auth valido esente (cross-site non puo' impostare header
  //    personalizzati senza preflight CORS approvato). Un header presente ma
  //    non valido e' rifiutato, tranne /api/security/unblock che gestisce
  //    autonomamente token e limiter dedicato.
  const viaHeader = req.get(config.auth.adminHeader) || req.get(config.auth.keyHeader);
  if (viaHeader) {
    const identity = identityFromRequest(req, { trackUsage: false });
    if (identity.via === 'admin_token' || identity.via === 'api_key') return next();
    if (req.path === '/api/security/unblock') return next();
    security.noteSystemEvent('csrf_header_auth_invalido', `${req.method} ${req.path}`);
    return res.status(401).json({ success: false, error: 'Autenticazione header non valida' });
  }

  // 2) Policy Origin/Referer (richieste mutanti senza header-auth, incluse
  //    quelle anonime come il login): se il browser indica la provenienza,
  //    deve essere una origine consentita.
  const origin = req.get('origin');
  const referer = req.get('referer');
  if (origin) {
    if (!origineConsentita(origin)) {
      security.noteSystemEvent('csrf_origine_rifiutata', `origin non consentita su ${req.method} ${req.path}`);
      return res.status(403).json({ success: false, error: 'Origine della richiesta non consentita' });
    }
  } else if (referer && !origineConsentita(referer)) {
    security.noteSystemEvent('csrf_origine_rifiutata', `referer non consentito su ${req.method} ${req.path}`);
    return res.status(403).json({ success: false, error: 'Referer della richiesta non consentito' });
  }

  // 3) Nessuna sessione risolvibile: nessuna protezione CSRF da applicare qui
  //    (login, endpoint pubblici o richieste che falliranno a valle con 401).
  const session = webSessions.fromRequest(req);
  if (!session) return next();

  // 4) Richiesta mutante autenticata a cookie: token CSRF obbligatorio.
  const provided = req.get(HEADER);
  if (!provided) {
    security.noteSystemEvent('csrf_token_mancante', `${req.method} ${req.path}`);
    return res.status(403).json({ success: false, error: 'Token CSRF mancante' });
  }
  if (!verify(session, provided)) {
    security.noteSystemEvent('csrf_token_non_valido', `${req.method} ${req.path}`);
    return res.status(403).json({ success: false, error: 'Token CSRF non valido per questa sessione' });
  }
  next();
}

module.exports = { HEADER, tokenFor, verify, middleware, origineConsentita, originiConsentite };
