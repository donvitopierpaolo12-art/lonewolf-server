/* LONEWOLF Control Center — autenticazione (FASE 4.5 demo).
 * Autorità centrale: il SERVER (sessione cookie HttpOnly, nessun token in JS
 * persistente). Il CSRF token vive SOLO in memoria (variabile modulo) e viene
 * inviato sulle richieste mutanti autenticate a cookie, come richiede il
 * contratto del SERVER (x-lonewolf-csrf). Nessuna credenziale in localStorage.
 */
(function () {
  'use strict';

  var state = { role: null, expiresAt: null, csrfToken: null, authenticated: false, timer: null };
  var loginBusy = false;
  var logoutBusy = false;

  var MIN_ROLE_LABEL = { viewer: 'VIEWER', operator: 'OPERATOR', admin: 'ADMIN' };

  function ensureOverlay() {
    if (document.getElementById('lw-auth-overlay')) return;
    var overlay = document.createElement('div');
    overlay.id = 'lw-auth-overlay';
    overlay.style.cssText =
      'position:fixed;inset:0;background:rgba(2,6,10,.96);display:flex;align-items:center;' +
      'justify-content:center;z-index:9999;font-family:inherit;';
    overlay.innerHTML =
      '<form id="lw-auth-form" style="background:#0b141c;border:1px solid #1e3244;padding:32px;' +
      'border-radius:8px;min-width:320px;color:#cfe3f2">' +
      '<h2 style="margin:0 0 4px">LONEWOLF Control Center</h2>' +
      '<p style="margin:0 0 18px;color:#7fa3bd;font-size:13px">Autenticazione richiesta (ruolo minimo: viewer)</p>' +
      '<input id="lw-auth-key" type="password" autocomplete="current-password" placeholder="Chiave API o ADMIN_TOKEN" ' +
      'style="width:100%;padding:10px;margin-bottom:12px;background:#060b10;border:1px solid #1e3244;color:#cfe3f2;border-radius:4px" />' +
      '<button id="lw-auth-submit" type="submit" style="width:100%;padding:10px;background:#123a5c;' +
      'border:0;color:#e6f2fb;border-radius:4px;cursor:pointer">Accedi</button>' +
      '<p id="lw-auth-error" role="alert" style="color:#e88;min-height:18px;font-size:13px;margin:10px 0 0"></p>' +
      '</form>';
    document.body.appendChild(overlay);
    document.getElementById('lw-auth-form').addEventListener('submit', onLoginSubmit);
  }

  function showOverlay() {
    ensureOverlay();
    document.getElementById('lw-auth-overlay').style.display = 'flex';
    var input = document.getElementById('lw-auth-key');
    input.value = '';
    input.disabled = false;
    document.getElementById('lw-auth-submit').disabled = false;
    document.getElementById('lw-auth-error').textContent = '';
  }

  function hideOverlay() {
    var overlay = document.getElementById('lw-auth-overlay');
    if (overlay) overlay.style.display = 'none';
  }

  function onLoginSubmit(ev) {
    ev.preventDefault();
    var btn = document.getElementById('lw-auth-submit');
    var input = document.getElementById('lw-auth-key');
    var errorEl = document.getElementById('lw-auth-error');
    var key = input.value;
    if (!key || btn.disabled || loginBusy || logoutBusy) return;
    loginBusy = true;
    btn.disabled = true;
    input.disabled = true;
    errorEl.textContent = 'Verifica in corso…';
    rawLogin(key)
      .then(function (session) {
        state.role = session.role;
        state.expiresAt = session.expiresAt;
        state.csrfToken = session.csrfToken;
        state.authenticated = true;
        // La credenziale grezza serve solo al login: non conservarla nel DOM nascosto.
        input.value = '';
        hideOverlay();
        startExpiryWatch();
        badge();
        document.dispatchEvent(new CustomEvent('lw:authenticated', { detail: { role: session.role } }));
      })
      .catch(function (err) {
        errorEl.textContent = err && err.status === 429
          ? 'Troppi tentativi: riprova più tardi'
          : err && err.status === 0
            ? 'SERVER non raggiungibile'
            : 'Credenziali non valide';
        input.value = '';
        input.disabled = false;
        btn.disabled = false;
      })
      .then(function () { loginBusy = false; }, function () { loginBusy = false; });
  }

  function rawLogin(key) {
    return window.LWApi.request('POST', '/api/auth/login', { body: { key: key } })
      .then(function (data) {
        if (!data || data.success !== true) throw new Error('login rifiutato');
        return data;
      })
      .catch(function (err) {
        err.blocked = err && err.status === 429;
        throw err;
      });
  }

  function startExpiryWatch() {
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(function () {
      if (!state.expiresAt) return;
      if (Date.now() >= new Date(state.expiresAt).getTime()) onSessionLost();
    }, 15000);
  }

  function onSessionLost() {
    var wasAuth = state.role !== null;
    state.role = null;
    state.expiresAt = null;
    state.csrfToken = null;
    state.authenticated = false;
    if (state.timer) clearInterval(state.timer);
    if (wasAuth) document.dispatchEvent(new CustomEvent('lw:session-lost'));
    showOverlay();
  }

  function logout() {
    if (logoutBusy) return Promise.resolve(false);
    logoutBusy = true;
    return Promise.resolve()
      .then(function () {
        return window.LWApi.request('POST', '/api/auth/logout', { csrf: true });
      })
      .then(function (data) {
        if (!data || data.success !== true) {
          var error = new Error('logout non confermato dal server');
          error.status = 0;
          throw error;
        }
        onSessionLost();
        logoutBusy = false;
        document.dispatchEvent(new CustomEvent('lw:logout'));
        return true;
      })
      .catch(function (err) {
        logoutBusy = false;
        if (err && err.status === 401) {
          onSessionLost();
          document.dispatchEvent(new CustomEvent('lw:logout', { detail: { alreadyInvalidated: true } }));
          return true;
        }
        document.dispatchEvent(new CustomEvent('lw:logout-error', {
          detail: { status: err && err.status ? err.status : 0 }
        }));
        return false;
      });
  }

  function badge() {
    var el = document.getElementById('lw-auth-badge');
    if (!el) {
      el = document.createElement('div');
      el.id = 'lw-auth-badge';
      el.style.cssText = 'position:fixed;top:8px;right:12px;z-index:9000;font-size:12px;color:#7fa3bd';
      document.body.appendChild(el);
    }
    el.innerHTML = state.role
      ? 'Sessione: ' + (MIN_ROLE_LABEL[state.role] || state.role) + ' · <a href="#" id="lw-logout" style="color:#9cc">esci</a>'
      : '';
    var link = document.getElementById('lw-logout');
    if (link) link.addEventListener('click', function (ev) { ev.preventDefault(); logout(); });
  }

  document.addEventListener('lw:authenticated', badge);
  document.addEventListener('lw:session-lost', badge);
  // FASE 4.6: un 401 a runtime (revoca/scadenza) deve azzerare anche lo stato
  // di LWAuth e mostrare di nuovo l'overlay, non solo nascondere i pannelli.
  document.addEventListener('lw:session-lost', function () { onSessionLost(); });

  window.LWAuth = {
    /** Verifica sessione corrente all'avvio: 200 → autenticato, 401 → login. */
    init: function () {
      return window.LWApi.request('GET', '/api/auth/session')
        .then(function (data) {
          state.role = data.role;
          state.expiresAt = data.absoluteExpiry;
          return window.LWApi.request('GET', '/api/auth/csrf').then(function (c) {
            state.csrfToken = c.csrfToken;
            return state;
          });
        })
        .then(function (s) {
          state.authenticated = true;
          hideOverlay();
          startExpiryWatch();
          badge();
          document.dispatchEvent(new CustomEvent('lw:authenticated', { detail: { role: s.role } }));
          return s;
        })
        .catch(function () {
          onSessionLost();
          return null;
        });
    },
    logout: logout,
    role: function () { return state.role; },
    /** Test helper (solo ambiente isolato): stato corrente senza esporre token. */
    _status: function () { return { role: state.role, authenticated: !!state.role }; },
    /** Token CSRF corrente (memoria volatile; null se non autenticato). */
    _csrfToken: function () { return state.authenticated ? state.csrfToken : null; }
  };

  // FASE 4.6: verifica della sessione all'avvio (mai invocata nella demo 4.5).
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { window.LWAuth.init(); });
  } else {
    window.LWAuth.init();
  }
})();
