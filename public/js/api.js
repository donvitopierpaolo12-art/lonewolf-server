/* LONEWOLF Control Center — client API centralizzato (FASE 4.5/4.6 demo).
 * Un solo punto per: fetch same-origin (cookie di sessione inviati di default),
 * timeout via AbortController, gestione 401 (sessione persa → login) e 403
 * (permesso negato → log, nessun retry), nessun retry automatico, nessun
 * bypass dei middleware del SERVER. Nessun header di autenticazione inventato.
 * FASE 4.6: registro richieste pendenti con abort centralizzato alla fine
 * della sessione, guardia di generazione sessione (nessuna risposta tardiva
 * di una sessione precedente ripopola la UI), messaggi d'errore non rivelatori.
 */
(function () {
  'use strict';

  var DEFAULT_TIMEOUT_MS = 10000;
  var pending = new Set();
  var sessionGen = 0;

  function abortAll() {
    pending.forEach(function (c) {
      try { c.abort(); } catch (e) { /* già abortito */ }
    });
    pending.clear();
  }

  document.addEventListener('lw:session-lost', function () {
    sessionGen += 1;
    abortAll();
  });
  document.addEventListener('lw:logout', function () {
    sessionGen += 1;
    abortAll();
  });

  function timeoutSignal(ms) {
    if (typeof AbortController === 'undefined') return { signal: undefined, done: function () {} };
    var ctrl = new AbortController();
    var t = setTimeout(function () { ctrl.abort(); }, ms || DEFAULT_TIMEOUT_MS);
    pending.add(ctrl);
    return {
      signal: ctrl.signal,
      done: function () { clearTimeout(t); pending.delete(ctrl); }
    };
  }

  function on401() {
    if (window.LWAuth) {
      document.dispatchEvent(new CustomEvent('lw:session-lost'));
    }
  }

  /** Richiesta generica. opts: { method, body, csrf, timeoutMs } */
  function request(method, path, opts) {
    opts = opts || {};
    var methodUpper = String(method || 'GET').toUpperCase();
    var headers = {};
    var init = {
      method: methodUpper,
      cache: 'no-store',
      credentials: 'same-origin',
      headers: headers
    };
    var gen = sessionGen;
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    if (opts.csrf && window.LWAuth && window.LWAuth._status().authenticated) {
      // Il token CSRF vive solo in memoria; per le mutazioni cookie-autenticate
      // il SERVER lo richiede nell'header x-lonewolf-csrf.
      headers['x-lonewolf-csrf'] = window.LWAuth._csrfToken();
    }
    var t = timeoutSignal(opts.timeoutMs);
    if (t.signal) init.signal = t.signal;

    return fetch(path, init)
      .then(function (res) {
        if (gen !== sessionGen) {
          var es = new Error('sessione terminata: risposta scartata');
          es.status = 0;
          throw es;
        }
        if (res.status === 401) {
          on401();
          var e401 = new Error(path + ' -> sessione richiesta');
          e401.status = 401;
          throw e401;
        }
        if (res.status === 403) {
          var e403 = new Error(path + ' -> permesso negato per il ruolo corrente');
          e403.status = 403;
          throw e403;
        }
        if (res.status === 429) {
          var e429 = new Error(path + ' -> limite di richieste raggiunto, riprova più tardi');
          e429.status = 429;
          throw e429;
        }
        if (res.status >= 500) {
          var e5 = new Error(path + ' -> errore temporaneo del SERVER');
          e5.status = res.status;
          throw e5;
        }
        if (!res.ok) {
          var e = new Error(path + ' -> HTTP ' + res.status);
          e.status = res.status;
          throw e;
        }
        // Mantieni timeout e richiesta nel registro pending fino alla lettura
        // completa del body: fetch() risolve agli header, non a fine body.
        return res.json().then(function (data) {
          // Una sessione può terminare mentre il body è in lettura. Non
          // permettere a una risposta tardiva di ripopolare la UI protetta.
          if (gen !== sessionGen) {
            var stale = new Error('sessione terminata: risposta scartata');
            stale.status = 0;
            throw stale;
          }
          return data;
        });
      })
      .catch(function (err) {
        // Preserva gli errori HTTP normalizzati sopra.
        if (err && typeof err.status === 'number') throw err;
        if (gen !== sessionGen) {
          var es = new Error('sessione terminata: richiesta interrotta');
          es.status = 0;
          throw es;
        }
        if (err && err.name === 'AbortError') {
          var ea = new Error(path + ' -> timeout richiesta');
          ea.status = 0;
          throw ea;
        }
        if (err && err.name === 'SyntaxError') {
          var ej = new Error(path + ' -> risposta JSON non valida');
          ej.status = 502;
          throw ej;
        }
        var en = new Error(path + ' -> SERVER non raggiungibile');
        en.status = 0;
        throw en;
      })
      .finally(function () {
        // La pulizia va eseguita dopo che header e body sono stati elaborati.
        t.done();
      });
  }

  /** Compatibilità con i moduli esistenti: stesso contratto di fetchJson. */
  function fetchJson(path) {
    return request('GET', path);
  }

  window.LWApi = {
    request: request,
    fetchJson: fetchJson,
    abortAll: abortAll
  };
})();
