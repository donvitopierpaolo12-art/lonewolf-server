const config = require('../config');
const killSwitch = require('./killSwitch');
const registry = require('./registry');

// TOOL RUNNER: esecuzione controllata con timeout, controllo output, audit e revoca immediata.

const stats = { executed: 0, failed: 0, denied: 0, timedOut: 0, aborted: 0, lateCompletions: 0 };

function execute(name, args, identity, options = {}) {
  const tool = registry.get(name);
  if (!tool) {
    stats.denied += 1;
    return Promise.resolve({ ok: false, outcome: 'not_found', error: `tool "${name}" non registrato` });
  }
  if (!tool.enabled) {
    stats.denied += 1;
    return Promise.resolve({ ok: false, outcome: 'disabled', error: `tool "${name}" disattivato` });
  }
  const kill = killSwitch.canExecute('tools', tool.permissions);
  if (!kill.allowed) {
    stats.denied += 1;
    registry.logAudit({
      ts: new Date().toISOString(),
      tool: name,
      identity: identity && identity.id ? identity.id : 'anonimo',
      outcome: 'denied_kill_switch',
      detail: kill.reason
    });
    return Promise.resolve({ ok: false, outcome: 'denied', error: kill.reason });
  }
  const permissionCheck = registry.checkPermission(tool, identity ? identity.role : null);
  if (!permissionCheck.allowed) {
    stats.denied += 1;
    registry.logAudit({
      ts: new Date().toISOString(),
      tool: name,
      identity: identity && identity.id ? identity.id : 'anonimo',
      outcome: 'denied_permissions',
      detail: permissionCheck.reason
    });
    return Promise.resolve({ ok: false, outcome: 'denied', error: permissionCheck.reason });
  }
  const schemaErrors = registry.validateSchema(args || {}, tool.args);
  if (schemaErrors.length > 0) {
    stats.denied += 1;
    return Promise.resolve({ ok: false, outcome: 'invalid_args', error: schemaErrors.join('; ') });
  }

  const started = Date.now();
  return new Promise((resolve) => {
    let settled = false;
    // AbortSignal (Fase 18): il timeout NON si limita a restituire 504 al
    // client. Un controller interno viene ABORTITO allo scadere e il segnale e'
    // passato all'handler (terzo argomento { signal }): gli handler compatibili
    // possono interrompere le operazioni in corso. Gli handler che lo ignorano
    // restano non interrompibili (limite documentato), ma ogni completamento
    // tardivo viene tracciato in audit come 'late_completion' e non sostituisce
    // l'esito gia' restituito.
    const controller = new AbortController();
    let motivoAbort = null;
    const abortERisolvi = (esito) => {
      if (settled) return;
      motivoAbort = esito.outcome;
      try {
        controller.abort();
      } catch (err) {
        /* controller gia' in stato finale */
      }
      settled = true;
      if (esito.outcome === 'timeout') stats.timedOut += 1;
      else stats.aborted += 1;
      registry.logAudit({
        ts: new Date().toISOString(),
        tool: name,
        identity: identity && identity.id ? identity.id : 'anonimo',
        outcome: esito.outcome,
        durationMs: Date.now() - started
      });
      resolve(esito);
    };
    const timeout = setTimeout(() => {
      abortERisolvi({
        ok: false,
        outcome: 'timeout',
        error: `esecuzione oltre ${options.timeoutMs || config.tools.executionTimeoutMs}ms`
      });
    }, options.timeoutMs || config.tools.executionTimeoutMs);
    timeout.unref();

    // Abort esterno (options.signal): stessa semantica del timeout interno.
    const onExternalAbort = () => {
      abortERisolvi({ ok: false, outcome: 'aborted', error: 'esecuzione annullata dal chiamante' });
    };
    if (options.signal) {
      if (options.signal.aborted) onExternalAbort();
      else options.signal.addEventListener('abort', onExternalAbort, { once: true });
    }

    Promise.resolve()
      .then(() => tool.handler(args || {}, identity, { signal: controller.signal }))
      .then((result) => {
        if (settled) {
          // Completamento TARDIVO (Fase 18): il tool era stato dichiarato in
          // timeout/annullato ma l'handler ha prodotto un risultato dopo. Non
          // sostituisce l'esito e viene registrato in audit (nessun successo
          // non tracciato dopo un fallimento dichiarato).
          stats.lateCompletions += 1;
          registry.logAudit({
            ts: new Date().toISOString(),
            tool: name,
            identity: identity && identity.id ? identity.id : 'anonimo',
            outcome: 'late_completion',
            detail: `esito tardivo dopo "${motivoAbort || 'chiusura'}" (non utilizzato)`,
            durationMs: Date.now() - started
          });
          return;
        }
        settled = true;
        clearTimeout(timeout);
        let serialized;
        try {
          serialized = JSON.stringify(result);
        } catch (err) {
          stats.failed += 1;
          resolve({ ok: false, outcome: 'invalid_output', error: 'output non serializzabile' });
          return;
        }
        if (serialized && serialized.length > config.tools.maxOutputBytes) {
          stats.failed += 1;
          registry.logAudit({
            ts: new Date().toISOString(),
            tool: name,
            identity: identity && identity.id ? identity.id : 'anonimo',
            outcome: 'output_too_large'
          });
          resolve({
            ok: false,
            outcome: 'output_too_large',
            error: `output oltre ${config.tools.maxOutputBytes} byte`
          });
          return;
        }
        stats.executed += 1;
        registry.logAudit({
          ts: new Date().toISOString(),
          tool: name,
          identity: identity && identity.id ? identity.id : 'anonimo',
          outcome: 'executed',
          durationMs: Date.now() - started
        });
        resolve({
          ok: true,
          outcome: 'executed',
          tool: name,
          version: tool.version,
          durationMs: Date.now() - started,
          result
        });
      })
      .catch((err) => {
        if (settled) {
          // Errore tardivo dopo timeout/abort: tracciato, non propagato.
          stats.lateCompletions += 1;
          registry.logAudit({
            ts: new Date().toISOString(),
            tool: name,
            identity: identity && identity.id ? identity.id : 'anonimo',
            outcome: 'late_completion',
            detail: `errore tardivo dopo "${motivoAbort || 'chiusura'}": ${String(err && err.message ? err.message : err).slice(0, 200)}`
          });
          return;
        }
        settled = true;
        clearTimeout(timeout);
        stats.failed += 1;
        registry.logAudit({
          ts: new Date().toISOString(),
          tool: name,
          identity: identity && identity.id ? identity.id : 'anonimo',
          outcome: 'failed',
          detail: err.message
        });
        resolve({ ok: false, outcome: 'failed', error: err.message });
      });
  });
}

function snapshot() {
  return {
    runner: {
      ...stats,
      limits: { executionTimeoutMs: config.tools.executionTimeoutMs, maxOutputBytes: config.tools.maxOutputBytes }
    },
    killSwitch: killSwitch.snapshot()
  };
}

module.exports = { execute, snapshot };
