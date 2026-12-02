const config = require('../config');
const killSwitch = require('./killSwitch');
const registry = require('./registry');

// TOOL RUNNER: esecuzione controllata con timeout, controllo output, audit e revoca immediata.

const stats = { executed: 0, failed: 0, denied: 0, timedOut: 0 };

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
    const timeout = setTimeout(() => {
      if (settled) return;
      settled = true;
      stats.timedOut += 1;
      registry.logAudit({
        ts: new Date().toISOString(),
        tool: name,
        identity: identity && identity.id ? identity.id : 'anonimo',
        outcome: 'timeout',
        durationMs: Date.now() - started
      });
      resolve({ ok: false, outcome: 'timeout', error: `esecuzione oltre ${config.tools.executionTimeoutMs}ms` });
    }, options.timeoutMs || config.tools.executionTimeoutMs);
    timeout.unref();

    Promise.resolve()
      .then(() => tool.handler(args || {}, identity))
      .then((result) => {
        if (settled) return;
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
        if (settled) return;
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
