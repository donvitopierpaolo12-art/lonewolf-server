const config = require('../config');
const eventBus = require('../events/eventBus');
const persist = require('../persist/stateStore');

// ALERT ENGINE: rilevamento anomalie su eventi del bus con deduplica e cronologia.
const alerts = [];
const stats = { raised: 0, resolved: 0, suppressed: 0 };
const activeKeys = new Map(); // key -> alert
const lastRaiseAt = new Map();
let unsubscribed = null;

const DEDUPE_WINDOW_MS = 30000;

function raise(key, severity, message) {
  const now = Date.now();
  const last = lastRaiseAt.get(key) || 0;
  if (now - last < DEDUPE_WINDOW_MS) {
    stats.suppressed += 1;
    return;
  }
  lastRaiseAt.set(key, now);
  const alert = {
    id: `AL-${now.toString(36)}-${alerts.length}`,
    key,
    severity,
    message: String(message).slice(0, 300),
    ts: new Date().toISOString(),
    resolved: false
  };
  alerts.unshift(alert);
  if (alerts.length > config.monitoring.alertsLimit) alerts.pop();
  activeKeys.set(key, alert);
  stats.raised += 1;
  eventBus.publish('alert', { ...alert });
}

function resolve(key, message) {
  const alert = activeKeys.get(key);
  if (alert && !alert.resolved) {
    alert.resolved = true;
    alert.resolvedAt = new Date().toISOString();
    stats.resolved += 1;
    eventBus.publish('alert_resolved', { key, message: message || alert.message });
  }
  activeKeys.delete(key);
}

function onEvent(event) {
  try {
    if (event.type === 'agents' && event.data.scope === 'guard_threat') {
      if (event.data.level === 'CRITICO') {
        raise('threat_critical', 'critico', 'Livello di minaccia CRITICO rilevato da LONEWOLF GUARD');
      } else if (event.data.level === 'ALLERTA') {
        raise('threat_alert', 'attenzione', 'Livello di minaccia ALLERTA rilevato da LONEWOLF GUARD');
      } else {
        resolve('threat_critical');
        resolve('threat_alert');
      }
    }
    if (event.type === 'bus_error') {
      raise(
        `bus_error:${String(event.data.source || 'sconosciuto')}`,
        'errore',
        `Errore interno bus: ${event.data.message}`
      );
    }
    if (event.type === 'ai' && event.data.scope === 'provider_error') {
      raise(
        `provider:${event.data.provider}`,
        'errore',
        `Provider AI "${event.data.provider}" in errore: ${event.data.error}`
      );
    }
    if (event.type === 'ai' && event.data.scope === 'provider_call' && event.data.ok) {
      resolve(`provider:${event.data.provider}`);
    }
    if (event.type === 'tools' && event.data.scope === 'audit' && event.data.outcome === 'denied_kill_switch') {
      raise('tool_denied', 'attenzione', `Esecuzione tool negata per ${event.data.tool}`);
    }
  } catch (err) {
    // gli errori dell'alert engine non devono mai propagarsi al bus
  }
}

function start() {
  if (unsubscribed) return;
  unsubscribed = eventBus.subscribe(onEvent);
}

function stop() {
  if (unsubscribed) {
    unsubscribed();
    unsubscribed = null;
  }
}

function snapshot() {
  return {
    alerts: alerts.slice(0, 20),
    total: alerts.length,
    stats: { ...stats },
    activeCount: [...activeKeys.values()].filter((a) => !a.resolved).length
  };
}

function collect() {
  return { alerts: alerts.slice(0, config.monitoring.alertsLimit), stats: { ...stats } };
}

function restore(data) {
  if (!data || !Array.isArray(data.alerts)) return;
  for (const alert of data.alerts) {
    if (alert && typeof alert.key === 'string' && alerts.length < config.monitoring.alertsLimit) alerts.push(alert);
  }
  if (data.stats) {
    for (const key of ['raised', 'resolved', 'suppressed']) {
      const value = Number(data.stats[key]);
      if (Number.isFinite(value) && value > stats[key]) stats[key] = Math.floor(value);
    }
  }
}

persist.registerCollector('alerts', collect);
persist.registerValidator('alerts', (data) => Boolean(data && Array.isArray(data.alerts)));

module.exports = { start, stop, raise, resolve, snapshot, collect, restore };
