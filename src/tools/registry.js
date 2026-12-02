const config = require('../config');
const eventBus = require('../events/eventBus');
const persist = require('../persist/stateStore');
const killSwitch = require('./killSwitch');

// TOOL REGISTRY: registrazione, schemi, validazione, versionamento e permessi dei tool.
// Un tool registrato deve dichiarare: name, version, description, args (schema), permissions, dangerLevel, handler.

const registry = new Map(); // name -> definizione
const audit = []; // registro append-only delle esecuzioni
const stats = { registered: 0, executed: 0, denied: 0, failed: 0 };

const DANGER_LEVELS = ['low', 'medium', 'high'];
const ROLE_PERMISSIONS = { viewer: 1, operator: 2, admin: 3 };
const VALID_PERMISSIONS = ['viewer', 'operator', 'admin'];

function validateSchema(args, schema) {
  const errors = [];
  for (const field of schema || []) {
    const value = args ? args[field.name] : undefined;
    if (value === undefined || value === null) {
      if (field.required) errors.push(`argomento "${field.name}" obbligatorio`);
      continue;
    }
    if (field.type === 'string' && typeof value !== 'string') errors.push(`"${field.name}" deve essere una stringa`);
    if (field.type === 'number' && typeof value !== 'number') errors.push(`"${field.name}" deve essere un numero`);
    if (field.type === 'boolean' && typeof value !== 'boolean') errors.push(`"${field.name}" deve essere un booleano`);
    if (field.type === 'string' && field.maxLength && String(value).length > field.maxLength) {
      errors.push(`"${field.name}" supera ${field.maxLength} caratteri`);
    }
  }
  return errors;
}

function register(def) {
  const errors = [];
  if (!def || typeof def.name !== 'string' || !/^[a-z][a-z0-9._-]{2,40}$/.test(def.name))
    errors.push('nome tool non valido');
  if (!def || typeof def.handler !== 'function') errors.push('handler mancante');
  if (!def || !DANGER_LEVELS.includes(def.dangerLevel)) errors.push('dangerLevel deve essere low|medium|high');
  if (!def || !Array.isArray(def.args)) errors.push('schema args mancante');
  if (!def || typeof def.description !== 'string' || def.description.length < 5) errors.push('descrizione mancante');
  // Permessi RIGOROSI (Fase 18): solo ruoli previsti. Un valore sconosciuto
  // NON e' mai interpretabile come autorizzazione valida (fail-closed).
  if (
    !def ||
    !(def.permissions === undefined || def.permissions === null || VALID_PERMISSIONS.includes(def.permissions))
  ) {
    errors.push('permissions deve essere viewer|operator|admin (o assente)');
  }
  if (errors.length > 0) return { ok: false, errors };

  registry.set(def.name, {
    name: def.name,
    version: String(def.version || '1.0.0'),
    description: def.description.slice(0, 300),
    args: def.args,
    permissions: def.permissions || null,
    dangerLevel: def.dangerLevel,
    handler: def.handler,
    enabled: def.enabled !== false,
    registeredAt: new Date().toISOString()
  });
  stats.registered += 1;
  eventBus.publish('tools', { scope: 'registered', tool: def.name, version: def.version || '1.0.0' });
  return { ok: true };
}

function list() {
  return [...registry.values()].map((tool) => ({
    name: tool.name,
    version: tool.version,
    description: tool.description,
    args: tool.args,
    permissions: tool.permissions,
    dangerLevel: tool.dangerLevel,
    enabled: tool.enabled
  }));
}

function get(name) {
  return registry.get(String(name)) || null;
}

function setEnabled(name, enabled) {
  const tool = registry.get(String(name));
  if (!tool) return false;
  tool.enabled = Boolean(enabled);
  eventBus.publish('tools', { scope: 'enabled_changed', tool: tool.name, enabled: tool.enabled });
  return true;
}

function logAudit(entry) {
  audit.unshift(entry);
  if (audit.length > config.tools.auditLimit) audit.pop();
  eventBus.publish('tools', { scope: 'audit', tool: entry.tool, outcome: entry.outcome, identity: entry.identity });
}

// Verifica permessi: permissions è il ruolo minimo richiesto (viewer|operator|admin).
// FAIL-CLOSED (Fase 18): un permesso registrato non previsto non apre nulla;
// la registrazione lo rifiuta comunque (difesa in profondità).
function checkPermission(tool, role) {
  if (!tool.permissions) return { allowed: true };
  const required = ROLE_PERMISSIONS[tool.permissions];
  if (!required) {
    return { allowed: false, reason: `permesso del tool non valido ("${tool.permissions}"): accesso negato` };
  }
  const level = ROLE_PERMISSIONS[role] || 0;
  if (level < required)
    return { allowed: false, reason: `ruolo "${role}" insufficiente (richiesto: ${tool.permissions})` };
  return { allowed: true };
}

function auditTail(n = 20) {
  return audit.slice(0, n);
}

function snapshot() {
  return {
    stats: { ...stats },
    tools: list(),
    audit: audit.slice(0, 20),
    auditTotal: audit.length
  };
}

function collect() {
  return { audit: audit.slice(0, config.tools.auditLimit) };
}

function restore(data) {
  if (!data || !Array.isArray(data.audit)) return;
  for (const item of data.audit) {
    if (item && typeof item.tool === 'string' && audit.length < config.tools.auditLimit) audit.push(item);
  }
}

persist.registerCollector('toolsAudit', collect);
persist.registerValidator('toolsAudit', (data) => Boolean(data && Array.isArray(data.audit)));

module.exports = {
  register,
  list,
  get,
  setEnabled,
  checkPermission,
  validateSchema,
  logAudit,
  auditTail,
  snapshot,
  collect,
  restore,
  killSwitch,
  stats
};
