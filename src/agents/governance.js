const persist = require('../persist/stateStore');
const eventBus = require('../events/eventBus');

// AGENT GOVERNANCE (Fase 15.1): registro centralizzato degli agenti.
//
// - Identita univoca, ruolo, capabilities e permessi granulari per ogni agente.
// - Principio del least privilege: un'azione e permessa SOLO se il permesso e
//   esplicitamente elencato per quell'agente.
// - Nessun agente puo aumentare i propri privilegi: le mutazioni del registro
//   (registrazione, attivazione, disattivazione, revoca, modifica permessi)
//   richiedono un CHIAMANTE admin o il sistema, verificato A LIVELLO DI
//   SERVIZIO (fail-closed, tentativi tracciati nell'audit).
// - Health monitoring (heartbeat, stato operativo) e tracciamento attivita.
// - Registro persistito con ripristino validato.

const LEVELS = { worker: 1, sentinel: 2, supervisor: 3 };
const VALID_STATUS = new Set(['online', 'offline', 'degraded']);

const agents = new Map(); // id -> entry
const activityLog = []; // audit delle mutazioni e degli accessi negati
const MAX_ACTIVITY = 100;

function pushActivity(entry) {
  activityLog.unshift(entry);
  if (activityLog.length > MAX_ACTIVITY) activityLog.pop();
}

function isAuthorizedCaller(caller) {
  return caller === 'system' || (Boolean(caller) && typeof caller === 'object' && caller.role === 'admin');
}

function deny(caller, action, target, reason) {
  pushActivity({
    ts: new Date().toISOString(),
    type: 'gov_denied',
    action,
    target,
    by: caller === 'system' ? 'system' : caller && caller.id ? String(caller.id).slice(0, 50) : 'anonimo',
    reason
  });
  persist.saveSoon();
  return { ok: false, reason };
}

function isValidId(id) {
  return typeof id === 'string' && /^[a-z0-9][a-z0-9_-]{1,49}$/i.test(id);
}

// Registrazione: riservata al sistema o a un admin. Un agente non puo
// registrare se stesso con privilegi piu ampi di quelli assegnati.
function register({ id, name, role, capabilities = [], permissions = [] }, caller) {
  if (!isAuthorizedCaller(caller)) {
    return deny(caller, 'register', id || '?', 'solo il sistema o un admin puo registrare agenti');
  }
  if (!isValidId(id)) return { ok: false, reason: 'id agente non valido' };
  if (!LEVELS[role]) return { ok: false, reason: `ruolo "${role}" non valido` };
  if (agents.has(id)) return { ok: false, reason: `agente "${id}" gia registrato` };
  const capList = Array.isArray(capabilities) ? capabilities.map((c) => String(c).slice(0, 50)).slice(0, 20) : [];
  const permList = Array.isArray(permissions) ? permissions.map((p) => String(p).slice(0, 50)).slice(0, 30) : [];
  agents.set(id, {
    id,
    name: String(name || id).slice(0, 60),
    role,
    level: LEVELS[role],
    capabilities: capList,
    permissions: new Set(permList),
    enabled: true,
    revoked: false,
    status: 'offline',
    registeredAt: new Date().toISOString(),
    lastSeenAt: null,
    activityCount: 0
  });
  pushActivity({
    ts: new Date().toISOString(),
    type: 'registered',
    target: id,
    role,
    by: caller === 'system' ? 'system' : caller.id
  });
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'governance', action: 'registered', agent: id });
  return { ok: true, id };
}

// Verifica di permesso (least privilege): l'agente deve esistere, essere
// abilitato, non revocato e avere il permesso esplicito.
function assertAllowed(agentId, permission) {
  const entry = agents.get(String(agentId || ''));
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  if (entry.revoked) return { ok: false, reason: 'autorizzazioni dell\u2019agente revocate' };
  if (!entry.enabled) return { ok: false, reason: 'agente disattivato' };
  if (!entry.permissions.has(String(permission))) {
    pushActivity({
      ts: new Date().toISOString(),
      type: 'permission_denied',
      target: entry.id,
      permission: String(permission).slice(0, 50)
    });
    return { ok: false, reason: `permesso "${permission}" non assegnato all\u2019agente "${entry.id}"` };
  }
  return { ok: true };
}

// Health monitoring: heartbeat con stato dichiarato (validato).
function heartbeat(agentId, status = 'online') {
  const entry = agents.get(String(agentId || ''));
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  const next = VALID_STATUS.has(status) ? status : 'degraded';
  entry.status = next;
  entry.lastSeenAt = new Date().toISOString();
  entry.activityCount += 1;
  return { ok: true, status: entry.status };
}

function track(agentId, action) {
  const entry = agents.get(String(agentId || ''));
  if (entry) {
    entry.activityCount += 1;
    pushActivity({
      ts: new Date().toISOString(),
      type: 'activity',
      target: entry.id,
      action: String(action || '').slice(0, 80)
    });
  }
}

function setEnabled(agentId, enabled, caller) {
  const action = enabled ? 'enable' : 'disable';
  if (!isAuthorizedCaller(caller))
    return deny(caller, action, agentId, 'solo il sistema o un admin puo mutare il registro');
  const entry = agents.get(String(agentId || ''));
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  if (entry.revoked) return { ok: false, reason: 'agente revocato: riattivazione non consentita' };
  entry.enabled = Boolean(enabled);
  if (!entry.enabled) entry.status = 'offline';
  pushActivity({
    ts: new Date().toISOString(),
    type: enabled ? 'enabled' : 'disabled',
    target: entry.id,
    by: caller === 'system' ? 'system' : caller.id
  });
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'governance', action, agent: entry.id });
  return { ok: true, id: entry.id, enabled: entry.enabled };
}

function revoke(agentId, caller) {
  if (!isAuthorizedCaller(caller))
    return deny(caller, 'revoke', agentId, 'solo il sistema o un admin puo revocare un agente');
  const entry = agents.get(String(agentId || ''));
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  entry.revoked = true;
  entry.enabled = false;
  entry.status = 'offline';
  pushActivity({
    ts: new Date().toISOString(),
    type: 'revoked',
    target: entry.id,
    by: caller === 'system' ? 'system' : caller.id
  });
  persist.saveSoon();
  eventBus.publish('agents', { scope: 'governance', action: 'revoked', agent: entry.id });
  return { ok: true, id: entry.id, revoked: true };
}

// Un agente non puo mai modificare i propri permessi (ne' quelli altrui):
// la modifica richiede un chiamante admin e non e esposta agli agenti.
function setPermissions(agentId, permissions, caller) {
  if (!isAuthorizedCaller(caller))
    return deny(caller, 'setPermissions', agentId, 'solo un admin puo modificare i permessi');
  const entry = agents.get(String(agentId || ''));
  if (!entry) return { ok: false, reason: 'agente non registrato' };
  if (!Array.isArray(permissions)) return { ok: false, reason: 'lista permessi non valida' };
  entry.permissions = new Set(permissions.map((p) => String(p).slice(0, 50)).slice(0, 30));
  pushActivity({ ts: new Date().toISOString(), type: 'permissions_updated', target: entry.id, by: caller.id });
  persist.saveSoon();
  return { ok: true, id: entry.id };
}

function get(agentId) {
  const entry = agents.get(String(agentId || ''));
  if (!entry) return null;
  return {
    id: entry.id,
    name: entry.name,
    role: entry.role,
    level: entry.level,
    capabilities: [...entry.capabilities],
    permissions: [...entry.permissions],
    enabled: entry.enabled,
    revoked: entry.revoked,
    status: entry.status,
    registeredAt: entry.registeredAt,
    lastSeenAt: entry.lastSeenAt,
    activityCount: entry.activityCount
  };
}

function list() {
  return [...agents.keys()].map((id) => get(id));
}

function isEnabled(agentId) {
  const entry = agents.get(String(agentId || ''));
  return Boolean(entry && entry.enabled && !entry.revoked);
}

function snapshot() {
  const all = list();
  return {
    governance: 'LONEWOLF AGENT GOVERNANCE',
    total: all.length,
    enabled: all.filter((a) => a.enabled && !a.revoked).length,
    revoked: all.filter((a) => a.revoked).length,
    byStatus: {
      online: all.filter((a) => a.status === 'online').length,
      offline: all.filter((a) => a.status === 'offline').length,
      degraded: all.filter((a) => a.status === 'degraded').length
    },
    agents: all,
    activity: activityLog.slice(0, 20)
  };
}

function collect() {
  return {
    agents: list().map((a) => ({ ...a, permissions: a.permissions })),
    activity: activityLog.slice(0, MAX_ACTIVITY)
  };
}

function restore(data) {
  if (!data || !Array.isArray(data.agents)) return;
  for (const item of data.agents) {
    if (!item || !isValidId(item.id) || !LEVELS[item.role]) continue;
    // Gli agenti noti sono pre-registrati al caricamento: il ripristino
    // AGGIORNA il loro stato (autorizzazioni, abilitazione, revoca, health)
    // invece di saltarli, cosi lo stato persistito fa autorita.
    const restored = {
      id: item.id,
      name: String(item.name || item.id).slice(0, 60),
      role: item.role,
      level: LEVELS[item.role],
      capabilities: Array.isArray(item.capabilities)
        ? item.capabilities.map((c) => String(c).slice(0, 50)).slice(0, 20)
        : [],
      permissions: new Set(
        Array.isArray(item.permissions) ? item.permissions.map((p) => String(p).slice(0, 50)).slice(0, 30) : []
      ),
      enabled: item.enabled === true && item.revoked !== true,
      revoked: item.revoked === true,
      status: VALID_STATUS.has(item.status) ? item.status : 'offline',
      registeredAt: typeof item.registeredAt === 'string' ? item.registeredAt : new Date().toISOString(),
      lastSeenAt: typeof item.lastSeenAt === 'string' ? item.lastSeenAt : null,
      activityCount: Number(item.activityCount) || 0
    };
    agents.set(item.id, restored);
  }
  if (Array.isArray(data.activity)) {
    for (const item of data.activity) {
      if (item && typeof item.ts === 'string' && activityLog.length < MAX_ACTIVITY) activityLog.push(item);
    }
  }
}

persist.registerCollector('agentGovernance', collect);
persist.registerValidator('agentGovernance', (data) => Boolean(data && Array.isArray(data.agents)));

// REGISTRAZIONE DI SISTEMA DEGLI AGENTI NOTI (Fase 15.1): gli stessi id della
// whitelist del protocollo, con ruolo e permessi derivati da permissions.js.
// Fatta al caricamento del modulo come chiamante 'system': nessun agente puo
// auto-registrarsi o mutare il proprio ruolo a runtime.
const { ROLES } = require('./permissions');
const GOVERNANCE_ROLES = {
  core: 'supervisor',
  guard: 'sentinel',
  analyst: 'worker',
  developer: 'worker',
  researcher: 'worker',
  planner: 'worker'
};
for (const [agentId, role] of Object.entries(GOVERNANCE_ROLES)) {
  const declared = ROLES[agentId] || {};
  register(
    {
      id: agentId,
      name: declared.name || agentId,
      role,
      capabilities: declared.permissions || [],
      permissions: declared.permissions || []
    },
    'system'
  );
}

module.exports = {
  register,
  assertAllowed,
  heartbeat,
  track,
  setEnabled,
  revoke,
  setPermissions,
  get,
  list,
  isEnabled,
  snapshot,
  collect,
  restore
};
