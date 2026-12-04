const persist = require('../persist/stateStore');
const eventBus = require('../events/eventBus');

// KILL SWITCH GLOBALE: arresta immediatamente ogni esecuzione di strumenti
// e può revocare permessi o disattivare agenti specifici.
const state = {
  active: false,
  engagedAt: null,
  reason: null,
  revokedPermissions: new Set(),
  revokedAgents: new Set()
};

function engage(reason) {
  state.active = true;
  state.engagedAt = new Date().toISOString();
  state.reason = String(reason || 'non specificato').slice(0, 200);
  eventBus.publish('tools', { scope: 'kill_switch', active: true, reason: state.reason });
  persist.saveSoon();
  return snapshot();
}

function release() {
  state.active = false;
  state.engagedAt = null;
  state.reason = null;
  eventBus.publish('tools', { scope: 'kill_switch', active: false });
  persist.saveSoon();
  return snapshot();
}

function revokePermission(permission) {
  state.revokedPermissions.add(String(permission));
  persist.saveSoon();
  return snapshot();
}

function grantPermission(permission) {
  state.revokedPermissions.delete(String(permission));
  persist.saveSoon();
  return snapshot();
}

function revokeAgent(agent) {
  state.revokedAgents.add(String(agent));
  persist.saveSoon();
  return snapshot();
}

function grantAgent(agent) {
  state.revokedAgents.delete(String(agent));
  persist.saveSoon();
  return snapshot();
}

function canExecute(agentKey, permission) {
  if (state.active) return { allowed: false, reason: 'kill switch globale attivo' };
  if (state.revokedAgents.has(String(agentKey))) return { allowed: false, reason: `agente "${agentKey}" revocato` };
  if (permission && state.revokedPermissions.has(String(permission))) {
    return { allowed: false, reason: `permesso "${permission}" revocato` };
  }
  return { allowed: true };
}

function snapshot() {
  return {
    active: state.active,
    engagedAt: state.engagedAt,
    reason: state.reason,
    revokedPermissions: [...state.revokedPermissions],
    revokedAgents: [...state.revokedAgents]
  };
}

function collect() {
  return { ...snapshot() };
}

function restore(data) {
  if (!data || typeof data !== 'object') return;
  if (data.active === true) {
    state.active = true;
    state.engagedAt = data.engagedAt || new Date().toISOString();
    state.reason = String(data.reason || 'ripristinato dallo stato salvato');
  }
  if (Array.isArray(data.revokedPermissions)) {
    for (const p of data.revokedPermissions) if (typeof p === 'string') state.revokedPermissions.add(p);
  }
  if (Array.isArray(data.revokedAgents)) {
    for (const a of data.revokedAgents) if (typeof a === 'string') state.revokedAgents.add(a);
  }
}

persist.registerCollector('killSwitch', collect);
persist.registerValidator('killSwitch', (data) => Boolean(data && typeof data.active === 'boolean'));

module.exports = {
  engage,
  release,
  revokePermission,
  grantPermission,
  revokeAgent,
  grantAgent,
  canExecute,
  snapshot,
  collect,
  restore
};
