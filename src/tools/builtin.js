const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const ai = require('../ai');

// TOOL BUILT-IN: strumenti reali, in sola lettura sullo stato del server (nessun accesso a fs o rete).
// Un solo strumento ad alto impatto (maintenance.flag) per esercitare il flusso di conferma umana.

const maintenance = { active: false, since: null, reason: null, message: null };

function registerAll(registry) {
  registry.register({
    name: 'system.stats',
    version: '1.0.0',
    description: 'Restituisce metriche reali correnti del server (CPU, RAM, richieste)',
    args: [],
    permissions: 'viewer',
    dangerLevel: 'low',
    handler: () => metrics.sample()
  });

  registry.register({
    name: 'security.events',
    version: '1.0.0',
    description: 'Ultimi eventi di sicurezza registrati',
    args: [{ name: 'limit', type: 'number', required: false }],
    permissions: 'viewer',
    dangerLevel: 'low',
    handler: (args) => {
      const snapshot = security.snapshot();
      const limit = Math.min(20, Number(args.limit) || 10);
      return { events: snapshot.events.slice(0, limit), counters: snapshot.counters };
    }
  });

  registry.register({
    name: 'agents.status',
    version: '1.0.0',
    description: 'Stato corrente degli agenti LONEWOLF',
    args: [],
    permissions: 'viewer',
    dangerLevel: 'low',
    handler: () => agents.snapshot()
  });

  registry.register({
    name: 'ai.reason',
    version: '1.0.0',
    description: 'Invia un obiettivo al reasoning engine AI (modalità provider o deterministica)',
    args: [{ name: 'goal', type: 'string', required: true, maxLength: 2000 }],
    permissions: 'operator',
    dangerLevel: 'medium',
    handler: (args) => ai.reason({ goal: args.goal })
  });

  registry.register({
    name: 'maintenance.flag',
    version: '1.0.0',
    description: 'Attiva o disattiva la modalità manutenzione del server (operazione ad alto impatto)',
    args: [
      { name: 'active', type: 'boolean', required: true },
      { name: 'reason', type: 'string', required: false, maxLength: 200 }
    ],
    permissions: 'admin',
    dangerLevel: 'high',
    handler: (args) => {
      maintenance.active = args.active === true;
      maintenance.since = maintenance.active ? new Date().toISOString() : null;
      maintenance.reason = maintenance.active ? String(args.reason || 'non specificato') : null;
      return maintenance;
    }
  });

  // Tool ad alto impatto riservato agli OPERATOR: serve a esercitare il flusso
  // completo delle conferme (operator richiede -> admin approva -> operator
  // esegue) senza richiedere un'identità admin per l'esecuzione finale.
  registry.register({
    name: 'maintenance.message',
    version: '1.0.0',
    description: 'Imposta il messaggio mostrato in manutenzione (operazione ad alto impatto)',
    args: [{ name: 'message', type: 'string', required: true, maxLength: 200 }],
    permissions: 'operator',
    dangerLevel: 'high',
    handler: (args) => {
      maintenance.message = String(args.message);
      return { message: maintenance.message, setAt: new Date().toISOString() };
    }
  });
}

function snapshot() {
  return { maintenance: { ...maintenance } };
}

module.exports = { registerAll, snapshot };
