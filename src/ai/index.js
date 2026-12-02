const reasoning = require('./reasoningEngine');
const providerManager = require('./providerManager');
const memoryManager = require('./memoryManager');
const context = require('./contextManager');
const validator = require('./responseValidator');

function snapshot() {
  return {
    ai: 'LONEWOLF AI CORE',
    engine: reasoning.snapshot(),
    memoryTotal: memoryManager.list(1000).length
  };
}

// Snapshot PUBBLICO (Fase 18): aggregati senza lezioni private, sessioni o
// errori grezzi dei provider. Il dettaglio completo resta amministrativo.
function publicSnapshot() {
  return {
    ai: 'LONEWOLF AI CORE',
    engine: reasoning.publicSnapshot(),
    memoryTotal: memoryManager.list(1000).length
  };
}

module.exports = {
  reason: reasoning.reason,
  snapshot,
  publicSnapshot,
  restoreMemory: reasoning.restoreMemory,
  providerManager,
  memoryManager,
  context,
  validator
};
