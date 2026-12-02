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

module.exports = {
  reason: reasoning.reason,
  snapshot,
  restoreMemory: reasoning.restoreMemory,
  providerManager,
  memoryManager,
  context,
  validator
};
