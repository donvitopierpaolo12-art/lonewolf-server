const registry = require('./registry');
const runner = require('./runner');
const killSwitch = require('./killSwitch');
const confirmations = require('./confirmations');
const builtin = require('./builtin');

function start() {
  builtin.registerAll(registry);
}

function snapshot() {
  return {
    toolplus: 'LONEWOLF TOOLPLUS',
    registry: registry.snapshot(),
    runner: runner.snapshot(),
    confirmations: confirmations.snapshot(),
    builtin: builtin.snapshot()
  };
}

module.exports = {
  start,
  snapshot,
  registry,
  runner,
  killSwitch,
  confirmations,
  restore: (persisted) => {
    registry.restore(persisted && persisted.toolsAudit);
    confirmations.restore(persisted && persisted.toolConfirmations);
    killSwitch.restore(persisted && persisted.killSwitch);
  }
};
