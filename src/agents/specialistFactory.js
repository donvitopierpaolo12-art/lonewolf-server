const { ROLES } = require('./permissions');
const protocol = require('./protocol');

// FABBRICA DI AGENTI SPECIALISTI: evita duplicazioni e garantisce comportamento uniforme.
// Ogni agente riceve task_assign dal coordinatore (CORE) e risponde con task_result
// tramite il protocollo whitelistato. Gli analizzatori sono funzioni pure input -> findings.

function createSpecialist(key, analyzeFn) {
  const role = ROLES[key];
  const status = {
    role,
    key,
    status: 'OFFLINE',
    startedAt: null,
    lastCheckAt: null,
    currentActivity: 'in attesa di avvio',
    tasksReceived: 0,
    tasksCompleted: 0,
    tasksFailed: 0,
    errors: 0,
    lastResult: null
  };

  function setActivity(activity) {
    status.currentActivity = activity;
    status.lastCheckAt = new Date().toISOString();
  }

  function onTaskAssign(payload) {
    try {
      status.tasksReceived += 1;
      setActivity(`analisi task ${payload.taskId}`);
      const result = analyzeFn(payload);
      status.tasksCompleted += 1;
      status.lastResult = { taskId: payload.taskId, ok: true, ts: new Date().toISOString() };
      setActivity(`task ${payload.taskId} completato`);
      protocol.send(key, 'core', 'task_result', {
        taskId: payload.taskId,
        agent: key,
        ok: true,
        result,
        ts: new Date().toISOString()
      });
    } catch (err) {
      status.tasksFailed += 1;
      status.errors += 1;
      protocol.send(key, 'core', 'task_result', {
        taskId: payload.taskId,
        agent: key,
        ok: false,
        error: err.message,
        ts: new Date().toISOString()
      });
    }
  }

  function start() {
    status.status = 'ONLINE';
    status.startedAt = new Date().toISOString();
    setActivity('in ascolto di task dal coordinatore');
    protocol.register(key, 'task_assign', onTaskAssign);
  }

  function stop() {
    protocol.unregisterAll(key);
    status.status = 'OFFLINE';
    status.currentActivity = 'arrestato';
  }

  function snapshot() {
    return {
      key,
      name: role.name,
      role: role.description,
      permissions: role.permissions,
      status: status.status,
      startedAt: status.startedAt,
      currentActivity: status.currentActivity,
      tasksReceived: status.tasksReceived,
      tasksCompleted: status.tasksCompleted,
      tasksFailed: status.tasksFailed,
      errors: status.errors,
      lastResult: status.lastResult
    };
  }

  return { key, start, stop, snapshot, onTaskAssign, status };
}

module.exports = { createSpecialist };
