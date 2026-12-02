// LONEWOLF PLANNER: organizzazione dei task e pianificazione multi-step (deterministico).

function analyze(payload) {
  const goal = String(payload.input || payload.description || '').trim();
  const segments = goal
    .split(/[,;\n]|\s+(?:poi|quindi|dopo|e\s+poi)\s+/i)
    .map((s) => s.trim())
    .filter((s) => s.length > 2);
  const priorityKeywords = /urgente|critico|subito|priorit|security|sicurezza/i;
  const steps = segments.slice(0, 10).map((segment, i) => ({
    order: i + 1,
    action: segment.slice(0, 200),
    priority: priorityKeywords.test(segment) ? 'alta' : 'normale',
    dependsOn: i > 0 ? [i] : []
  }));
  if (steps.length === 0) {
    steps.push({
      order: 1,
      action: goal.slice(0, 200) || 'obiettivo non specificato',
      priority: 'normale',
      dependsOn: []
    });
  }
  return {
    agent: 'planner',
    steps,
    totalSteps: steps.length,
    note: steps.length >= 10 ? 'piano troncato al limite di 10 passi' : null
  };
}

module.exports = { analyze };
