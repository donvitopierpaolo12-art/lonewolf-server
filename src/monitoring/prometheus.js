const metrics = require('../metrics/metrics');
const security = require('../security/security');
const agents = require('../agents');
const ai = require('../ai');
const tools = require('../tools');
const orchestrator = require('../agents/orchestrator');
const sseClients = require('../sse/clients');

// Esportazione metriche compatibile con Prometheus (text/plain; version=0.0.4).

function escapeLabel(value) {
  return String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function line(name, type, help, samples) {
  const out = [`# HELP ${name} ${help}`, `# TYPE ${name} ${type}`];
  for (const sample of samples) {
    const labels = sample.labels
      ? `{${Object.entries(sample.labels)
          .map(([k, v]) => `${k}="${escapeLabel(v)}"`)
          .join(',')}}`
      : '';
    out.push(`${name}${labels} ${sample.value}`);
  }
  return out.join('\n');
}

function render() {
  const m = metrics.sample();
  const sec = security.snapshot();
  const sections = [];

  sections.push(line('lonewolf_uptime_seconds', 'gauge', 'Server uptime in seconds', [{ value: m.uptime.seconds }]));
  sections.push(
    line('lonewolf_requests_total', 'counter', 'Total HTTP requests received', [{ value: m.requests.total }])
  );
  sections.push(
    line(
      'lonewolf_http_responses_total',
      'counter',
      'HTTP responses by status code',
      Object.entries(m.requests.byStatus).map(([code, count]) => ({ labels: { code }, value: count }))
    )
  );
  sections.push(
    line('lonewolf_system_cpu_percent', 'gauge', 'System CPU usage percent', [{ value: m.system.cpuPercent }])
  );
  sections.push(
    line('lonewolf_system_ram_percent', 'gauge', 'System RAM usage percent', [{ value: m.system.ramPercent }])
  );
  sections.push(
    line('lonewolf_node_heap_percent', 'gauge', 'Node heap usage percent', [{ value: m.process.heapPercent }])
  );
  sections.push(line('lonewolf_sse_clients', 'gauge', 'Connected SSE clients', [{ value: sseClients.count() }]));

  sections.push(
    line('lonewolf_security_blocks_issued_total', 'counter', 'IP blocks issued', [{ value: sec.counters.blocksIssued }])
  );
  sections.push(
    line('lonewolf_security_blocked_requests_total', 'counter', 'Requests blocked', [
      { value: sec.counters.blockedRequests }
    ])
  );
  sections.push(
    line('lonewolf_security_suspicious_total', 'counter', 'Suspicious attempts', [
      { value: sec.counters.suspiciousAttempts }
    ])
  );
  sections.push(
    line('lonewolf_security_active_blocks', 'gauge', 'Currently blocked sources', [
      { value: sec.counters.activeBlocks }
    ])
  );

  const agentsSnap = agents.snapshot();
  if (agentsSnap.core) {
    sections.push(
      line('lonewolf_agent_core_errors_total', 'counter', 'CORE agent errors', [{ value: agentsSnap.core.errors || 0 }])
    );
  }
  if (agentsSnap.guard) {
    sections.push(
      line('lonewolf_agent_guard_events_total', 'counter', 'Guard analyzed events', [
        { value: agentsSnap.guard.eventsAnalyzed || 0 }
      ])
    );
  }

  const aiSnap = ai.snapshot().engine.providers;
  for (const provider of aiSnap.providers || []) {
    sections.push(
      line('lonewolf_ai_provider_calls_total', 'counter', 'AI provider calls', [
        { labels: { provider: provider.name, status: provider.status }, value: provider.calls }
      ])
    );
    sections.push(
      line('lonewolf_ai_provider_tokens_total', 'counter', 'AI provider tokens', [
        { labels: { provider: provider.name, kind: 'input' }, value: provider.tokensIn },
        { labels: { provider: provider.name, kind: 'output' }, value: provider.tokensOut }
      ])
    );
  }
  sections.push(line('lonewolf_ai_cost_usd', 'gauge', 'Cumulative AI cost in USD', [{ value: aiSnap.totals.costUsd }]));

  sections.push(
    line('lonewolf_orchestrator_tasks_total', 'counter', 'Orchestrator tasks', [
      { value: orchestrator.snapshot().stats.tasksTotal }
    ])
  );
  sections.push(
    line('lonewolf_tools_executed_total', 'counter', 'Tool executions', [
      { value: tools.runner.snapshot().runner.executed }
    ])
  );

  // METRICHE AGENT GOVERNANCE / TASK PLANNER / CROSS-REVIEW (Fase 15).
  const govSnap = agents.snapshot().governance;
  if (govSnap) {
    sections.push(
      line('lonewolf_agent_governance_registered', 'gauge', 'Agents registered in governance', [
        { value: govSnap.total }
      ])
    );
    sections.push(line('lonewolf_agent_governance_enabled', 'gauge', 'Agents enabled', [{ value: govSnap.enabled }]));
    sections.push(line('lonewolf_agent_governance_revoked', 'gauge', 'Agents revoked', [{ value: govSnap.revoked }]));
    for (const [status, count] of Object.entries(govSnap.byStatus || {})) {
      sections.push(
        line('lonewolf_agent_governance_by_status', 'gauge', 'Agents by operational status', [
          { labels: { status }, value: count }
        ])
      );
    }
  }
  const plannerSnap = agents.snapshot().taskPlanner;
  if (plannerSnap) {
    sections.push(
      line('lonewolf_task_planner_plans', 'gauge', 'Task planner plans stored', [{ value: plannerSnap.plans }])
    );
    sections.push(
      line('lonewolf_task_planner_tasks_completed_total', 'counter', 'Planner tasks completed', [
        { value: plannerSnap.completed }
      ])
    );
    sections.push(
      line('lonewolf_task_planner_tasks_failed_total', 'counter', 'Planner tasks failed or timed out', [
        { value: plannerSnap.failed }
      ])
    );
    sections.push(
      line('lonewolf_task_planner_tasks_pending', 'gauge', 'Planner tasks pending', [
        { value: (plannerSnap.byStatus && plannerSnap.byStatus.pending) || 0 }
      ])
    );
    sections.push(
      line('lonewolf_task_planner_tasks_running', 'gauge', 'Planner tasks running', [
        { value: (plannerSnap.byStatus && plannerSnap.byStatus.running) || 0 }
      ])
    );
    if (plannerSnap.avgDurationMs !== null) {
      sections.push(
        line('lonewolf_task_planner_avg_duration_ms', 'gauge', 'Average task duration in ms', [
          { value: plannerSnap.avgDurationMs }
        ])
      );
    }
  }
  const reviewSnap = agents.snapshot().crossReview;
  if (reviewSnap) {
    for (const [classification, count] of Object.entries(reviewSnap.byClassification || {})) {
      sections.push(
        line('lonewolf_cross_review_total', 'counter', 'Cross-review results by classification', [
          { labels: { classification }, value: count }
        ])
      );
    }
    sections.push(
      line('lonewolf_cross_review_open_conflicts', 'gauge', 'Cross-review conflicts awaiting arbitration', [
        { value: reviewSnap.openConflicts }
      ])
    );
  }

  return `${sections.join('\n\n')}\n`;
}

module.exports = { render };
