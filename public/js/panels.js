(() => {
  'use strict';

  // PANNELLI FASE 11: AI Core, Orchestratore, ToolPlus, Monitoraggio & Alert.
  // Indipendente da dashboard.js: si aggiorna via polling ogni 5s sulle nuove API.

  const POLL_MS = 5000;
  const $ = (id) => document.getElementById(id);

  const fmt = (n, digits = 0) => (Number.isFinite(n) ? n.toLocaleString('it-IT', { maximumFractionDigits: digits }) : '--');

  function setBadge(el, ok, onText, offText) {
    if (!el) return;
    el.className = `badge ${ok ? 'badge-on' : 'badge-off'}`;
    el.textContent = ok ? onText : offText;
  }

  function fillList(el, items, render) {
    if (!el) return;
    el.innerHTML = '';
    if (!items || items.length === 0) {
      const li = document.createElement('li');
      li.className = 'ok';
      li.textContent = 'Nessun dato disponibile';
      el.appendChild(li);
      return;
    }
    for (const item of items) {
      const li = document.createElement('li');
      li.textContent = render(item);
      el.appendChild(li);
    }
  }

  async function fetchJson(url) {
    const res = await fetch(url, { cache: 'no-store' });
    if (!res.ok) throw new Error(`${url} -> HTTP ${res.status}`);
    return res.json();
  }

  async function refreshAi() {
    try {
      const data = await fetchJson('/api/ai/status');
      setBadge($('ai-mode-badge'), data.engine && data.engine.mode !== 'deterministico', data.engine ? data.engine.mode.toUpperCase() : '--', 'MODALITÀ DETERMINISTICA');
      $('ai-requests').textContent = fmt(data.engine ? data.engine.stats.requests : 0);
      $('ai-completed').textContent = fmt(data.engine ? data.engine.stats.completed : 0);
      $('ai-injections').textContent = fmt(data.engine ? data.engine.stats.injectionsBlocked : 0);
      $('ai-memory-total').textContent = fmt(data.memoryTotal);
      const prov = data.engine && data.engine.providers ? data.engine.providers : { providers: [], totals: { tokensIn: 0, tokensOut: 0, costUsd: 0 } };
      fillList($('ai-providers'), prov.providers, (p) => `${p.name} · ${p.status} · chiamate ${p.calls} · errori ${p.failures} · token in/out ${p.tokensIn}/${p.tokensOut} · costo $${p.costUsd}`);
      $('ai-tokens').textContent = `in ${fmt(prov.totals.tokensIn)} · out ${fmt(prov.totals.tokensOut)} · costo $${prov.totals.costUsd}`;
    } catch (err) {
      setBadge($('ai-mode-badge'), false, 'ONLINE', 'AI NON DISPONIBILE');
    }
  }

  async function refreshOrchestrator() {
    try {
      const data = await fetchJson('/api/orchestrator/status');
      setBadge($('orch-badge'), data.online, 'ONLINE', 'OFFLINE');
      $('orch-tasks').textContent = fmt(data.stats ? data.stats.tasksTotal : 0);
      $('orch-completed').textContent = fmt(data.stats ? data.stats.tasksCompleted : 0);
      $('orch-failed').textContent = fmt(data.stats ? data.stats.tasksFailed : 0);
      $('orch-conflicts').textContent = fmt(data.stats ? data.stats.conflictsDetected : 0);
      fillList($('orch-specialists'), data.specialists, (s) => `${s.name} · ${s.status} · task ${s.tasksCompleted}/${s.tasksReceived} · errori ${s.errors}`);
      fillList($('orch-history'), data.history, (h) => `${new Date(h.ts).toLocaleTimeString('it-IT')} · ${h.taskId} · ${h.agent} · ${h.ok ? 'ok' : 'KO'} · ${h.summary}`);
    } catch (err) {
      setBadge($('orch-badge'), false, 'ONLINE', 'OFFLINE');
    }
  }

  async function refreshTools() {
    try {
      const data = await fetchJson('/api/tools');
      const kill = data.runner ? data.runner.killSwitch : { active: false };
      setBadge($('tools-kill-badge'), kill.active, 'KILL SWITCH ATTIVO', 'KILL SWITCH DISATTIVO');
      const reg = data.registry || { tools: [], stats: { executed: 0, denied: 0 } };
      $('tools-executed').textContent = fmt(reg.stats.executed);
      $('tools-denied').textContent = fmt(reg.stats.denied);
      fillList($('tools-list'), reg.tools, (t) => `${t.name} v${t.version} · ${t.dangerLevel} · permesso ${t.permissions || 'nessuno'} · ${t.enabled ? 'attivo' : 'disattivo'}`);
      fillList($('tools-audit'), (data.registry ? data.registry.audit : []).slice(0, 8), (a) => `${new Date(a.ts).toLocaleTimeString('it-IT')} · ${a.tool} · ${a.outcome} · ${a.identity || ''}`);
      $('tools-maintenance').textContent = data.builtin && data.builtin.maintenance && data.builtin.maintenance.active ? 'ATTIVA' : 'normale';
    } catch (err) {
      setBadge($('tools-kill-badge'), false, 'KILL SWITCH ATTIVO', 'OFFLINE');
    }
  }

  async function refreshMonitoring() {
    try {
      const data = await fetchJson('/api/monitoring');
      $('mon-alerts').textContent = fmt(data.alerts ? data.alerts.stats.raised : 0);
      $('mon-alerts-active').textContent = fmt(data.alerts ? data.alerts.activeCount : 0);
      fillList($('mon-alert-list'), data.alerts ? data.alerts.alerts.slice(0, 10) : [], (a) => `${new Date(a.ts).toLocaleTimeString('it-IT')} · [${a.severity}] ${a.message}${a.resolved ? ' · risolto' : ''}`);
      $('mon-uptime').textContent = data.server && data.server.uptime ? data.server.uptime.human : '--';
    } catch (err) {
      fillList($('mon-alert-list'), [], () => '');
    }
  }

  function refreshAll() {
    Promise.allSettled([refreshAi(), refreshOrchestrator(), refreshTools(), refreshMonitoring()]);
  }

  refreshAll();
  setInterval(refreshAll, POLL_MS);
})();
