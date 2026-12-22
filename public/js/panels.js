(() => {
  'use strict';

  // PANNELLI FASE 11: AI Core, Orchestratore, ToolPlus, Monitoraggio & Alert.
  // Indipendente da dashboard.js: si aggiorna via polling ogni 5s sulle nuove API.

  const POLL_MS = 5000;
  const $ = (id) => document.getElementById(id);

  const fmt = (n, digits = 0) => (Number.isFinite(n) ? n.toLocaleString('it-IT', { maximumFractionDigits: digits }) : '--');

  function setBadge(el, ok, onText, offText) {
    if (!el) return;
    if (window.LWAuth && !window.LWAuth._status().authenticated) return; // FASE 4.6: nessuna scrittura post-logout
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

  // FASE 4.5: fetch centralizzato (cookie di sessione, 401→login, 403→log).
  async function fetchJson(url) {
    return window.LWApi.fetchJson(url);
  }

  // FASE 4.6: polling subordinato all'autenticazione; al termine della sessione
  // stop immediato del polling e pulizia dei dati protetti dal DOM.
  let pollTimer = null;
  let panelsInFlight = false;

  // FASE 4.6: il perimetro protetto è <main> (top section metrics/security/agents
  // + tutte le .panels-grid). La 4.5 usava l'id inesistente 'panels-grid' (era
  // una classe): fallback sul body e pulizia inefficace — corretto qui.
  function protectedRoot() {
    return document.querySelector('main') || document.body;
  }

  function setPanelsVisible(visible) {
    const root = protectedRoot();
    root.style.opacity = visible ? '1' : '0.15';
    root.style.pointerEvents = visible ? 'auto' : 'none';
  }

  function clearPanels() {
    const root = protectedRoot();
    root.querySelectorAll('ul').forEach((u) => {
      u.innerHTML = '';
      const li = document.createElement('li');
      li.className = 'ok';
      li.textContent = 'Nessun dato disponibile';
      u.appendChild(li);
    });
    root.querySelectorAll('.badge').forEach((b) => {
      b.className = 'badge badge-off';
      b.textContent = 'OFFLINE';
    });
    root.querySelectorAll('*').forEach((n) => {
      if (n.tagName === 'UL' || n.tagName === 'LI' || n.classList.contains('badge')) return;
      if (n.children.length === 0 && n.textContent && n.textContent.trim() !== '') n.textContent = '--';
    });
  }

  function startPolling() {
    if (pollTimer) return;
    refreshAll();
    pollTimer = setInterval(refreshAll, POLL_MS);
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  function endSession() {
    setPanelsVisible(false);
    stopPolling();
    clearPanels();
  }

  document.addEventListener('lw:authenticated', () => { setPanelsVisible(true); startPolling(); });
  document.addEventListener('lw:session-lost', endSession);
  document.addEventListener('lw:logout', endSession);
  setPanelsVisible(false); // nessun dato protetto mostrato prima dell'autenticazione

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

  async function refreshGovernance() {
    try {
      const data = await fetchJson('/api/agents');
      const gov = data.governance || { total: 0, enabled: 0, byStatus: { online: 0 }, agents: [], activity: [] };
      const review = data.crossReview || { totalReviews: 0, openConflicts: 0 };
      const planner = data.taskPlanner || { plans: 0 };
      setBadge($('gov-badge'), data.running === true, 'ONLINE', 'OFFLINE');
      $('gov-total').textContent = fmt(gov.total);
      $('gov-enabled').textContent = fmt(gov.enabled);
      $('gov-online').textContent = fmt(gov.byStatus ? gov.byStatus.online : 0);
      $('gov-reviews').textContent = fmt(review.totalReviews);
      $('gov-conflicts').textContent = fmt(review.openConflicts);
      $('gov-plans').textContent = fmt(planner.plans);
      fillList($('gov-agents'), gov.agents, (a) => `${a.id} · ${a.role} · ${a.enabled && !a.revoked ? 'abilitato' : a.revoked ? 'REVOCATO' : 'disattivato'} · ${a.status} · permessi ${a.permissions.length} · attivita ${a.activityCount}`);
      fillList($('gov-activity'), gov.activity || [], (e) => `${new Date(e.ts).toLocaleTimeString('it-IT')} · [${e.type}] ${e.target || ''}${e.reason ? ' · ' + e.reason : ''}`);
    } catch (err) {
      setBadge($('gov-badge'), false, 'ONLINE', 'OFFLINE');
    }
  }

  async function refreshAll() {
    if (panelsInFlight) return;
    panelsInFlight = true;
    try {
      await Promise.allSettled([refreshAi(), refreshOrchestrator(), refreshTools(), refreshMonitoring(), refreshGovernance()]);
    } finally {
      panelsInFlight = false;
    }
  }
})();
