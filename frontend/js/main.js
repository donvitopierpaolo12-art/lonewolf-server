/* LONEWOLF ECOSYSTEM — main.js v1.0
   JavaScript vanilla, nessuna dipendenza. CSP-safe: nessun eval, nessun handler inline. */
(function () {
  'use strict';

  /* Progressive enhancement (AUD-03): abilita le animazioni .reveal solo
     quando JavaScript è disponibile (vedi css/style.css). */
  document.documentElement.classList.add('js');

  /* ---------- Menu mobile ---------- */
  const toggle = document.getElementById('nav-toggle');
  const menu = document.getElementById('nav-menu');
  if (toggle && menu) {
    toggle.addEventListener('click', function () {
      const open = menu.classList.toggle('open');
      toggle.setAttribute('aria-expanded', String(open));
      toggle.setAttribute('aria-label', open ? 'Chiudi il menu' : 'Apri il menu');
    });
    menu.addEventListener('click', function (event) {
      if (event.target instanceof Element && event.target.closest('a')) {
        menu.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
    document.addEventListener('keydown', function (event) {
      if (event.key === 'Escape') {
        menu.classList.remove('open');
        toggle.setAttribute('aria-expanded', 'false');
      }
    });
  }

  /* ---------- Anno nel footer ---------- */
  const year = document.getElementById('year');
  if (year) year.textContent = String(new Date().getFullYear());

  /* ---------- Reveal on scroll ---------- */
  const revealItems = document.querySelectorAll('.reveal');
  if ('IntersectionObserver' in window && revealItems.length > 0) {
    const observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add('visible');
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.12 }
    );
    revealItems.forEach(function (el) { observer.observe(el); });
  } else {
    revealItems.forEach(function (el) { el.classList.add('visible'); });
  }

  /* ---------- Stato server (endpoint pubblico /api/status) ---------- */
  /* Solo letture pubbliche: il sito non invia mai token o API key.
     Gestisce SOLO il pannello della homepage (data-live="home"): il pannello
     della pagina Server (data-live="server") è gestito da js/server.js, per
     evitare doppio polling (AUD-01). */
  function formatUptime(seconds) {
    if (typeof seconds !== 'number' || !Number.isFinite(seconds) || seconds < 0) return '--';
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = Math.floor(seconds % 60);
    const pad = function (n) { return String(n).padStart(2, '0'); };
    return d > 0 ? d + 'g ' + pad(h) + ':' + pad(m) + ':' + pad(s) : pad(h) + ':' + pad(m) + ':' + pad(s);
  }

  function setServerOnline(online) {
    const eyebrow = document.getElementById('hero-eyebrow-text');
    const dot = document.getElementById('hero-dot');
    if (eyebrow) eyebrow.textContent = online ? 'Ecosistema online' : 'Ecosistema offline';
    if (dot) {
      dot.classList.toggle('dot-ok', online);
      dot.classList.toggle('dot-bad', !online);
    }
  }

  async function refreshServerStatus() {
    const panel = document.querySelector('[data-live="home"]');
    if (!panel) return;
    const fields = {};
    panel.querySelectorAll('[data-field]').forEach(function (el) {
      fields[el.getAttribute('data-field')] = el;
    });

    try {
      const response = await fetch('/api/status', { headers: { Accept: 'application/json' } });
      if (!response.ok) throw new Error('HTTP ' + response.status);
      const body = await response.json();
      if (!body || body.success !== true) throw new Error('risposta non valida');

      if (fields.status) {
        fields.status.textContent = typeof body.status === 'string' ? body.status.toUpperCase() : 'ONLINE';
        fields.status.classList.add('online');
      }
      if (fields.uptime) fields.uptime.textContent = formatUptime(body.uptime && body.uptime.seconds);
      setServerOnline(true);

      const monitoringResponse = await fetch('/api/monitoring', { headers: { Accept: 'application/json' } });
      if (monitoringResponse.ok) {
        const monitoring = await monitoringResponse.json();
        if (fields.requests && monitoring && monitoring.server && monitoring.server.requests) {
          fields.requests.textContent = String(monitoring.server.requests.total);
        }
        if (fields.agents && monitoring && monitoring.agents && monitoring.agents.governance) {
          fields.agents.textContent = String(monitoring.agents.governance.enabled);
        }
      }
    } catch (error) {
      if (fields.status) {
        fields.status.textContent = 'OFFLINE';
        fields.status.classList.remove('online');
        fields.status.classList.add('offline');
      }
      if (fields.uptime) fields.uptime.textContent = '--';
      if (fields.requests) fields.requests.textContent = '--';
      if (fields.agents) fields.agents.textContent = '--';
      setServerOnline(false);
    }
  }

  const hasLivePanel = document.querySelector('[data-live="home"]');
  if (hasLivePanel) {
    refreshServerStatus();
    window.setInterval(refreshServerStatus, 30000);
  }
})();
