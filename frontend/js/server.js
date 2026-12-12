/* LONEWOLF ECOSYSTEM — server.js (pagina Server)
   Dati live da endpoint PUBBLICI di sola lettura. Nessuna credenziale. */
(function () {
  'use strict';

  function setDot(id, online) {
    const dot = document.getElementById(id);
    if (!dot) return;
    dot.classList.toggle('dot-ok', online);
    dot.classList.toggle('dot-bad', !online);
  }

  function setText(field, value) {
    if (field) field.textContent = value;
  }

  function markOffline(fields) {
    ['status', 'uptime', 'requests', 'agents', 'sse', 'alerts'].forEach(function (name) {
      if (fields[name]) {
        fields[name].textContent = name === 'status' ? 'OFFLINE' : '--';
        if (name === 'status') {
          fields[name].classList.remove('online');
          fields[name].classList.add('offline');
        }
      }
    });
    setDot('server-dot', false);
    const eyebrow = document.getElementById('server-eyebrow');
    if (eyebrow) eyebrow.textContent = 'Server non raggiungibile';
    const error = document.getElementById('server-error');
    if (error) {
      error.hidden = false;
      error.textContent =
        'Impossibile contattare le API pubbliche di LONEWOLF SERVER. Verifica che il backend sia in esecuzione (npm start).';
    }
  }

  async function refresh() {
    const panel = document.querySelector('[data-live="server"]');
    if (!panel) return;
    const fields = {};
    panel.querySelectorAll('[data-field]').forEach(function (el) {
      fields[el.getAttribute('data-field')] = el;
    });
    const details = document.querySelectorAll('#server-details [data-field]');
    details.forEach(function (el) {
      fields[el.getAttribute('data-field')] = el;
    });

    try {
      const statusResponse = await fetch('/api/status', { headers: { Accept: 'application/json' } });
      if (!statusResponse.ok) throw new Error('HTTP ' + statusResponse.status);
      const status = await statusResponse.json();
      if (!status || status.success !== true) throw new Error('risposta non valida');

      setDot('server-dot', true);
      const eyebrow = document.getElementById('server-eyebrow');
      if (eyebrow) eyebrow.textContent = 'Backend online';

      setText(fields.status, typeof status.status === 'string' ? status.status.toUpperCase() : 'ONLINE');
      if (fields.status) {
        fields.status.classList.remove('offline');
        fields.status.classList.add('online');
      }
      setText(
        fields.uptime,
        status.uptime && typeof status.uptime.seconds === 'number' ? formatUptime(status.uptime.seconds) : '--'
      );

      const monitoringResponse = await fetch('/api/monitoring', { headers: { Accept: 'application/json' } });
      if (monitoringResponse.ok) {
        const monitoring = await monitoringResponse.json();
        setText(
          fields.requests,
          monitoring && monitoring.server && monitoring.server.requests
            ? String(monitoring.server.requests.total)
            : '--'
        );
        setText(
          fields.sse,
          monitoring && monitoring.server && typeof monitoring.server.sseClients === 'number'
            ? String(monitoring.server.sseClients)
            : '--'
        );
        setText(
          fields.agents,
          monitoring && monitoring.agents && monitoring.agents.governance
            ? String(monitoring.agents.governance.enabled)
            : '--'
        );
        setText(
          fields.alerts,
          monitoring && monitoring.alerts && typeof monitoring.alerts.activeCount === 'number'
            ? String(monitoring.alerts.activeCount)
            : '--'
        );
      }
    } catch (error) {
      markOffline(fields);
    }
  }

  function formatUptime(seconds) {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = Math.floor(seconds % 60);
    const pad = function (n) { return String(n).padStart(2, '0'); };
    return d > 0 ? d + 'g ' + pad(h) + ':' + pad(m) + ':' + pad(s) : pad(h) + ':' + pad(m) + ':' + pad(s);
  }

  refresh();
  window.setInterval(refresh, 30000);
})();
