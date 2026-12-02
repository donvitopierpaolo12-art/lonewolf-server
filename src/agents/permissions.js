const ROLES = {
  core: {
    name: 'LONEWOLF CORE',
    description: 'Coordinamento generale, pianificazione, distribuzione dei compiti e salute operativa',
    permissions: [
      'read_metrics',
      'read_security_snapshot',
      'request_containment',
      'query_guard_integrity',
      'assign_tasks',
      'log_activity'
    ]
  },
  guard: {
    name: 'LONEWOLF GUARD',
    description: 'Analisi degli eventi di sicurezza, rilevamento anomalie e tentativi ripetuti',
    permissions: [
      'read_security_events',
      'log_activity',
      'report_to_core'
    ]
  },
  analyst: {
    name: 'LONEWOLF ANALYST',
    description: 'Analisi dei dati, ricerca di anomalie e valutazione delle informazioni',
    permissions: ['read_task_payload', 'reply_to_core', 'log_activity']
  },
  developer: {
    name: 'LONEWOLF DEVELOPER',
    description: 'Analisi del codice, individuazione di bug e proposte di correzione',
    permissions: ['read_task_payload', 'reply_to_core', 'log_activity']
  },
  researcher: {
    name: 'LONEWOLF RESEARCHER',
    description: 'Raccolta informazioni, analisi delle fonti e verifica di affidabilità',
    permissions: ['read_task_payload', 'reply_to_core', 'log_activity']
  },
  planner: {
    name: 'LONEWOLF PLANNER',
    description: 'Organizzazione dei task, gestione delle priorità e pianificazione multi-step',
    permissions: ['read_task_payload', 'reply_to_core', 'log_activity']
  }
};

module.exports = { ROLES };
