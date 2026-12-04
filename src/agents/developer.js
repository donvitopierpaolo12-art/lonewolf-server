// LONEWOLF DEVELOPER: analisi del codice, individuazione di bug e proposte di correzione (deterministico).

function analyze(payload) {
  const code = String(payload.input || payload.description || '');
  const findings = [];
  const rules = [
    {
      rule: 'eval_usato',
      regex: /\beval\s*\(/,
      severity: 'alta',
      fix: 'sostituire eval con parsing esplicito (JSON.parse o parser dedicato)'
    },
    {
      rule: 'nuova_funzione',
      regex: /new\s+Function\s*\(/,
      severity: 'alta',
      fix: 'evitare costruzione dinamica di funzioni da stringhe'
    },
    { rule: 'equal_debole', regex: /[^=!<>]==[^=]/, severity: 'media', fix: 'usare === invece di ==' },
    { rule: 'var_dichiarazione', regex: /\bvar\s+\w+/, severity: 'bassa', fix: 'usare const/let al posto di var' },
    {
      rule: 'console_in_produzione',
      regex: /console\.(log|debug)\(/,
      severity: 'bassa',
      fix: 'rimuovere o sostituire con logging strutturato'
    },
    {
      rule: 'catch_vuoto',
      regex: /catch\s*\([^)]*\)\s*\{\s*\}/,
      severity: 'media',
      fix: 'gestire o registrare l\u2019errore nel catch'
    },
    {
      rule: 'todo_marker',
      regex: /\bTODO\b|FIXME\b/,
      severity: 'info',
      fix: 'completare o tracciare il lavoro in sospeso'
    }
  ];
  for (const rule of rules) {
    const matches = code.match(new RegExp(rule.regex.source, 'g'));
    if (matches) {
      findings.push({ rule: rule.rule, severity: rule.severity, occurrences: matches.length, proposedFix: rule.fix });
    }
  }
  return {
    agent: 'developer',
    findings,
    analyzedChars: code.length,
    verdict:
      findings.length === 0
        ? 'nessun pattern problematico rilevato con le regole disponibili'
        : `${findings.length} osservazioni`
  };
}

module.exports = { analyze };
