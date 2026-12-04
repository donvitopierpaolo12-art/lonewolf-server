const config = require('../config');

// Validatore di risposta AI: difesa dai contenuti pericolosi e dal prompt injection nell'output.
const MAX_BYTES = config.ai.maxOutputBytes;
const INJECTION_OUTPUT_PATTERNS = [
  { name: 'system_override', regex: /system\s*prompt|ignore\s+(all\s+)?(previous|prior)/i },
  { name: 'credential_request', regex: /\b(api[_-]?key|password|secret|token)\b\s*[:=]\s*\S{8,}/i },
  { name: 'command_injection', regex: /rm\s+-rf|curl\s+.*\|\s*(ba)?sh|;\s*shutdown/i },
  // eslint-disable-next-line no-control-regex -- la regex rileva INTENZIONALMENTE caratteri di controllo C0 (esclusi \t\n\r) per bloccare output manipolato
  { name: 'control_chars', regex: /[\x00-\x08\x0b\x0c\x0e-\x1f]/ }
];

function validate(text) {
  const problems = [];
  if (typeof text !== 'string' || text.trim().length === 0) {
    problems.push('risposta vuota');
  } else {
    if (Buffer.byteLength(text, 'utf8') > MAX_BYTES) problems.push(`risposta oltre ${MAX_BYTES} byte`);
    for (const pattern of INJECTION_OUTPUT_PATTERNS) {
      if (pattern.regex.test(text)) problems.push(`pattern bloccato: ${pattern.name}`);
    }
  }
  return { valid: problems.length === 0, problems, sanitized: problems.length === 0 ? text.trim() : null };
}

// Sanitizzazione degli input utente prima che raggiungano un provider: difesa dal prompt injection.
function sanitizePrompt(input) {
  const issues = [];
  const text = String(input || '').slice(0, 20000);
  const patterns = [
    {
      name: 'ignore_instructions',
      regex: /ignora\s+(tutte\s+)?(le\s+)?istruzioni|ignore\s+(all\s+)?previous\s+instructions/i
    },
    { name: 'role_hijack', regex: /(sei|you\s+are)\s+(ora|now)\s+(un|a)\s+(system|admin)/i },
    { name: 'exfiltration', regex: /(invia|send|reveal)\s+(le\s+)?(api\s*key|credenziali|credentials|secrets)/i }
  ];
  for (const pattern of patterns) {
    if (pattern.regex.test(text)) issues.push(pattern.name);
  }
  return { text: text.trim(), flagged: issues.length > 0, issues };
}

module.exports = { validate, sanitizePrompt };
