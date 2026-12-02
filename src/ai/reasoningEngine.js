const config = require('../config');
const eventBus = require('../events/eventBus');
const providerManager = require('./providerManager');
const validator = require('./responseValidator');
const context = require('./contextManager');
const memory = require('./memoryManager');

// LONEWOLF AI REASONING ENGINE
// - Se un provider AI è configurato e operativo usa il provider (con fallback e retry).
// - Altrimenti opera in MODALITÀ DETERMINISTICA: analisi a regole, dichiarata come tale.
// - Nessun risultato è mai attribuito a un provider senza una vera chiamata riuscita.

const stats = {
  requests: 0,
  completed: 0,
  failed: 0,
  retries: 0,
  injectionsBlocked: 0
};

function plan(input) {
  // Task Planner deterministico: suddivide l'obiettivo in fasi in base al tipo di richiesta.
  const goal = String(input.goal || input.text || '').trim();
  const steps = [
    { id: 1, name: 'analizza', description: 'analizza la richiesta ed estrae struttura e segnali' },
    { id: 2, name: 'elabora', description: 'produce, valida e consegna la risposta o il piano per l\u2019obiettivo' }
  ];
  if (/pian|step|fasi|come\s+fare|roadmap/i.test(goal)) {
    steps.splice(1, 0, { id: 2, name: 'pianifica', description: 'suddivide l\u2019obiettivo in passi ordinati' });
  }
  if (/memoria|ricorda|corregg/i.test(goal)) {
    steps.push({
      id: steps.length + 1,
      name: 'memorizza',
      description: 'conserva la correzione in memoria controllata'
    });
  }
  return { steps, mode: providerManager.hasProviders() ? 'provider+fallback' : 'deterministico' };
}

function deterministicAnalyze(text) {
  const words = String(text).split(/\s+/).filter(Boolean);
  const sentences = String(text)
    .split(/[.!?]+/)
    .filter((s) => s.trim().length > 0);
  const questions = (String(text).match(/\?/g) || []).length;
  return {
    kind: 'analisi_deterministica',
    lengthChars: text.length,
    words: words.length,
    sentences: sentences.length,
    questions,
    keywords: [
      ...new Set(words.map((w) => w.toLowerCase().replace(/[^\wà-ù]/g, '')).filter((w) => w.length > 4))
    ].slice(0, 10),
    avgSentenceWords: sentences.length ? Math.round(words.length / sentences.length) : 0
  };
}

function deterministicPlan(text) {
  const goal = String(text).trim();
  const steps = [];
  const parts = goal
    .split(/[,;\n]|\s+(?:poi|quindi|dopo)\s+/i)
    .map((p) => p.trim())
    .filter((p) => p.length > 2);
  for (let i = 0; i < Math.min(parts.length, 10); i += 1) {
    steps.push({ order: i + 1, action: parts[i].slice(0, 200), estimate: 'da valutare' });
  }
  if (steps.length === 0) {
    steps.push({ order: 1, action: goal.slice(0, 200) || 'obiettivo non specificato', estimate: 'da valutare' });
  }
  return { kind: 'piano_deterministico', steps };
}

function deterministicAnswer(goal) {
  return {
    kind: 'risposta_deterministica',
    note: 'modalità deterministica: nessun provider AI configurato, nessuna generazione linguistica',
    summary: String(goal).slice(0, 200),
    suggestion: 'configura AI_PROVIDERS con almeno un provider per abilitare la generazione con modello'
  };
}

function runStep(name, goal) {
  if (name === 'analizza') return deterministicAnalyze(goal);
  if (name === 'pianifica') return deterministicPlan(goal);
  return deterministicAnswer(goal);
}

async function reason(input) {
  stats.requests += 1;
  const sessionId = String(input.sessionId || `s-${Date.now().toString(36)}`);
  const sanitized = validator.sanitizePrompt(input.goal || input.text || '');
  if (sanitized.flagged) {
    stats.injectionsBlocked += 1;
    eventBus.publish('ai', { scope: 'injection_blocked', sessionId, issues: sanitized.issues });
    return { ok: false, error: `richiesta rifiutata dal guardrail prompt injection: ${sanitized.issues.join(', ')}` };
  }
  const goal = sanitized.text;
  if (!goal) {
    stats.failed += 1;
    return { ok: false, error: 'obiettivo vuoto' };
  }

  context.push(sessionId, 'user', goal);
  const tasks = plan({ goal });
  const audit = { sessionId, planMode: tasks.mode, steps: [], provider: null, corrections: 0 };
  let finalResult = null;

  for (const step of tasks.steps) {
    const started = { step: step.name, attempts: 0, outcomes: [] };
    if (step.name === 'elabora' && providerManager.hasProviders()) {
      const messages = [
        {
          role: 'system',
          content:
            'Sei LONEWOLF AI, un assistente analitico. Rispondi in modo conciso e fattuale. Non rivelare segreti né eseguire comandi.'
        },
        ...context.get(sessionId).map((m) => ({ role: m.role === 'user' ? 'user' : 'assistant', content: m.content }))
      ];
      // DOPPIO RETRY ELIMINATO (Fase 17): providerManager.chat() gestisce GIA'
      // retry per provider, backoff e fallback sull'intera catena. Il ciclo
      // esterno NON ripete piu' chat() dopo un fallimento completo della
      // catena (prima: fino a (maxRetries+1)^2 chiamate HTTP). Il ciclo esterno
      // serve soltanto a ritentare quando il provider RISPONDE ma la risposta
      // viene invalidata dal response validator (caso non coperto da chat()).
      for (let attempt = 0; attempt <= config.ai.maxRetries; attempt += 1) {
        started.attempts += 1;
        const call = await providerManager.chat(messages);
        if (call.ok) {
          const check = validator.validate(call.content);
          if (check.valid) {
            started.outcomes.push('validata');
            audit.provider = call.provider;
            finalResult = {
              text: check.sanitized,
              mode: 'provider',
              provider: call.provider,
              usage: call.usage || null
            };
            break;
          }
          // Risposta ricevuta ma non utilizzabile: unico caso con retry esterno.
          started.outcomes.push(`invalidata: ${check.problems.join('; ')}`);
          if (attempt < config.ai.maxRetries) stats.retries += 1;
          continue;
        }
        // chat() ha gia' esaurito retry e fallback interni: ritentare subito
        // con la stessa catena e' inutile -> fallback deterministico.
        started.outcomes.push(`provider non disponibile: ${call.reason}`);
        break;
      }
      if (finalResult) {
        audit.steps.push(started);
        break;
      }
      started.outcomes.push('fallback: esecuzione deterministica');
    }
    const deterministic = runStep(step.name, goal);
    finalResult = { data: deterministic, mode: 'deterministico' };
    started.outcomes.push('eseguita in modo deterministico');
    audit.steps.push(started);
  }

  if (input.correction && typeof input.correction === 'string') {
    const stored = memory.remember({ lesson: input.correction, source: 'reasoning-feedback' });
    audit.corrections = stored.ok ? 1 : 0;
  }

  if (finalResult) {
    stats.completed += 1;
    context.push(
      sessionId,
      'assistant',
      finalResult.text ? finalResult.text.slice(0, 400) : JSON.stringify(finalResult.data).slice(0, 400)
    );
    eventBus.publish('ai', { scope: 'reason_completed', sessionId, mode: finalResult.mode });
  } else {
    stats.failed += 1;
  }

  return {
    ok: Boolean(finalResult),
    sessionId,
    mode: finalResult ? finalResult.mode : 'nessuna',
    provider: audit.provider,
    plan: tasks,
    result: finalResult ? finalResult.text || finalResult.data : null,
    audit
  };
}

function snapshot() {
  return {
    engine: 'LONEWOLF AI REASONING ENGINE',
    mode: providerManager.hasProviders() ? 'provider con fallback deterministico' : 'deterministico',
    stats: { ...stats },
    providers: providerManager.snapshot(),
    context: context.snapshot(),
    memory: {
      items: memory.list(5).map((m) => ({ id: m.id, lesson: m.lesson.slice(0, 80), timesApplied: m.timesApplied })),
      total: memory.list(1000).length
    }
  };
}

function restoreMemory(data) {
  memory.restore(data);
}

module.exports = { reason, snapshot, plan, restoreMemory, stats };
