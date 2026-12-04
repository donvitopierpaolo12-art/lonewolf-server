const persist = require('../persist/stateStore');

// MULTI-AGENT CROSS-REVIEW (Fase 15.3): revisione incrociata strutturata dei
// risultati tra agenti, con arbitro obbligatorio in caso di disaccordo.
//
// - Primo agente: esegue il task (executor).
// - Secondo agente: verifica INDIPENDENTEMENTE il risultato (reviewer) — un
//   agente NON puo revisionare la propria esecuzione.
// - Terzo agente (arbitro): interviene solo in caso di disaccordo.
//
// Classificazioni ammesse: 'Verified' | 'Partially verified' | 'Unverified' |
// 'Contradictory' | 'Rejected'.
// NON e considerato verificato un risultato solo perche un agente lo dichiara
// corretto: la classificazione 'Verified' richiede EVIDENZE concrete.
// Tutte le revisioni sono conservate (audit) e persistite.

const CLASSIFICATIONS = ['Verified', 'Partially verified', 'Unverified', 'Contradictory', 'Rejected'];

const reviews = new Map(); // reviewId -> review
const byTask = new Map(); // taskId -> [reviewId]
const arbitrations = new Map(); // taskId -> arbitration
const history = []; // audit append-only (cap 100)
let seq = 0;

function pushHistory(entry) {
  history.unshift(entry);
  if (history.length > 100) history.pop();
}

function isValidId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 100;
}

// Submit di una revisione indipendente. Il reviewer deve essere DIVERSO
// dall'executor (autoverifica bloccata). 'Verified' senza evidenze e rifiutato.
function submitReview({
  taskId,
  executorId,
  reviewerId,
  classification,
  motivation = '',
  evidences = [],
  resultDigest = '',
  errors = []
}) {
  seq += 1;
  const reviewId = `REV-${seq.toString(36)}-${Date.now().toString(36)}`;
  if (!isValidId(taskId) || !isValidId(executorId) || !isValidId(reviewerId)) {
    return { ok: false, reason: 'taskId, executorId o reviewerId mancanti o non validi' };
  }
  if (executorId === reviewerId) {
    pushHistory({
      ts: new Date().toISOString(),
      type: 'review_denied',
      taskId,
      reviewerId,
      reason: 'autoverifica bloccata'
    });
    return { ok: false, reason: 'un agente non puo revisionare la propria esecuzione' };
  }
  // Il revisore deve essere un agente reale, registrato e abilitato in
  // governance: un revisore disabilitato, revocato o inesistente non e un
  // verificatore indipendente valido (fail-closed).
  const governance = require('./governance'); // lazy: evita il ciclo con stateStore
  if (!governance.isEnabled(reviewerId)) {
    pushHistory({
      ts: new Date().toISOString(),
      type: 'review_denied',
      taskId,
      reviewerId,
      reason: 'reviewer non disponibile o non autorizzato'
    });
    return { ok: false, reason: 'reviewer non disponibile o non autorizzato in governance' };
  }
  if (!CLASSIFICATIONS.includes(classification)) {
    return { ok: false, reason: `classificazione "${classification}" non valida` };
  }
  if (classification === 'Verified' && (!Array.isArray(evidences) || evidences.length === 0)) {
    return { ok: false, reason: 'classificazione "Verified" richiede almeno una evidenza concreta' };
  }
  const review = {
    id: reviewId,
    taskId,
    executorId,
    reviewerId,
    classification,
    motivation: String(motivation || '').slice(0, 500),
    evidences: Array.isArray(evidences) ? evidences.map((e) => String(e).slice(0, 300)).slice(0, 10) : [],
    errors: Array.isArray(errors) ? errors.map((e) => String(e).slice(0, 300)).slice(0, 10) : [],
    resultDigest: String(resultDigest || '').slice(0, 200),
    ts: new Date().toISOString()
  };
  reviews.set(reviewId, review);
  if (!byTask.has(taskId)) byTask.set(taskId, []);
  byTask.get(taskId).push(reviewId);
  pushHistory({ ts: review.ts, type: 'review_submitted', taskId, reviewId, reviewerId, classification });
  persist.saveSoon();
  return { ok: true, reviewId, classification };
}

// Esito consolidato per un task: accordo -> classificazione condivisa;
// disaccordo -> stato "conflict" e arbitraggio richiesto.
function verdictFor(taskId) {
  const ids = byTask.get(String(taskId || ''));
  if (!ids || ids.length === 0) return { status: 'unreviewed' };
  const taskReviews = ids.map((id) => reviews.get(id)).filter(Boolean);
  const arbitration = arbitrations.get(String(taskId));
  if (arbitration) {
    return {
      status: 'arbitrated',
      classification: arbitration.classification,
      arbiter: arbitration.arbiterId,
      ts: arbitration.ts
    };
  }
  const unique = [...new Set(taskReviews.map((r) => r.classification))];
  if (unique.length === 1) {
    return { status: 'agreed', classification: unique[0], reviews: taskReviews.length };
  }
  return { status: 'conflict', positions: unique, reviews: taskReviews.length, requiresArbitration: true };
}

// Arbitraggio: consentito solo mentre il task e in conflitto; l'arbitro deve
// essere diverso dai reviewer in disaccordo e motivare la decisione.
function arbitrate({ taskId, arbiterId, classification, motivation = '' }) {
  if (!isValidId(taskId) || !isValidId(arbiterId)) return { ok: false, reason: 'taskId o arbiterId non validi' };
  if (!CLASSIFICATIONS.includes(classification))
    return { ok: false, reason: `classificazione "${classification}" non valida` };
  const current = verdictFor(taskId);
  if (current.status !== 'conflict') {
    return { ok: false, reason: `arbitraggio non richiesto (stato: "${current.status}")` };
  }
  const ids = byTask.get(taskId) || [];
  const involvedReviewers = new Set(
    ids
      .map((id) => reviews.get(id))
      .filter(Boolean)
      .map((r) => r.reviewerId)
  );
  if (involvedReviewers.has(arbiterId)) {
    return { ok: false, reason: 'l\u2019arbitro non puo essere uno dei reviewer in disaccordo' };
  }
  const arbitration = {
    taskId,
    arbiterId,
    classification,
    motivation: String(motivation || '').slice(0, 500),
    ts: new Date().toISOString()
  };
  arbitrations.set(taskId, arbitration);
  pushHistory({ ts: arbitration.ts, type: 'arbitrated', taskId, arbiterId, classification });
  persist.saveSoon();
  return { ok: true, taskId, classification };
}

// Arbitraggio AUTOMATICO da terzo agente (Fase 15.3): eseguibile solo dal
// sistema (orchestrator, lato server) — nessun client o agente puo invocarlo
// direttamente per influenzare il verdetto. L'arbitro deve essere un agente
// abilitato e diverso dai reviewer in disaccordo. Il controllo amministrativo
// (arbitrate via HTTP admin) resta disponibile e invariato.
function agentArbitrate({ taskId, arbiterId, classification, motivation = '' }) {
  const governance = require('./governance'); // lazy
  if (!governance.isEnabled(arbiterId)) {
    pushHistory({
      ts: new Date().toISOString(),
      type: 'arbitration_denied',
      taskId,
      arbiterId,
      reason: 'arbitro non disponibile o non autorizzato'
    });
    return { ok: false, reason: 'arbitro non disponibile o non autorizzato in governance' };
  }
  return arbitrate({ taskId, arbiterId, classification, motivation });
}

function reviewsFor(taskId) {
  const ids = byTask.get(String(taskId || '')) || [];
  return ids.map((id) => ({ ...reviews.get(id) })).filter(Boolean);
}

function snapshot() {
  const counts = {};
  for (const c of CLASSIFICATIONS) counts[c] = 0;
  for (const review of reviews.values()) counts[review.classification] += 1;
  return {
    crossReview: 'LONEWOLF CROSS-REVIEW',
    classifications: CLASSIFICATIONS,
    totalReviews: reviews.size,
    byClassification: counts,
    openConflicts: [...byTask.keys()].filter((taskId) => verdictFor(taskId).status === 'conflict').length,
    arbitrations: arbitrations.size,
    history: history.slice(0, 20)
  };
}

function collect() {
  return {
    reviews: [...reviews.values()],
    arbitrations: [...arbitrations.values()],
    history: history.slice(0, 100),
    seq
  };
}

function restore(data) {
  if (!data || !Array.isArray(data.reviews)) return;
  for (const item of data.reviews) {
    if (
      item &&
      isValidId(item.taskId) &&
      isValidId(item.executorId) &&
      isValidId(item.reviewerId) &&
      CLASSIFICATIONS.includes(item.classification) &&
      !reviews.has(item.id) &&
      reviews.size < 500
    ) {
      const review = {
        id: String(item.id),
        taskId: item.taskId,
        executorId: item.executorId,
        reviewerId: item.reviewerId,
        classification: item.classification,
        motivation: String(item.motivation || '').slice(0, 500),
        evidences: Array.isArray(item.evidences) ? item.evidences.map((e) => String(e).slice(0, 300)).slice(0, 10) : [],
        errors: Array.isArray(item.errors) ? item.errors.map((e) => String(e).slice(0, 300)).slice(0, 10) : [],
        resultDigest: String(item.resultDigest || '').slice(0, 200),
        ts: typeof item.ts === 'string' ? item.ts : new Date().toISOString()
      };
      reviews.set(review.id, review);
      if (!byTask.has(review.taskId)) byTask.set(review.taskId, []);
      byTask.get(review.taskId).push(review.id);
      if (Number.isFinite(Number(data.seq)) && Number(data.seq) > seq) seq = Math.floor(Number(data.seq));
    }
  }
  if (Array.isArray(data.arbitrations)) {
    for (const item of data.arbitrations) {
      if (
        item &&
        isValidId(item.taskId) &&
        isValidId(item.arbiterId) &&
        CLASSIFICATIONS.includes(item.classification)
      ) {
        arbitrations.set(item.taskId, {
          taskId: item.taskId,
          arbiterId: item.arbiterId,
          classification: item.classification,
          motivation: String(item.motivation || '').slice(0, 500),
          ts: typeof item.ts === 'string' ? item.ts : new Date().toISOString()
        });
      }
    }
  }
  if (Array.isArray(data.history)) {
    for (const item of data.history) {
      if (item && typeof item.ts === 'string' && history.length < 100) history.push(item);
    }
    history.sort((a, b) => (a.ts < b.ts ? 1 : -1));
  }
}

persist.registerCollector('crossReview', collect);
persist.registerValidator('crossReview', (data) => Boolean(data && Array.isArray(data.reviews)));

module.exports = {
  submitReview,
  verdictFor,
  arbitrate,
  agentArbitrate,
  reviewsFor,
  snapshot,
  collect,
  restore,
  CLASSIFICATIONS
};
