// LONEWOLF RESEARCHER: verifica di affidabilità delle informazioni fornite (deterministico).

function analyze(payload) {
  const text = String(payload.input || payload.description || '');
  const claims = text
    .split(/[.\n]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 20)
    .slice(0, 10);
  const scored = claims.map((claim) => {
    const signals = [];
    let score = 50;
    if (/\b(secondo|fonte|study|studio|dati|report|ufficiale)\b/i.test(claim)) {
      score += 20;
      signals.push('riferimento a fonte');
    }
    if (/\b(credito|secondo me|probabilmente|forse|pare)\b/i.test(claim)) {
      score -= 15;
      signals.push('linguaggio speculativo');
    }
    if (/\d{4}\b/.test(claim)) {
      score += 10;
      signals.push('riferimento temporale esplicito');
    }
    if (/(!{2,}|\bsempre\b|\bmai\b|\btutti\b)/i.test(claim)) {
      score -= 10;
      signals.push('assolutismo non verificato');
    }
    return {
      claim: claim.slice(0, 200),
      reliability: Math.max(0, Math.min(100, score)),
      signals
    };
  });
  const avg = scored.length ? Math.round(scored.reduce((a, c) => a + c.reliability, 0) / scored.length) : null;
  return {
    agent: 'researcher',
    claims: scored,
    averageReliability: avg,
    disclaimer: 'valutazione euristica deterministica; non sostituisce verifica su fonti primarie'
  };
}

module.exports = { analyze };
