// LONEWOLF ANALYST: analisi dei dati e ricerca di anomalie (deterministico).

function analyze(payload) {
  const text = String(payload.input || payload.description || '');
  const words = text.split(/\s+/).filter(Boolean);
  const numbers = (text.match(/-?\d+(\.\d+)?/g) || []).map(Number);
  const uniqueRatio = words.length ? new Set(words.map((w) => w.toLowerCase())).size / words.length : 0;
  const anomalies = [];
  if (uniqueRatio < 0.3 && words.length > 20) anomalies.push('ripetitività elevata: possibile testo duplicato o spam');
  if (numbers.length > 0) {
    const sorted = [...numbers].sort((a, b) => a - b);
    const median = sorted[Math.floor(sorted.length / 2)];
    const outliers = numbers.filter((n) => Math.abs(n - median) > median * 5 && median !== 0);
    if (outliers.length > 0) anomalies.push(`${outliers.length} valori numerici anomali rispetto alla mediana`);
  }
  if (text.length > 0 && text === text.toUpperCase() && /[A-Z]{10,}/.test(text))
    anomalies.push('testo tutto in maiuscolo: possibile anomalia di forma');
  return {
    agent: 'analyst',
    stats: {
      chars: text.length,
      words: words.length,
      numbers: numbers.length,
      uniqueRatio: Math.round(uniqueRatio * 100) / 100
    },
    anomalies,
    confidence: words.length > 0 ? 0.6 : 0.2
  };
}

module.exports = { analyze };
