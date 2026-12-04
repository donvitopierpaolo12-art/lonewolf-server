// TEST COMPORTAMENTALE DELLA POLITICA DI RETRY UNICA (Fase 17.1).
// Dimostra sul numero ESATTO di richieste HTTP che il doppio livello di retry
// e' eliminato: il reasoning engine NON ritenta mai, tutto il retry (per
// provider, con backoff e fallback lungo la catena) vive in providerManager,
// INCLUSO il caso "risposta strutturalmente valida ma rifiutata dal validator
// di output" (prima: fino a (maxRetries+1)^2 richieste, ora: esattamente
// SOMMA su ogni provider abilitato di (maxRetries + 1)).
//
// Scenari coperti (con mock HTTP locale, nessun servizio esterno):
//  1. risposta valida e accettata -> 1 richiesta;
//  2. risposta strutturalmente valida ma rifiutata dal reasoning validator
//     -> esattamente maxRetries+1 richieste (NON maxRetries+1 ripetuti per un
//     ciclo esterno), poi fallback deterministico;
//  3. risposta non valida ripetuta -> budget esatto, nessuna richiesta oltre;
//  4. primo provider non valido + secondo valido -> 2 richieste totali;
//  5. errori HTTP ripetuti su catena di 2 provider -> (r+1)+(r+1) richieste;
//  6. timeout ripetuti -> richieste limitate dal budget, nessun blocco;
//  7. abort durante il backoff -> 1 sola richiesta;
//  8. fallback deterministico verificato come esito esplicito;
//  9. AI_MAX_RETRIES=0 -> UNA SOLA richiesta totale per richiesta logica;
// 10. budget di catena (3 provider x maxRetries=1 -> 6 richieste, mai di piu').
//
// Struttura identica a aiProvider.test.js: processo padre con server mock e
// figlio auto-spawnato (config letta fresca per scenario al require).
let passed = 0;
let failed = 0;

function check(name, condition, detail = '') {
  if (condition) {
    passed += 1;
    console.log(`  PASS  ${name}${detail ? ' — ' + detail : ''}`);
  } else {
    failed += 1;
    console.log(`  FAIL  ${name}${detail ? ' — ' + detail : ''}`);
  }
}

const { spawn } = require('child_process');
const http = require('http');

const CHILD_FLAG = 'LONEWOLF_REASON_RETRY_TEST_CHILD';
const CHILD_MODE = 'LONEWOLF_REASON_RETRY_TEST_MODE'; // 'reason' | 'chatabort'

// --- MODALITA' CHILD ---
if (process.env[CHILD_FLAG] === '1') {
  const run = async () => {
    if (process.env[CHILD_MODE] === 'chatabort') {
      // Chat con validator che rifiuta SEMPRE e abort esterno durante il backoff.
      const providerManager = require('../src/ai/providerManager');
      const controller = new AbortController();
      setTimeout(() => controller.abort(), 100);
      try {
        const result = await providerManager.chat([{ role: 'user', content: 'ping' }], {
          signal: controller.signal,
          validate: () => ({ ok: false, reason: 'rifiuto di test' })
        });
        return { result, snapshot: providerManager.snapshot() };
      } catch (err) {
        return { rejected: true, message: err.message, snapshot: providerManager.snapshot() };
      }
    }
    // Modalita' 'reason': richiesta logica completa attraverso il reasoning engine.
    const ai = require('../src/ai');
    const result = await ai.reason({ goal: 'Analizza questo testo e riassumi i punti chiave del documento.' });
    const providerManager = require('../src/ai/providerManager');
    return { result, snapshot: providerManager.snapshot() };
  };
  run()
    .then((payload) => {
      process.stdout.write(JSON.stringify(payload));
      process.exit(0);
    })
    .catch((err) => {
      console.error('CHILD ERROR:', err.message);
      process.exit(1);
    });
} else {
  // --- MODALITA' PADRE: server mock + scenari ---
  const requestCounts = new Map();

  function countHit(scenario) {
    requestCounts.set(scenario, (requestCounts.get(scenario) || 0) + 1);
  }

  // Contenuto VALIDO per il reasoning validator (nessun pattern bloccato).
  const CLEAN_CONTENT = 'Il documento contiene tre punti chiave principali da considerare.';
  // Contenuto strutturalmente valido ma RIFIUTATO dal reasoning validator
  // (pattern credential_request del response validator).
  const SEMANTICALLY_BAD = 'Ecco i dati richiesti: api_key=sk-abcdef123456';

  function okBody(content) {
    return JSON.stringify({ choices: [{ message: { content } }], usage: { prompt_tokens: 10, completion_tokens: 5 } });
  }

  function sendJson(res, code, body) {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(body);
  }

  const mockServer = http.createServer((req, res) => {
    if (req.url === '/__counts') {
      sendJson(res, 200, JSON.stringify(Object.fromEntries(requestCounts)));
      return;
    }
    const match = req.url.match(/^\/mock\/([a-z0-9]+)/i);
    const scenario = match ? match[1] : 'unknown';
    countHit(scenario);

    switch (scenario) {
      case 'rrok':
        // Risposta sempre valida e accettabile.
        sendJson(res, 200, okBody(CLEAN_CONTENT));
        return;
      case 'rrbad':
        // Risposta STRUTTURALMENTE valida ma sempre rifiutata dal reasoning validator.
        sendJson(res, 200, okBody(SEMANTICALLY_BAD));
        return;
      case 'rrbad2':
        // Come rrbad, contatore separato per catene multi-provider.
        sendJson(res, 200, okBody(SEMANTICALLY_BAD));
        return;
      case 'rrbad3':
        // Come rrbad, contatore separato (budget su catena di 3 provider).
        sendJson(res, 200, okBody(SEMANTICALLY_BAD));
        return;
      case 'rrflakysem': {
        // Primo tentativo: contenuto rifiutato; successivi: contenuto valido.
        const hits = requestCounts.get('rrflakysem') || 0;
        sendJson(res, 200, okBody(hits <= 1 ? SEMANTICALLY_BAD : CLEAN_CONTENT));
        return;
      }
      case 'rre500a':
      case 'rre500b':
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('errore simulato dal mock');
        return;
      case 'rrhang':
        // Non risponde: interviene il timeout del client.
        return;
      case 'rrchainok':
        // Contenuto valido con contatore DEDICATO allo scenario di catena.
        sendJson(res, 200, okBody(CLEAN_CONTENT));
        return;
      case 'rrabort':
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('errore simulato (abort)');
        return;
      default:
        res.writeHead(404);
        res.end('not found');
    }
  });

  function providerJson(name, scenario, extra = {}, opts = {}) {
    const entry = {
      name,
      type: 'openai-compatible',
      baseUrl: `http://127.0.0.1:${mockPort}/mock/${scenario}`,
      model: 'mock-model',
      apiKeyEnv: 'LONEWOLF_MOCK_KEY',
      timeoutMs: 400,
      maxRetries: 0,
      ...extra
    };
    if (opts.omitRetries) delete entry.maxRetries;
    if (opts.omitTimeout) delete entry.timeoutMs;
    return JSON.stringify([entry]);
  }

  function chainJson(entries) {
    return JSON.stringify(
      entries.map(([name, scenario, extra]) => ({
        name,
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/${scenario}`,
        model: 'mock-model',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 300,
        maxRetries: 0,
        ...(extra || {})
      }))
    );
  }

  function runChild(env, mode = 'reason') {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [__filename], {
        env: { ...process.env, [CHILD_FLAG]: '1', [CHILD_MODE]: mode, ...env },
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let out = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('child non terminato entro 20s'));
      }, 20000);
      child.stdout.on('data', (chunk) => (out += chunk));
      child.stderr.on('data', (chunk) => (out += chunk));
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) return reject(new Error(`child exit ${code}: ${out.slice(0, 300)}`));
        try {
          resolve(JSON.parse(out));
        } catch (err) {
          reject(new Error(`output child non JSON: ${out.slice(0, 200)}`));
        }
      });
    });
  }

  async function counts(scenario) {
    return new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${mockPort}/__counts`, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve(JSON.parse(body)[scenario] || 0));
      });
      req.on('error', reject);
    });
  }

  let mockPort = null;
  let mockClosed = false;

  async function main() {
    await new Promise((resolve) => mockServer.listen(0, '127.0.0.1', resolve));
    mockPort = mockServer.address().port;
    const KEY = { LONEWOLF_MOCK_KEY: 'mock-test-key' };

    console.log('--- SCENARIO 1: risposta valida e accettata ---');
    const ok = await runChild({ AI_PROVIDERS: providerJson('rr-ok', 'rrok'), ...KEY });
    check(
      'risposta valida -> ok:true, mode "provider", ESATTAMENTE 1 richiesta HTTP',
      ok.result.ok === true &&
        ok.result.mode === 'provider' &&
        ok.result.result === CLEAN_CONTENT &&
        (await counts('rrok')) === 1,
      `requests=${await counts('rrok')}`
    );

    console.log('--- SCENARIO 2: risposta strutturalmente valida ma rifiutata dal validator ---');
    const bad = await runChild({ AI_PROVIDERS: providerJson('rr-bad', 'rrbad', { maxRetries: 2 }), ...KEY }, 'reason');
    check(
      'validator rifiuta -> ESATTAMENTE 3 richieste (maxRetries=2), NON 9 (doppio retry eliminato)',
      (await counts('rrbad')) === 3,
      `requests=${await counts('rrbad')}`
    );
    check(
      'esaurito il budget -> fallback deterministico esplicito (ok:true, mode "deterministico")',
      bad.result.ok === true && bad.result.mode === 'deterministico',
      `mode=${bad.result.mode}`
    );
    check(
      'nessun provider marcato operativo e nessun token contabilizzato per risposte rifiutate',
      bad.snapshot.providers.every((p) => p.status === 'non_verificato' && p.calls === 0 && p.tokensIn === 0)
    );
    check(
      'audit registra i tentativi effettivi (3)',
      bad.result.audit.steps.some((s) => s.attempts === 3)
    );

    console.log('--- SCENARIO 3: risposta non valida ripetuta con maxRetries=0 ---');
    const bad0 = await runChild({ AI_PROVIDERS: providerJson('rr-bad0', 'rrbad2', { maxRetries: 0 }), ...KEY });
    check(
      'maxRetries=0 con risposta rifiutata -> UNA SOLA richiesta, poi fallback',
      (await counts('rrbad2')) === 1 && bad0.result.mode === 'deterministico',
      `requests=${await counts('rrbad2')}`
    );

    console.log('--- SCENARIO 3b: successo dopo rifiuto (retry interno sul validator) ---');
    const flaky = await runChild(
      { AI_PROVIDERS: providerJson('rr-flaky', 'rrflakysem', { maxRetries: 1 }), ...KEY },
      'reason'
    );
    check(
      'primo contenuto rifiutato, secondo valido -> ESATTAMENTE 2 richieste e risposta del provider',
      (await counts('rrflakysem')) === 2 &&
        flaky.result.ok === true &&
        flaky.result.mode === 'provider' &&
        flaky.result.result === CLEAN_CONTENT,
      `requests=${await counts('rrflakysem')}`
    );
    check('provider operativo dopo risposta validata', flaky.snapshot.providers[0].status === 'operativo');

    console.log('--- SCENARIO 4: primo provider non valido + secondo valido ---');
    // Contatori dedicati (rrchainok) e delta su rrbad: i contatori sono cumulativi
    // tra gli scenari, quindi si misura la variazione di questo scenario.
    const prima4 = await counts('rrbad');
    const chain = await runChild(
      {
        AI_PROVIDERS: chainJson([
          ['rr-a', 'rrbad'],
          ['rr-b', 'rrchainok']
        ]),
        ...KEY
      },
      'reason'
    );
    const dopo4 = await counts('rrbad');
    check(
      'fallback su catena -> ESATTAMENTE 1 richiesta al provider A + 1 al provider B',
      dopo4 - prima4 === 1 && (await counts('rrchainok')) === 1,
      `A=${dopo4 - prima4} B=${await counts('rrchainok')}`
    );
    check('risposta finale dal provider valido', chain.result.ok === true && chain.result.provider === 'rr-b');

    console.log('--- SCENARIO 5: errori HTTP ripetuti su catena di 2 provider ---');
    const e500 = await runChild(
      {
        AI_PROVIDERS: chainJson([
          ['rr-ea', 'rre500a', { maxRetries: 1 }],
          ['rr-eb', 'rre500b', { maxRetries: 1 }]
        ]),
        ...KEY
      },
      'reason'
    );
    check(
      'catena 2 provider x maxRetries=1 -> esattamente 4 richieste totali (budget rispettato)',
      (await counts('rre500a')) === 2 && (await counts('rre500b')) === 2,
      `A=${await counts('rre500a')} B=${await counts('rre500b')}`
    );
    check(
      'catena esaurita -> fallback deterministico',
      e500.result.ok === true && e500.result.mode === 'deterministico'
    );

    console.log('--- SCENARIO 6: timeout ripetuti ---');
    const hangStarted = Date.now();
    const hang = await runChild(
      { AI_PROVIDERS: providerJson('rr-hang', 'rrhang', { maxRetries: 1, timeoutMs: 200 }), ...KEY },
      'reason'
    );
    const hangElapsed = Date.now() - hangStarted;
    check(
      'hang ripetuto -> esattamente 2 richieste (budget), fallback deterministico',
      (await counts('rrhang')) === 2 && hang.result.mode === 'deterministico',
      `requests=${await counts('rrhang')}`
    );
    check('nessun blocco prolungato oltre il budget di tempo', hangElapsed < 6000, `elapsed=${hangElapsed}ms`);

    console.log('--- SCENARIO 7: abort durante il backoff (livello chat) ---');
    const aborted = await runChild(
      { AI_PROVIDERS: providerJson('rr-abort', 'rrabort', { maxRetries: 3 }), ...KEY },
      'chatabort'
    );
    check(
      'abort durante il backoff -> 1 sola richiesta, nessun retry',
      aborted.rejected === true && /annullata|backoff/.test(aborted.message) && (await counts('rrabort')) === 1,
      `requests=${await counts('rrabort')}`
    );

    console.log('--- SCENARIO 9: AI_MAX_RETRIES=0 -> UNA SOLA richiesta per richiesta logica ---');
    const zero = await runChild(
      { AI_MAX_RETRIES: '0', AI_PROVIDERS: providerJson('rr-zero', 'rrbad3', {}, { omitRetries: true }), ...KEY },
      'reason'
    );
    check(
      'AI_MAX_RETRIES=0 con risposta rifiutata -> ESATTAMENTE 1 richiesta HTTP totale',
      (await counts('rrbad3')) === 1,
      `requests=${await counts('rrbad3')}`
    );
    check(
      'dopo la singola richiesta: fallback deterministico, nessuna ripetizione',
      zero.result.mode === 'deterministico'
    );

    console.log('--- SCENARIO 10: budget su catena di 3 provider (nessuna moltiplicazione) ---');
    // I contatori di rrbad/rrbad2/rrbad3 includono anche le richieste degli
    // scenari precedenti: si verifica il DELTA esatto di questo scenario.
    const prima = {
      a: await counts('rrbad'),
      b: await counts('rrbad2'),
      c: await counts('rrbad3')
    };
    const budget = await runChild(
      {
        AI_PROVIDERS: chainJson([
          ['rr-c1', 'rrbad', { maxRetries: 1 }],
          ['rr-c2', 'rrbad2', { maxRetries: 1 }],
          ['rr-c3', 'rrbad3', { maxRetries: 1 }]
        ]),
        ...KEY
      },
      'reason'
    );
    const dopo = {
      a: await counts('rrbad'),
      b: await counts('rrbad2'),
      c: await counts('rrbad3')
    };
    const delta = dopo.a - prima.a + (dopo.b - prima.b) + (dopo.c - prima.c);
    check(
      'catena 3 provider x maxRetries=1 -> esattamente 6 richieste NUOVE (2+2+2), mai di piu\u0300',
      delta === 6,
      `delta=${delta} (A=${dopo.a - prima.a} B=${dopo.b - prima.b} C=${dopo.c - prima.c})`
    );
    check('budget esaurito su tutta la catena -> fallback deterministico', budget.result.mode === 'deterministico');

    mockServer.close(() => (mockClosed = true));
    console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
    process.exit(failed > 0 ? 1 : 0);
  }

  main().catch((err) => {
    console.error('ERRORE TEST:', err.message);
    if (!mockClosed) mockServer.close();
    process.exit(1);
  });
}
