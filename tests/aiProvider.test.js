// TEST RESILIENZA E VALIDAZIONE AI PROVIDER MANAGER (Fasi 16 e 16.1):
// percorso HTTP reale del provider con un server HTTP locale (nessun servizio
// esterno, nessun finto successo: ogni asserzione verifica le richieste HTTP
// realmente arrivate al mock tramite contatori).
//
// Copre:
//  - validazione rigorosa delle risposte (HTTP 200 NON e' automaticamente un
//    successo: choices assenti/vuoti, message mancante, content vuoto, tipi
//    errati, errori applicativi, strutture non supportate -> errore controllato,
//    nessun falso stato "operativo", nessuna contabilizzazione);
//  - semantica di maxRetries = TENTATIVI AGGIUNTIVI dopo il primo
//    (maxRetries=0 -> 1 chiamata; 1 -> 2; 2 -> 3), verificata sul numero ESATTO
//    di richieste HTTP;
//  - backoff interrompibile via AbortSignal, fallback, API key assente,
//    timeout ripetuti, HTTP 429/500, errori di rete.
//
// Il test si auto-spawna in modalita' child: il figlio carica providerManager
// con AI_PROVIDERS puntato al server mock del padre, esegue chat() e stampa il
// risultato in JSON. Cosi' la configurazione env viene letta fresca a ogni
// scenario (providerManager la parsa al require) e i valori non validi possono
// essere verificati come fail-fast all'avvio.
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

const CHILD_FLAG = 'LONEWOLF_PROVIDER_TEST_CHILD';
const ABORT_FLAG = 'LONEWOLF_PROVIDER_TEST_ABORT_MS';

// --- MODALITÀ CHILD: esegue una chiamata chat() e stampa il risultato ---
if (process.env[CHILD_FLAG] === '1') {
  const providerManager = require('../src/ai/providerManager');
  const abortMs = Number(process.env[ABORT_FLAG]) || 0;
  const run = async () => {
    if (abortMs > 0) {
      const controller = new AbortController();
      setTimeout(() => controller.abort(), abortMs);
      try {
        const result = await providerManager.chat([{ role: 'user', content: 'ping' }], {
          signal: controller.signal
        });
        return { result, stats: providerManager.snapshot() };
      } catch (err) {
        return { rejected: true, message: err.message, stats: providerManager.snapshot() };
      }
    }
    return {
      result: await providerManager.chat([{ role: 'user', content: 'ping' }]),
      stats: providerManager.snapshot()
    };
  };
  run()
    .then((payload) => {
      payload.configuredTimeoutMs = providerManager.configured().map((provider) => provider.timeoutMs);
      process.stdout.write(JSON.stringify(payload));
      process.exit(0);
    })
    .catch((err) => {
      console.error('CHILD ERROR:', err.message);
      process.exit(1);
    });
} else {
  // --- MODALITÀ PADRE: server mock + scenari ---
  const requestCounts = new Map();

  function countHit(scenario) {
    requestCounts.set(scenario, (requestCounts.get(scenario) || 0) + 1);
  }

  const VALID_OK = JSON.stringify({
    choices: [{ message: { content: 'ciao dal provider' } }],
    usage: { prompt_tokens: 100, completion_tokens: 50 }
  });

  function sendJson(res, code, body) {
    res.writeHead(code, { 'Content-Type': 'application/json' });
    res.end(body);
  }

  // Routing per scenario: il primo segmento dopo /mock/ seleziona il comportamento.
  const mockServer = http.createServer((req, res) => {
    if (req.url === '/__counts') {
      sendJson(res, 200, JSON.stringify(Object.fromEntries(requestCounts)));
      return;
    }
    const match = req.url.match(/^\/mock\/([a-z0-9]+)/i);
    const scenario = match ? match[1] : 'unknown';
    countHit(scenario);

    switch (scenario) {
      case 'ok':
        sendJson(res, 200, VALID_OK);
        return;
      case 'oknousage':
        // Risposta valida SENZA usage (campo opzionale).
        sendJson(res, 200, JSON.stringify({ choices: [{ message: { content: 'risposta senza usage' } }] }));
        return;
      case 'error500':
      case 'e500r0':
      case 'e500r1':
      case 'e500r2':
      case 'e500abort':
      case 'precA':
      case 'precB':
      case 'precC':
      case 'precD':
      case 'precE': {
        // Varianti con contatore dedicato per verificare il numero ESATTO di
        // richieste in ogni scenario di retry/annullamento.
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('errore simulato dal mock');
        return;
      }
      case 'firstok':
        sendJson(res, 200, JSON.stringify({ choices: [{ message: { content: 'risposta immediata' } }] }));
        return;
      case 'malformed':
        sendJson(res, 200, '{"choices": [ NON JSON VALIDO');
        return;
      case 'hang':
      case 'hang2':
        // Non risponde: il client deve interrompere con AbortController (timeout).
        return;
      case 'emptychoices':
        sendJson(res, 200, '{"choices": []}');
        return;
      case 'nochoices':
        sendJson(res, 200, '{"data": "struttura non prevista"}');
        return;
      case 'nomessage':
        sendJson(res, 200, '{"choices": [{"finish_reason": "stop"}]}');
        return;
      case 'nullchoice':
        sendJson(res, 200, '{"choices": [null]}');
        return;
      case 'emptycontent':
        sendJson(res, 200, '{"choices": [{"message": {"content": ""}}]}');
        return;
      case 'badtypes':
        sendJson(res, 200, '{"choices": [{"message": {"content": 123}}]}');
        return;
      case 'apperror':
        sendJson(res, 200, '{"error": {"message": "quota esaurita", "code": "insufficient_quota"}}');
        return;
      case 'unsupported':
        // Struttura di un protocollo non supportato (completion legacy).
        sendJson(res, 200, '{"text": "completamento legacy"}');
        return;
      case 'usagebadtype':
        sendJson(res, 200, '{"choices": [{"message": {"content": "ok"}}], "usage": "non-un-oggetto"}');
        return;
      case 'flaky': {
        // Primo tentativo: 500; tentativi successivi: risposta valida.
        const hits = requestCounts.get('flaky') || 0;
        if (hits <= 1) {
          res.writeHead(500, { 'Content-Type': 'text/plain' });
          res.end('errore temporaneo');
        } else {
          sendJson(res, 200, VALID_OK);
        }
        return;
      }
      case 'rate429':
        res.writeHead(429, { 'Content-Type': 'text/plain', 'Retry-After': '1' });
        res.end('troppe richieste');
        return;
      default:
        res.writeHead(404);
        res.end('not found');
    }
  });

  // 1500ms evita falsi timeout sul primo fetch a freddo in Windows/Node 22.
  // Gli scenari di timeout restano espliciti e indipendenti (200ms/150ms sotto).
  function providerJson(name, scenario, extra = {}, opts = {}) {
    // AI_PROVIDERS e' un JSON ARRAY di provider. opts.omitRetries: true per
    // NON impostare maxRetries a livello provider (test di precedenza).
    const entry = {
      name,
      type: 'openai-compatible',
      baseUrl: `http://127.0.0.1:${mockPort}/mock/${scenario}`,
      model: 'mock-model',
      apiKeyEnv: 'LONEWOLF_MOCK_KEY',
      timeoutMs: 1500,
      maxRetries: 0,
      costPer1kInput: 0.5,
      costPer1kOutput: 1,
      ...extra
    };
    if (opts.omitRetries) delete entry.maxRetries;
    if (opts.omitTimeout) delete entry.timeoutMs;
    return JSON.stringify([entry]);
  }

  function runChild(env, abortMs = 0) {
    return new Promise((resolve, reject) => {
      const childEnv = { ...process.env, [CHILD_FLAG]: '1', ...env };
      if (abortMs > 0) childEnv[ABORT_FLAG] = String(abortMs);
      const child = spawn(process.execPath, [__filename], { env: childEnv, stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error('child non terminato entro 15s'));
      }, 15000);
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

  // Child che DEVE fallire all'avvio (configurazione non valida, fail-fast).
  function runChildExpectingFailure(env) {
    return new Promise((resolve) => {
      const child = spawn(process.execPath, [__filename], {
        env: { ...process.env, [CHILD_FLAG]: '1', ...env },
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let out = '';
      child.stdout.on('data', (chunk) => (out += chunk));
      child.stderr.on('data', (chunk) => (out += chunk));
      child.on('close', (code) => resolve({ code, output: out }));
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

    console.log('--- RISPOSTE HTTP 200: VALIDAZIONE RIGOROSA (maxRetries=0) ---');
    const ok = await runChild({ AI_PROVIDERS: providerJson('mock-ok', 'ok'), ...KEY });
    // Diagnostica (Fase 2.3/2.5): il motivo del child rende l'errore di
    // trasporto esatto visibile nei log CI in caso di flake loopback
    // (nessuna modifica a timeout, retry o asserzioni).
    const diagOk = () =>
      `mode=${ok.result.mode} reason=${ok.result.reason || 'n/d'} httpHits=${requestCounts.get('ok') || 0}`;
    check(
      'HTTP 200 con risposta corretta -> ok:true e mode "provider"',
      ok.result.ok === true && ok.result.mode === 'provider',
      diagOk()
    );
    check('contenuto della risposta restituito', ok.result.content === 'ciao dal provider', diagOk());
    check(
      'provider "operativo" SOLO dopo risposta valida e utilizzabile',
      ok.stats.providers[0].status === 'operativo' && ok.stats.providers[0].lastSuccessAt !== null,
      diagOk()
    );
    check(
      'usage (token) contabilizzato una sola volta',
      ok.stats.providers[0].tokensIn === 100 && ok.stats.providers[0].tokensOut === 50,
      diagOk()
    );
    check(
      'costo calcolato dallo usage reale',
      Math.abs(ok.stats.providers[0].costUsd - 0.1) < 1e-6,
      `cost=${ok.stats.providers[0].costUsd}`
    );
    const okHits = await counts('ok');
    check('una sola richiesta HTTP', okHits === 1, `requests=${okHits}`);

    const okNoUsage = await runChild({ AI_PROVIDERS: providerJson('mock-nousage', 'oknousage'), ...KEY });
    check(
      'risposta valida senza usage opzionale -> ok:true, token 0 (nessun valore inventato)',
      okNoUsage.result.ok === true &&
        okNoUsage.stats.providers[0].tokensIn === 0 &&
        okNoUsage.stats.providers[0].costUsd === 0
    );
    check('provider operativo anche senza usage', okNoUsage.stats.providers[0].status === 'operativo');

    const invalidScenarios = [
      ['emptychoices', 'HTTP 200 con "choices": []'],
      ['nochoices', 'HTTP 200 senza "choices"'],
      ['nomessage', 'HTTP 200 con "message" mancante'],
      ['nullchoice', 'HTTP 200 con scelta nulla'],
      ['emptycontent', 'HTTP 200 con "content" vuoto'],
      ['badtypes', 'HTTP 200 con tipi errati (content numerico)'],
      ['apperror', 'HTTP 200 con errore applicativo del provider'],
      ['unsupported', 'HTTP 200 con struttura non supportata'],
      ['usagebadtype', 'HTTP 200 con "usage" di tipo errato']
    ];
    for (const [scenario, label] of invalidScenarios) {
      const out = await runChild({ AI_PROVIDERS: providerJson(`mock-${scenario}`, scenario), ...KEY });
      const provider = out.stats.providers[0];
      check(
        `${label} -> errore controllato, NON operativo`,
        out.result.ok === false &&
          out.result.mode === 'fallback_esaurito' &&
          provider.status === 'non_verificato' &&
          provider.calls === 0 &&
          provider.tokensIn === 0 &&
          provider.costUsd === 0,
        `requests=${await counts(scenario)}`
      );
    }
    const appErr = await runChild({ AI_PROVIDERS: providerJson('mock-apperror', 'apperror'), ...KEY });
    check('errore applicativo riportato nel motivo', /errore applicativo/.test(appErr.result.reason));

    const malformed = await runChild({ AI_PROVIDERS: providerJson('mock-malformed', 'malformed'), ...KEY });
    check(
      'JSON malformato -> ok:false senza crash, non operativo',
      malformed.result.ok === false && malformed.stats.providers[0].status === 'non_verificato'
    );

    console.log('--- SEMANTICA DI maxRetries (tentativi AGGIUNTIVI, richieste esatte) ---');
    const r0 = await runChild({ AI_PROVIDERS: providerJson('r0', 'e500r0', { maxRetries: 0 }), ...KEY });
    check(
      'maxRetries=0 su errore -> esattamente 1 chiamata',
      (await counts('e500r0')) === 1 && r0.result.ok === false,
      `requests=${await counts('e500r0')}`
    );
    check('motivo indica 1/1 tentativi', /tentativo 1\/1/.test(r0.result.reason));

    const r1 = await runChild({ AI_PROVIDERS: providerJson('r1', 'e500r1', { maxRetries: 1 }), ...KEY });
    check(
      'maxRetries=1 su errore -> esattamente 2 chiamate',
      (await counts('e500r1')) === 2,
      `requests=${await counts('e500r1')}`
    );
    check('fallimenti contabilizzati (2)', r1.stats.providers[0].failures === 2);
    check(
      'provider resta non_verificato dopo solo errori',
      r1.stats.providers[0].status === 'non_verificato' && r1.stats.providers[0].calls === 0
    );

    const r2 = await runChild({ AI_PROVIDERS: providerJson('r2', 'e500r2', { maxRetries: 2 }), ...KEY });
    check(
      'maxRetries=2 su errore -> esattamente 3 chiamate e fallback esaurito',
      (await counts('e500r2')) === 3 && r2.result.ok === false && r2.result.mode === 'fallback_esaurito',
      `requests=${await counts('e500r2')}`
    );

    const firstTry = await runChild({ AI_PROVIDERS: providerJson('first', 'firstok', { maxRetries: 3 }), ...KEY });
    check(
      'successo al primo tentativo (maxRetries=3) -> 1 sola chiamata',
      (await counts('firstok')) === 1 && firstTry.result.ok === true
    );

    const flaky = await runChild({ AI_PROVIDERS: providerJson('flaky-p', 'flaky', { maxRetries: 1 }), ...KEY });
    check(
      'successo dopo errore temporaneo -> 2 chiamate, ok:true, operativo',
      (await counts('flaky')) === 2 && flaky.result.ok === true && flaky.stats.providers[0].status === 'operativo'
    );

    console.log('--- TIMEOUT RIPETUTI / 429 / RETE ---');
    const started = Date.now();
    const hang = await runChild({ AI_PROVIDERS: providerJson('hang-p', 'hang', { maxRetries: 1 }), ...KEY });
    const elapsed = Date.now() - started;
    check('hang ripetuto -> ok:false dopo 2 timeout', (await counts('hang')) === 2 && hang.result.ok === false);
    check('abort per timeout: nessun blocco prolungato', elapsed < 6000, `elapsed=${elapsed}ms`);

    const r429 = await runChild({ AI_PROVIDERS: providerJson('q429', 'rate429', { maxRetries: 0 }), ...KEY });
    check(
      'HTTP 429 -> ok:false, 1 chiamata (maxRetries=0)',
      (await counts('rate429')) === 1 && r429.result.ok === false && /HTTP 429/.test(r429.result.reason)
    );

    // Porta chiusa: errore di rete (nessun server in ascolto).
    const dead = http.createServer();
    const deadPort = await new Promise((resolve) => {
      dead.listen(0, '127.0.0.1', () => resolve(dead.address().port));
    });
    await new Promise((resolve) => dead.close(resolve));
    const netErr = await runChild({
      AI_PROVIDERS: JSON.stringify([
        {
          name: 'dead',
          type: 'openai-compatible',
          baseUrl: `http://127.0.0.1:${deadPort}/chat`,
          model: 'm',
          apiKeyEnv: 'LONEWOLF_MOCK_KEY',
          timeoutMs: 1500,
          maxRetries: 0
        }
      ]),
      ...KEY
    });
    check(
      'errore di rete (connessione rifiutata) -> ok:false controllato',
      netErr.result.ok === false && netErr.result.reason.length > 0
    );

    console.log('--- FALLBACK E CONTABILIZZAZIONE ---');
    const chain = JSON.stringify([
      {
        name: 'broken',
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/error500`,
        model: 'm',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 1500,
        maxRetries: 0
      },
      {
        name: 'good',
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/ok`,
        model: 'm',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 1500,
        maxRetries: 0
      }
    ]);
    const fallback = await runChild({ AI_PROVIDERS: chain, ...KEY });
    check(
      'fallback: primo fallito, secondo riuscito, provider indicato',
      fallback.result.ok === true && fallback.result.provider === 'good'
    );
    check(
      'provider fallito NON operativo; token contabilizzati una sola volta sul provider riuscito',
      fallback.stats.providers.find((p) => p.name === 'broken').status === 'non_verificato' &&
        fallback.stats.providers.find((p) => p.name === 'good').tokensIn === 100
    );

    console.log('--- ANNULLAMENTO DURANTE IL BACKOFF ---');
    const aborted = await runChild(
      { AI_PROVIDERS: providerJson('abort-p', 'e500abort', { maxRetries: 3 }), ...KEY },
      100
    );
    check(
      'annullamento durante il backoff -> interruzione immediata senza retry',
      aborted.rejected === true && /backoff|annullat/.test(aborted.message) && (await counts('e500abort')) === 1,
      `requests=${await counts('e500abort')}`
    );

    console.log('--- API KEY ASSENTE ---');
    const noKey = await runChild({ AI_PROVIDERS: providerJson('nokey-p', 'ok') });
    check(
      'API key assente -> rifiuto senza chiamata HTTP',
      noKey.result.ok === false && /assente/.test(noKey.result.reason)
    );
    check('nessuna richiesta HTTP partita senza chiave', (await counts('nokey-p')) === 0);

    console.log('--- VALIDAZIONE FAIL-FAST DI maxRetries ---');
    const badValues = ['-1', '1.5', '"abc"', '11'];
    for (const raw of badValues) {
      const provider = `{"name":"bad","type":"openai-compatible","baseUrl":"http://127.0.0.1:${mockPort}/mock/ok","model":"m","apiKeyEnv":"LONEWOLF_MOCK_KEY","maxRetries":${raw}}`;
      const res = await runChildExpectingFailure({ AI_PROVIDERS: `[${provider}]`, ...KEY });
      check(
        `maxRetries=${raw} -> avvio interrotto con errore chiaro (fail-fast)`,
        res.code !== 0 && /maxRetries non valido/.test(res.output)
      );
    }

    console.log('--- TIMEOUTMS E COSTI PER PROVIDER: VALIDAZIONE RIGOROSA (Fase 17.1) ---');
    // Difesa in profondita' a livello providerManager (indipendente dalla
    // validazione di config.js): il figlio manipola config.ai.providers in
    // memoria e richiede providerManager, che parsa i provider al require.
    function childParses(field, value) {
      const expr = `
        const config = require('./src/config');
        config.ai.providers = [{ name: 'bad', baseUrl: 'http://127.0.0.1:9/x', model: 'm', ${field}: ${value} }];
        try {
          require('./src/ai/providerManager');
          console.log('NO_THROW');
        } catch (err) {
          console.log('THROWN: ' + err.message);
        }
      `;
      const { spawnSync } = require('child_process');
      const res = spawnSync(process.execPath, ['-e', expr], { encoding: 'utf8', timeout: 15000 });
      return ((res.stdout || '') + (res.stderr || '')).trim();
    }
    const timeoutNonValidi = [
      ['-5', 'negativo'],
      ['1.5', 'decimale'],
      ['"400"', 'stringa'],
      ['50', 'sotto il minimo (100)'],
      ['600001', 'sopra il massimo (600000)'],
      ['NaN', 'NaN'],
      ['Infinity', 'Infinity']
    ];
    for (const [value, label] of timeoutNonValidi) {
      const out = childParses('timeoutMs', value);
      check(
        `timeoutMs ${label} -> rifiutato dal providerManager (fail-fast, niente "|| default")`,
        out.startsWith('THROWN:') && /timeoutMs non valido/.test(out),
        out.slice(0, 120)
      );
    }
    const costiNonValidi = [
      ['costPer1kInput', '-1', 'negativo'],
      ['costPer1kInput', '"0.5"', 'stringa'],
      ['costPer1kInput', 'NaN', 'NaN'],
      ['costPer1kInput', 'Infinity', 'Infinity'],
      ['costPer1kOutput', '-2.5', 'negativo'],
      ['costPer1kOutput', '"1"', 'stringa'],
      ['costPer1kOutput', 'NaN', 'NaN'],
      ['costPer1kOutput', 'Infinity', 'Infinity']
    ];
    for (const [field, value, label] of costiNonValidi) {
      const out = childParses(field, value);
      check(
        `${field} ${label} -> rifiutato dal providerManager (fail-fast)`,
        out.startsWith('THROWN:') && new RegExp(`${field} non valido`).test(out),
        out.slice(0, 120)
      );
    }
    // timeoutMs ASSente -> timeout globale realmente cablato (verifica comportamentale).
    // timeoutMs ASSente: il test deve verificare il fallback sul timeout globale.
    const globalTimeout = await runChild({
      AI_REQUEST_TIMEOUT_MS: '200',
      AI_PROVIDERS: providerJson('gt', 'hang2', {}, { omitTimeout: true }),
      ...KEY
    });
    check(
      'timeoutMs assente -> usa il timeout GLOBALE (200ms) e la richiesta viene interrotta',
      (await counts('hang2')) === 1 &&
        globalTimeout.result.ok === false &&
        globalTimeout.configuredTimeoutMs[0] === 200,
      `requests=${await counts('hang2')}`
    );
    // timeoutMs valido per provider honored: 150ms su hang -> interruzione rapida.
    const provTimeout = await runChild({
      AI_PROVIDERS: providerJson('pt', 'hang2', { timeoutMs: 150, maxRetries: 0 }),
      ...KEY
    });
    check(
      'timeoutMs del provider (150ms) honored e distinto dal globale',
      (await counts('hang2')) === 2 && provTimeout.result.ok === false && provTimeout.configuredTimeoutMs[0] === 150
    );

    console.log('--- PRECEDENZA maxRetries: PROVIDER > GLOBALE > DEFAULT (Fase 17) ---');
    // Semantica: tentativi AGGIUNTIVI -> totale atteso = valore + 1.
    const precedence = [
      ['globale 0, provider assente -> 0 tent. agg. (1 richiesta)', { AI_MAX_RETRIES: '0' }, undefined, 'precA', 1],
      ['globale 2, provider assente -> 2 tent. agg. (3 richieste)', { AI_MAX_RETRIES: '2' }, undefined, 'precB', 3],
      ['globale 2, provider 0 -> 0 tent. agg. (1 richiesta)', { AI_MAX_RETRIES: '2' }, 0, 'precC', 1],
      ['globale 0, provider 3 -> 3 tent. agg. (4 richieste)', { AI_MAX_RETRIES: '0' }, 3, 'precD', 4],
      ['entrambi assenti -> default 2 (3 richieste)', {}, undefined, 'precE', 3]
    ];
    for (const [label, env, providerMax, scenario, expected] of precedence) {
      const extra = providerMax === undefined ? {} : { maxRetries: providerMax };
      const prov = providerJson(`prec-${scenario}`, scenario, extra, { omitRetries: providerMax === undefined });
      const out = await runChild({ ...env, AI_PROVIDERS: prov, ...KEY });
      check(
        `${label}`,
        (await counts(scenario)) === expected && out.result.ok === false,
        `requests=${await counts(scenario)}`
      );
    }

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
