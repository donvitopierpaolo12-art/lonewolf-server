// TEST RESILIENZA AI PROVIDER MANAGER (Fase 16, chaos testing):
// percorso HTTP reale del provider con un server HTTP locale (nessun servizio esterno).
// Copre: successo reale (stato "operativo"), errore HTTP 500 con retry,
// risposta malformata, timeout (abort), fallback sulla catena, API key assente.
//
// Il test si auto-spawna in modalità child: il processo figlio carica
// providerManager con AI_PROVIDERS puntato al server mock del padre, esegue
// una chiamata e stampa il risultato in JSON. Così la configurazione env viene
// letta fresca a ogni scenario (providerManager la parsa al require).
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
const SCENARIO_FLAG = 'LONEWOLF_PROVIDER_TEST_SCENARIO';

// --- MODALITÀ CHILD: esegue una chiamata chat() e stampa il risultato ---
if (process.env[CHILD_FLAG] === '1') {
  const providerManager = require('../src/ai/providerManager');
  providerManager
    .chat([{ role: 'user', content: 'ping' }])
    .then((result) => {
      process.stdout.write(JSON.stringify({ result, stats: providerManager.snapshot() }));
      process.exit(0);
    })
    .catch((err) => {
      console.error('CHILD ERROR:', err.message);
      process.exit(1);
    });
} else {
  // --- MODALITÀ PADRE: server mock + scenari ---
  const requestCounts = new Map();

  function countHit(key) {
    requestCounts.set(key, (requestCounts.get(key) || 0) + 1);
  }

  const mockServer = http.createServer((req, res) => {
    if (req.url === '/__counts') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(Object.fromEntries(requestCounts)));
      return;
    }
    // NB: providerManager concatena "/chat/completions" al baseUrl:
    // i percorsi mock vengono riconosciuti con startsWith, non endsWith.
    if (req.url.startsWith('/mock/ok')) {
      countHit('ok');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          choices: [{ message: { content: 'ciao dal provider' } }],
          usage: { prompt_tokens: 100, completion_tokens: 50 }
        })
      );
      return;
    }
    if (req.url.startsWith('/mock/error500')) {
      countHit('error500');
      res.writeHead(500, { 'Content-Type': 'text/plain' });
      res.end('errore simulato dal mock');
      return;
    }
    if (req.url.startsWith('/mock/malformed')) {
      countHit('malformed');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"choices": [ NON JSON VALIDO');
      return;
    }
    if (req.url.startsWith('/mock/hang')) {
      countHit('hang');
      // Non risponde: il client deve interrompere con AbortController (timeout).
      return;
    }
    res.writeHead(404);
    res.end('not found');
  });

  function providerEnv(name, scenario, extra = {}) {
    return JSON.stringify([
      {
        name,
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/${scenario}`,
        model: 'mock-model',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 400,
        maxRetries: 1,
        costPer1kInput: 0.5,
        costPer1kOutput: 1,
        ...extra
      }
    ]);
  }

  function runScenario(scenario, env) {
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [__filename], {
        env: { ...process.env, [CHILD_FLAG]: '1', [SCENARIO_FLAG]: scenario, ...env },
        stdio: ['ignore', 'pipe', 'pipe']
      });
      let out = '';
      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new Error(`scenario "${scenario}": child non terminato entro 15s`));
      }, 15000);
      child.stdout.on('data', (chunk) => (out += chunk));
      child.stderr.on('data', (chunk) => (out += chunk));
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) return reject(new Error(`scenario "${scenario}" exit ${code}: ${out.slice(0, 300)}`));
        try {
          resolve(JSON.parse(out));
        } catch (err) {
          reject(new Error(`output child non JSON: ${out.slice(0, 200)}`));
        }
      });
    });
  }

  async function counts() {
    return new Promise((resolve, reject) => {
      const req = http.get(`http://127.0.0.1:${mockPort}/__counts`, (res) => {
        let body = '';
        res.on('data', (c) => (body += c));
        res.on('end', () => resolve(JSON.parse(body)));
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

    console.log('--- CHIAMATA REALE RIUSCITA ---');
    const ok = await runScenario('success', {
      AI_PROVIDERS: providerEnv('mock-ok', 'ok'),
      ...KEY
    });
    check(
      'chiamata riuscita -> ok:true e mode "provider"',
      ok.result.ok === true && ok.result.mode === 'provider',
      ok.result.provider
    );
    check('contenuto della risposta restituito', ok.result.content === 'ciao dal provider');
    check(
      'provider "operativo" SOLO dopo chiamata reale riuscita',
      ok.stats.providers[0].status === 'operativo' && ok.stats.providers[0].lastSuccessAt !== null
    );
    check(
      'usage (token) contabilizzato',
      ok.stats.providers[0].tokensIn === 100 && ok.stats.providers[0].tokensOut === 50
    );
    // 100/1000*0.5 + 50/1000*1 = 0.10 USD
    check(
      'costo calcolato dallo usage reale',
      Math.abs(ok.stats.providers[0].costUsd - 0.1) < 1e-6,
      `cost=${ok.stats.providers[0].costUsd}`
    );

    console.log('--- ERRORE HTTP 500 CON RETRY ---');
    const err500 = await runScenario('retry', {
      AI_PROVIDERS: providerEnv('mock-500', 'error500', { maxRetries: 2 }),
      ...KEY
    });
    check(
      'errore HTTP -> ok:false, fallback esaurito',
      err500.result.ok === false && err500.result.mode === 'fallback_esaurito'
    );
    check(
      'retry eseguito (2 tentativi registrati)',
      /tentativo 1/.test(err500.result.reason) && /tentativo 2/.test(err500.result.reason)
    );
    check(
      'provider resta "non_verificato" senza successo reale',
      err500.stats.providers[0].status === 'non_verificato' && err500.stats.providers[0].calls === 0
    );
    check('fallimenti contabilizzati', err500.stats.providers[0].failures === 2);

    console.log('--- RISPOSTA MALFORMATA ---');
    const malformed = await runScenario('malformed', {
      AI_PROVIDERS: providerEnv('mock-malformed', 'malformed'),
      ...KEY
    });
    check(
      'JSON malformato -> ok:false senza crash',
      malformed.result.ok === false && malformed.result.mode === 'fallback_esaurito'
    );

    console.log('--- TIMEOUT (abort) ---');
    const started = Date.now();
    const hang = await runScenario('timeout', {
      AI_PROVIDERS: providerEnv('mock-hang', 'hang'),
      ...KEY
    });
    const elapsed = Date.now() - started;
    check('hang del provider -> ok:false (timeout/abort)', hang.result.ok === false);
    check('abort entro il timeout configurato, nessun blocco', elapsed < 5000, `elapsed=${elapsed}ms`);

    console.log('--- FALLBACK SULLA CATENA ---');
    const chain = JSON.stringify([
      {
        name: 'broken',
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/error500`,
        model: 'm',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 400,
        maxRetries: 1
      },
      {
        name: 'good',
        type: 'openai-compatible',
        baseUrl: `http://127.0.0.1:${mockPort}/mock/ok`,
        model: 'm',
        apiKeyEnv: 'LONEWOLF_MOCK_KEY',
        timeoutMs: 400,
        maxRetries: 1
      }
    ]);
    const fallback = await runScenario('fallback', { AI_PROVIDERS: chain, ...KEY });
    check(
      'fallback: primo provider fallito, secondo riuscito',
      fallback.result.ok === true && fallback.result.provider === 'good'
    );

    console.log('--- API KEY ASSENTE ---');
    const noKey = await runScenario('nokey', {
      AI_PROVIDERS: providerEnv('mock-nokey', 'ok')
      // LONEWOLF_MOCK_KEY volutamente NON impostata
    });
    check(
      'API key assente -> rifiuto senza chiamata HTTP',
      noKey.result.ok === false && /assente/.test(noKey.result.reason)
    );
    const finalCounts = await counts();
    check('nessuna richiesta HTTP partita senza chiave', (finalCounts.ok || 0) === 2, `ok=${finalCounts.ok || 0}`);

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
