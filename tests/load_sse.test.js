const { spawn } = require('child_process');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');

const BASE = process.env.BASE || 'http://127.0.0.1:3000';
const EXPIRY_BLOCK_MS = 1000;
const EXPIRY_WINDOW_MS = 2000;
const EXPIRY_MAX_REQUESTS = 10;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// R1 (FASE 5.0): gli endpoint di osservabilita' e SSE richiedono un'identita'
// viewer. La suite usa una chiave API di test (revocabile): l'ADMIN_TOKEN non
// e' ammesso su SSE dalla policy fail-closed (F-4.8-05).
const VIEWER = { 'x-lonewolf-key': process.env.LW_LOAD_VIEWER_KEY || 'lw-load-viewer-TESTKEY' };
const EXPIRY_VIEWER = { 'x-lonewolf-key': 'lw-load-viewer-TESTKEY' };
let activeBase = BASE;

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

function finish() {
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exitCode = failed === 0 ? 0 : 1;
}

async function get(path, headers = {}) {
  return fetch(activeBase + path, { headers });
}

async function getJson(path, headers = {}) {
  const response = await get(path, headers);
  const text = await response.text();
  let body;
  try {
    body = JSON.parse(text);
  } catch (err) {
    throw new Error(`GET ${path} returned non-JSON response (HTTP ${response.status})`);
  }
  if (response.status !== 200) {
    throw new Error(`GET ${path} returned HTTP ${response.status}: ${text.slice(0, 200)}`);
  }
  return body;
}

async function getMetrics() {
  const body = await getJson('/api/metrics', VIEWER);
  if (
    !body ||
    body.success !== true ||
    !body.process ||
    typeof body.process.rssBytes !== 'number' ||
    typeof body.process.heapUsedBytes !== 'number' ||
    !body.requests ||
    typeof body.requests.total !== 'number' ||
    typeof body.sseClients !== 'number'
  ) {
    throw new Error('GET /api/metrics returned an invalid metrics schema');
  }
  return body;
}

async function waitForSseClients(expected, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  let metrics = await getMetrics();
  while (metrics.sseClients !== expected && Date.now() < deadline) {
    await sleep(100);
    metrics = await getMetrics();
  }
  return metrics;
}

async function main() {
  const controllers = [];
  const readers = [];
  const readTasks = [];
  const readErrors = [];
  let aborting = false;

  const cleanup = async () => {
    aborting = true;
    controllers.forEach((controller) => controller.abort());
    await Promise.allSettled(
      readers.map((reader) =>
        Promise.resolve()
          .then(() => reader.cancel())
          .catch(() => {})
      )
    );
    await Promise.allSettled(readTasks);
  };

  try {
    console.log('--- LOAD TEST SSE: 50 client simultanei sotto burst ---');
    const base = await getMetrics();
    console.log(
      `RSS baseline: ${Math.round(base.process.rssBytes / 1048576)}MB · richieste totali: ${base.requests.total}`
    );

    const streams = [];
    for (let i = 0; i < 50; i++) {
      const controller = new AbortController();
      controllers.push(controller);
      streams.push(
        fetch(activeBase + '/api/events', {
          signal: controller.signal,
          headers: { Accept: 'text/event-stream', ...VIEWER }
        })
      );
    }
    const settled = await Promise.allSettled(streams);
    const responses = settled.map((entry) => (entry.status === 'fulfilled' ? entry.value : null));
    const fetchFailures = settled.filter((entry) => entry.status === 'rejected');
    const allOk =
      fetchFailures.length === 0 &&
      responses.every(
        (response) =>
          response &&
          response.status === 200 &&
          response.body &&
          String(response.headers.get('content-type') || '').includes('text/event-stream')
      );
    check('50 SSE connections opened with valid responses', allOk, `fetchFailures=${fetchFailures.length}`);
    if (!allOk) throw new Error('one or more SSE connections could not be opened');

    const decoders = responses.map(() => new TextDecoder());
    const counters = responses.map(() => 0);
    const buffers = responses.map(() => '');
    for (let i = 0; i < responses.length; i++) {
      const reader = responses[i].body.getReader();
      readers.push(reader);
      readTasks.push(
        (async () => {
          try {
            while (true) {
              const { value, done } = await reader.read();
              if (done) break;
              buffers[i] += decoders[i].decode(value, { stream: true });
              const parts = buffers[i].split('\n\n');
              buffers[i] = parts.pop();
              counters[i] += parts.length;
            }
          } catch (err) {
            if (!aborting) readErrors.push(err);
          }
        })()
      );
    }

    await sleep(1500);
    const mid = await waitForSseClients(50);
    console.log(`RSS during load: ${Math.round(mid.process.rssBytes / 1048576)}MB · client SSE: ${mid.sseClients}`);
    check('server registers all 50 SSE clients', mid.sseClients === 50, `sseClients=${mid.sseClients}`);
    check(
      'SSE readers received events',
      counters.some((count) => count > 0)
    );

    const t0 = Date.now();
    const burst = [];
    for (let i = 0; i < 300; i++) burst.push(get('/api/status').then((response) => response.status));
    const statuses = await Promise.all(burst);
    const burstMs = Date.now() - t0;
    const counts = statuses.reduce((map, status) => {
      map[status] = (map[status] || 0) + 1;
      return map;
    }, {});
    console.log(`burst 300 requests in ${burstMs}ms:`, JSON.stringify(counts));
    check('burst returned 300 HTTP statuses', statuses.length === 300);
    check('burst engaged the rate limiter', (counts[429] || 0) > 0, JSON.stringify(counts));

    const t0b = Date.now();
    const unblock = await fetch(activeBase + '/api/security/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-lonewolf-admin': 'lw-admin-TEST' },
      body: JSON.stringify({ ip: '127.0.0.1' })
    });
    const unblockText = await unblock.text();
    let unblockBody = null;
    try {
      unblockBody = JSON.parse(unblockText);
    } catch (err) {
      unblockBody = null;
    }
    const unMs = Date.now() - t0b;
    const unblockOk =
      unblock.status === 200 &&
      unblockBody &&
      unblockBody.success === true &&
      typeof unblockBody.unblocked === 'boolean';
    check('admin unblock returned a valid response', unblockOk, `status=${unblock.status} in ${unMs}ms`);
    if (!unblockOk) throw new Error(`admin unblock failed: HTTP ${unblock.status}`);
    console.log(`endpoint admin reattivo anche col blocco attivo → ${unblock.status} in ${unMs}ms`);

    const after = await getMetrics();
    console.log(
      `RSS after burst: ${Math.round(after.process.rssBytes / 1048576)}MB · heap: ${Math.round(after.process.heapUsedBytes / 1048576)}MB`
    );

    await cleanup();
    check('SSE readers completed without unexpected errors', readErrors.length === 0, `${readErrors.length} errors`);

    let totalEvents = 0;
    let activeClients = 0;
    counters.forEach((count) => {
      if (count > 0) activeClients += 1;
      totalEvents += count;
    });
    check('SSE events delivered to connected clients', totalEvents > 0 && activeClients > 0, `${totalEvents} events`);

    const final = await waitForSseClients(0, 10000);
    console.log(
      `RSS final: ${Math.round(final.process.rssBytes / 1048576)}MB · client SSE residui: ${final.sseClients}`
    );
    check('final SSE client count is zero', final.sseClients === 0, `sseClients=${final.sseClients}`);
  } catch (err) {
    check('load test completed without exception', false, err.message);
  } finally {
    await cleanup();
  }
  finish();
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function stopExpiryServer(server) {
  if (!server) return;
  if (server.child.exitCode === null && server.child.signalCode === null) {
    await new Promise((resolve) => {
      server.child.once('exit', resolve);
      server.child.kill('SIGKILL');
      setTimeout(resolve, 2000).unref();
    });
  }
  fs.rmSync(server.dataDir, { recursive: true, force: true });
}

async function startExpiryServer() {
  const port = await freePort();
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-load-expiry-'));
  const child = spawn(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'),
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_TOKEN: 'lw-admin-TEST',
      LONEWOLF_API_KEYS: JSON.stringify({ 'lw-load-viewer-TESTKEY': 'viewer' }),
      BLOCK_DURATION_MS: String(EXPIRY_BLOCK_MS),
      RATE_WINDOW_MS: String(EXPIRY_WINDOW_MS),
      RATE_LIMIT_MAX: String(EXPIRY_MAX_REQUESTS)
    },
    stdio: ['ignore', 'ignore', 'pipe']
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString();
  });
  const server = { child, dataDir, base: `http://127.0.0.1:${port}` };
  try {
    for (let i = 0; i < 100; i++) {
      if (child.exitCode !== null) break;
      try {
        const response = await fetch(`${server.base}/api/status`);
        if (response.status === 200) return server;
      } catch (err) {
        if (child.exitCode !== null) break;
      }
      await sleep(100);
    }
    throw new Error(`expiry server did not start: ${stderr.slice(0, 200)}`);
  } catch (err) {
    await stopExpiryServer(server);
    throw err;
  }
}

async function expiryTest() {
  let server = null;
  const previousBase = activeBase;
  try {
    server = await startExpiryServer();
    activeBase = server.base;
    for (let i = 0; i < EXPIRY_MAX_REQUESTS * 3; i++) await get('/api/status');
    let response = await get('/api/status');
    check('expiry: source is blocked', response.status === 429, `status=${response.status}`);

    await sleep(EXPIRY_BLOCK_MS + 200);
    response = await get('/api/status');
    check('expiry: immediate re-block is enforced', response.status === 429, `status=${response.status}`);

    console.log(`attesa durante la finestra (${EXPIRY_WINDOW_MS}ms di quiete)...`);
    await sleep(EXPIRY_WINDOW_MS + 500);
    response = await get('/api/status');
    check('expiry: access restored after quiet window', response.status === 200, `status=${response.status}`);

    const security = await getJson('/api/security', EXPIRY_VIEWER);
    if (!security.counters || typeof security.counters.blocksIssued !== 'number') {
      throw new Error('GET /api/security returned an invalid security schema');
    }
    const expired = Array.isArray(security.events)
      ? security.events.find((event) => event.type === 'block_expired')
      : null;
    check('expiry: block_expired event recorded', Boolean(expired));
    console.log(
      'contatori: blocchi emessi =',
      security.counters.blocksIssued,
      '· richieste bloccate =',
      security.counters.blockedRequests,
      '· sorgenti attive =',
      security.counters.activeBlocks
    );
  } catch (err) {
    check('expiry test completed without exception', false, err.message);
  } finally {
    activeBase = previousBase;
    await stopExpiryServer(server);
  }
  finish();
}

const test = process.argv[2] === 'expiry' ? expiryTest : main;
test().catch((err) => {
  check('test harness completed without exception', false, err.message);
  finish();
});
