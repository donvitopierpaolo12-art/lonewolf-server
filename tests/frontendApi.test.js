const fs = require('fs');
const path = require('path');
const vm = require('vm');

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

const source = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'api.js'), 'utf8');

function createHarness(fetchImpl) {
  const listeners = new Map();
  const events = [];
  const document = {
    addEventListener(type, listener) {
      const current = listeners.get(type) || [];
      current.push(listener);
      listeners.set(type, current);
    },
    dispatchEvent(event) {
      events.push(event);
      for (const listener of listeners.get(event.type) || []) listener(event);
    }
  };

  function CustomEvent(type, options) {
    this.type = type;
    this.detail = options && options.detail;
  }

  const window = {};
  const context = {
    window,
    document,
    fetch: fetchImpl,
    AbortController,
    CustomEvent,
    Promise,
    Error,
    setTimeout,
    clearTimeout
  };

  vm.runInNewContext(source, context, { filename: 'public/js/api.js' });
  return { window, document, events };
}

async function timeoutCoversBody() {
  let signal;
  let abortObserved = false;
  let bodyCompleted = false;

  const harness = createHarness((url, init) => {
    signal = init.signal;
    return Promise.resolve({
      status: 200,
      ok: true,
      json() {
        return new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            bodyCompleted = true;
            resolve({ success: true });
          }, 150);
          signal.addEventListener(
            'abort',
            () => {
              abortObserved = true;
              clearTimeout(timer);
              const error = new Error('The operation was aborted');
              error.name = 'AbortError';
              reject(error);
            },
            { once: true }
          );
        });
      }
    });
  });

  let error = null;
  try {
    await harness.window.LWApi.request('GET', '/slow-body', { timeoutMs: 25 });
  } catch (err) {
    error = err;
  }

  check(
    'timeout remains active until the response body is consumed',
    Boolean(signal && signal.aborted && abortObserved && error && error.status === 0 && !bodyCompleted),
    error ? error.message : ''
  );
}

async function staleBodyIsDiscarded() {
  let signal;
  let releaseBody;
  const harness = createHarness((url, init) => {
    signal = init.signal;
    return Promise.resolve({
      status: 200,
      ok: true,
      json() {
        return new Promise((resolve) => {
          releaseBody = resolve;
        });
      }
    });
  });

  const pending = harness.window.LWApi.request('GET', '/api/metrics', { timeoutMs: 1000 });
  await new Promise((resolve) => setTimeout(resolve, 0));
  harness.document.dispatchEvent({ type: 'lw:session-lost' });
  if (releaseBody) releaseBody({ success: true, stale: true });

  let error = null;
  let data = null;
  try {
    data = await pending;
  } catch (err) {
    error = err;
  }

  check(
    'a response body arriving after session loss is discarded',
    Boolean(signal && signal.aborted && error && error.status === 0 && data === null),
    error ? error.message : ''
  );
}

async function successfulResponseCleansUp() {
  let signal;
  const harness = createHarness((url, init) => {
    signal = init.signal;
    return Promise.resolve({
      status: 200,
      ok: true,
      json: () => Promise.resolve({ success: true, value: 7 })
    });
  });

  const data = await harness.window.LWApi.request('GET', '/api/status');
  harness.document.dispatchEvent({ type: 'lw:session-lost' });

  check(
    'successful JSON response is returned and removed from pending requests',
    data.success === true && data.value === 7 && signal && !signal.aborted
  );
}

async function httpErrorsRemainDistinct() {
  const harness = createHarness(() =>
    Promise.resolve({
      status: 403,
      ok: false,
      json: () => Promise.resolve({ success: false })
    })
  );

  let error = null;
  try {
    await harness.window.LWApi.request('GET', '/api/admin');
  } catch (err) {
    error = err;
  }

  check('HTTP 403 remains a permission error', Boolean(error && error.status === 403));
}

async function unauthorizedResponseInvalidatesSession() {
  const harness = createHarness(() =>
    Promise.resolve({
      status: 401,
      ok: false,
      json: () => Promise.resolve({ success: false })
    })
  );
  harness.window.LWAuth = {};

  let error = null;
  try {
    await harness.window.LWApi.request('GET', '/api/private');
  } catch (err) {
    error = err;
  }

  check(
    'HTTP 401 preserves its status and dispatches session loss',
    Boolean(error && error.status === 401 && harness.events.some((event) => event.type === 'lw:session-lost'))
  );
}

async function invalidJsonIsReported() {
  const harness = createHarness(() =>
    Promise.resolve({
      status: 200,
      ok: true,
      json: () => Promise.reject(new SyntaxError('invalid JSON'))
    })
  );

  let error = null;
  try {
    await harness.window.LWApi.request('GET', '/api/broken');
  } catch (err) {
    error = err;
  }

  check(
    'invalid JSON is reported as a response error, not a network failure',
    Boolean(error && error.status === 502 && /JSON non valida/.test(error.message))
  );
}

async function main() {
  await timeoutCoversBody();
  await staleBodyIsDiscarded();
  await successfulResponseCleansUp();
  await httpErrorsRemainDistinct();
  await unauthorizedResponseInvalidatesSession();
  await invalidJsonIsReported();

  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exitCode = failed === 0 ? 0 : 1;
}

main().catch((err) => {
  check('frontend API test harness completed without exception', false, err.message);
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exitCode = 1;
});
