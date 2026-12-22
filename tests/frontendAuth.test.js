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

const source = fs.readFileSync(path.join(__dirname, '..', 'public', 'js', 'auth.js'), 'utf8');

function createHarness(logout, loginMode) {
  const listeners = new Map();
  const events = [];
  const element = () => ({
    style: {},
    value: '',
    disabled: false,
    textContent: '',
    innerHTML: '',
    listeners: {},
    addEventListener(type, listener) {
      this.listeners[type] = listener;
    }
  });
  const elements = {
    'lw-auth-form': element(),
    'lw-auth-key': element(),
    'lw-auth-submit': element(),
    'lw-auth-error': element(),
    'lw-auth-badge': element()
  };
  const document = {
    readyState: 'loading',
    body: {
      appendChild(node) {
        if (node && node.id) elements[node.id] = node;
      }
    },
    getElementById(id) {
      return elements[id] || null;
    },
    createElement() {
      return element();
    },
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
    CustomEvent,
    console,
    Date,
    Promise,
    Error,
    setInterval: () => 1,
    clearInterval: () => {}
  };
  window.LWApi = {
    request(method, requestPath) {
      if (method === 'GET' && requestPath === '/api/auth/session') {
        if (loginMode) return Promise.reject(new Error('session missing'));
        return Promise.resolve({ role: 'viewer', absoluteExpiry: new Date(Date.now() + 60000).toISOString() });
      }
      if (method === 'POST' && requestPath === '/api/auth/login') {
        return Promise.resolve({
          success: true,
          role: 'admin',
          expiresAt: new Date(Date.now() + 60000).toISOString(),
          csrfToken: 'csrf-test'
        });
      }
      if (method === 'GET' && requestPath === '/api/auth/csrf') {
        return Promise.resolve({ csrfToken: 'csrf-test' });
      }
      if (method === 'POST' && requestPath === '/api/auth/logout') {
        return logout({ document, CustomEvent });
      }
      return Promise.reject(new Error(`unexpected request: ${method} ${requestPath}`));
    }
  };
  vm.runInNewContext(source, context, { filename: 'public/js/auth.js' });
  return { window, events, elements };
}

async function scenario(logout, verify) {
  const harness = createHarness(logout);
  await harness.window.LWAuth.init();
  const result = await harness.window.LWAuth.logout();
  verify(result, harness);
}

async function main() {
  const loginHarness = createHarness(() => Promise.resolve({ success: true }), true);
  await loginHarness.window.LWAuth.init();
  const loginInput = loginHarness.elements['lw-auth-key'];
  loginInput.value = 'secret-key-test';
  const submit = loginHarness.elements['lw-auth-form'].listeners.submit;
  if (typeof submit === 'function') {
    submit({ preventDefault() {} });
    await new Promise((resolve) => setTimeout(resolve, 0));
  }
  check(
    'login: credenziale rimossa dal campo dopo autenticazione riuscita',
    loginInput.value === '' && loginHarness.window.LWAuth._status().authenticated === true
  );

  await scenario(
    () => Promise.resolve({ success: true }),
    (result, harness) => {
      check(
        'logout: success=true completa la revoca',
        result === true &&
          harness.window.LWAuth._status().authenticated === false &&
          harness.events.some((event) => event.type === 'lw:logout') &&
          !harness.events.some((event) => event.type === 'lw:logout-error')
      );
    }
  );

  await scenario(
    ({ document, CustomEvent }) => {
      document.dispatchEvent(new CustomEvent('lw:session-lost'));
      const error = new Error('unauthorized');
      error.status = 401;
      return Promise.reject(error);
    },
    (result, harness) => {
      check(
        'logout: 401 tratta la sessione come gia invalidata',
        result === true &&
          harness.window.LWAuth._status().authenticated === false &&
          harness.events.some((event) => event.type === 'lw:logout') &&
          !harness.events.some((event) => event.type === 'lw:logout-error')
      );
    }
  );

  for (const [name, status] of [
    ['network error', 0],
    ['timeout', 0],
    ['server 500', 500]
  ]) {
    await scenario(
      () => {
        const error = new Error(name);
        error.status = status;
        if (name === 'timeout') error.name = 'AbortError';
        return Promise.reject(error);
      },
      (result, harness) => {
        check(
          `logout: ${name} mantiene authenticated e emits lw:logout-error`,
          result === false &&
            harness.window.LWAuth._status().authenticated === true &&
            harness.events.some((event) => event.type === 'lw:logout-error') &&
            !harness.events.some((event) => event.type === 'lw:logout')
        );
      }
    );
  }

  await scenario(
    () => Promise.resolve({ success: false }),
    (result, harness) => {
      check(
        'logout: HTTP 200 con success=false non conferma la revoca',
        result === false &&
          harness.window.LWAuth._status().authenticated === true &&
          harness.events.some((event) => event.type === 'lw:logout-error') &&
          !harness.events.some((event) => event.type === 'lw:logout')
      );
    }
  );

  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exitCode = failed === 0 ? 0 : 1;
}

main().catch((err) => {
  check('frontend auth test harness completed without exception', false, err.message);
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exitCode = 1;
});
