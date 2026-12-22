// Attende che un endpoint HTTP risponda entro un tempo massimo (usato dalla CI).
const url = process.argv[2] || 'http://localhost:3000/api/status';
const timeoutMs = Number(process.argv[3]) || 30000;
const start = Date.now();
const deadline = start + timeoutMs;
let lastError = '';

function errorMessage(err) {
  return err && err.message ? err.message : String(err);
}

function failTimeout() {
  const detail = lastError ? ` Ultimo errore: ${lastError}` : '';
  console.error(`Timeout: il server non ha risposto su ${url} entro ${timeoutMs}ms.${detail}`);
  process.exitCode = 1;
}

async function poll() {
  const remaining = deadline - Date.now();
  if (remaining <= 0) {
    failTimeout();
    return;
  }

  const controller = new AbortController();
  const requestTimer = setTimeout(() => controller.abort(), remaining);
  try {
    const res = await fetch(url, { signal: controller.signal });
    lastError = res.ok ? 'response body incomplete' : `HTTP ${res.status}`;
    await res.arrayBuffer();
    if (res.ok) {
      if (Date.now() >= deadline) {
        failTimeout();
        return;
      }
      console.log(`Server pronto su ${url} (${Date.now() - start}ms)`);
      process.exitCode = 0;
      return;
    }
    console.error(`Server non pronto: HTTP ${res.status}`);
  } catch (err) {
    if (!controller.signal.aborted) {
      lastError = `network error: ${errorMessage(err)}`;
    }
  } finally {
    clearTimeout(requestTimer);
  }

  const remainingAfterRequest = deadline - Date.now();
  if (remainingAfterRequest <= 0) {
    failTimeout();
    return;
  }

  setTimeout(poll, Math.min(500, remainingAfterRequest));
}

poll().catch((err) => {
  console.error(`Errore di readiness: ${errorMessage(err)}`);
  process.exitCode = 1;
});
