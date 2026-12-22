// Attende che un endpoint HTTP risponda entro un tempo massimo (usato dalla CI).
const url = process.argv[2] || 'http://localhost:3000/api/status';
const timeoutMs = Number(process.argv[3]) || 30000;
const start = Date.now();

async function poll() {
  try {
    const res = await fetch(url);
    if (res.ok) {
      console.log(`Server pronto su ${url} (${Date.now() - start}ms)`);
      process.exitCode = 0;
      return;
    }
  } catch (err) {
    // non ancora pronto: si riprova
  }

  if (Date.now() - start > timeoutMs) {
    console.error(`Timeout: il server non ha risposto su ${url} entro ${timeoutMs}ms`);
    process.exitCode = 1;
    return;
  }

  setTimeout(poll, 500);
}

poll();
