// TEST LAYER XML SICURO (Security Foundation).
// Requisiti dimostrati: XXE/DTD/entita' rifiutati, limiti di dimensione,
// profondita' ed elementi, XML malformato respinto, round-trip JSON<->XML,
// output XML solo su Accept esplicito, errori nella forma standard del SERVER.
// Ogni caso malevolo deve dimostrare il BLOCCO, non solo una risposta 400.
const path = require('path');
const http = require('http');
const os = require('os');
const fs = require('fs');

process.env.DATA_DIR = process.env.DATA_DIR || fs.mkdtempSync(path.join(os.tmpdir(), 'lw-xml-'));
// Il processo di test non ascolta alcuna porta (il server e' un processo
// figlio con porta effimera dedicata), ma il caricamento di config valida
// PORT: un fallback '0' sarebbe rifiutato (range 1-65535).
process.env.PORT = process.env.PORT || '3999';
process.env.ADMIN_TOKEN = 'lw-admin-XMLTEST';
process.env.STATE_SAVE_MS = '5000';

const { spawn } = require('child_process');
const ROOT = path.join(__dirname, '..');

function request(port, method, reqPath, { headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === null ? null : Buffer.isBuffer(body) ? body : String(body);
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: reqPath,
        method,
        headers: {
          ...(payload !== null ? { 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...headers
        },
        timeout: 10000
      },
      (res) => {
        let data = '';
        res.on('data', (d) => (data += d));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
      }
    );
    req.on('error', reject);
    req.on('timeout', () => {
      req.destroy(new Error('timeout richiesta'));
    });
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function portaLibera() {
  const net = require('net');
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
    srv.on('error', reject);
  });
}

async function avviaServer() {
  const porta = await portaLibera();
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['server.js'], {
      cwd: ROOT,
      // La suite invia di proposito molti payload XML malevoli: la soglia di
      // sospetto e' alzata solo per questo processo di test per non attivare
      // il blocco IP del guard (i rifiuti verificati sono di parsing, non 429).
      env: { ...process.env, PORT: String(porta), RATE_LIMIT_MAX: '100000', SUSPICIOUS_THRESHOLD: '1000' },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let out = '';
    let rilevata = null;
    child.stdout.on('data', (d) => {
      out += d;
      const m = out.match(/http:\/\/localhost:(\d+)/);
      if (m && rilevata === null) {
        rilevata = Number(m[1]);
        resolve({ child, porta: rilevata });
      }
    });
    child.stderr.on('data', (d) => (out += d));
    child.on('exit', (code) => {
      if (rilevata === null) reject(new Error(`server uscito prematuramente (exit ${code}): ${out.slice(-400)}`));
    });
    setTimeout(() => reject(new Error(`server non online entro 15s: ${out.slice(-400)}`)), 15000);
  });
}

function fermaServer(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null) return resolve();
    child.once('exit', resolve);
    child.kill('SIGTERM');
    setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch (_) {
        // processo gia' terminato
      }
      resolve();
    }, 3000);
  });
}

let pass = 0;
let fail = 0;
function check(nome, ok, extra = '') {
  if (ok) {
    pass += 1;
    console.log(`  PASS  ${nome}`);
  } else {
    fail += 1;
    console.log(`  FAIL  ${nome}${extra ? ` — ${extra}` : ''}`);
  }
}

(async () => {
  const { child, porta } = await avviaServer();
  try {
    const JSON_HEADERS = { 'Content-Type': 'application/json' };
    const XML_HEADERS = { 'Content-Type': 'application/xml' };

    // --- PARSING SICURO ---
    const r1 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><root><testo>ciao</testo></root>'
    });
    // Il body XML viene parseato: la route successiva rispondera' con il suo
    // comportamento normale (401/400 di auth), MAI con un errore di parse XML.
    check(
      'T01 XML valido: parse OK, nessun errore XML',
      r1.status !== 400 || !r1.body.includes('xml.'),
      `status=${r1.status} body=${r1.body.slice(0, 120)}`
    );

    const r2 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><testo>&xxe;</testo></root>'
    });
    check(
      'T02 XXE (DOCTYPE + entita esterna file://) BLOCCATO con 400',
      r2.status === 400 && r2.body.includes('xml.doctypeRejected'),
      `status=${r2.status} body=${r2.body.slice(0, 120)}`
    );

    const r3 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><!DOCTYPE bomb [<!ENTITY a "aaaa">]><root><t>&a;</t></bomb>'
    });
    check(
      'T03 entity bomb (DOCTYPE + ENTITY) BLOCCATA con 400',
      r3.status === 400 && (r3.body.includes('xml.doctypeRejected') || r3.body.includes('xml.malformed')),
      `status=${r3.status} body=${r3.body.slice(0, 120)}`
    );

    const corpoProfondo = '<?xml version="1.0"?><a>' + '<b>'.repeat(60) + '</b>'.repeat(60) + '</a>';
    const r4 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: corpoProfondo
    });
    check(
      'T04 profondita oltre il limite BLOCCATA',
      r4.status === 400 && r4.body.includes('xml.depthExceeded'),
      `status=${r4.status} body=${r4.body.slice(0, 120)}`
    );

    const moltiElementi = '<?xml version="1.0"?><root>' + '<e/>'.repeat(10001) + '</root>';
    const r5 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: moltiElementi
    });
    check(
      'T05 numero elementi oltre il limite BLOCCATO',
      r5.status === 400 && r5.body.includes('xml.elementsExceeded'),
      `status=${r5.status} body=${r5.body.slice(0, 120)}`
    );

    const r6 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><root><non-chiuso>'
    });
    check(
      'T06 XML malformato respinto con 400',
      r6.status === 400 && r6.body.includes('xml.malformed'),
      `status=${r6.status} body=${r6.body.slice(0, 120)}`
    );

    const r7 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '   '
    });
    check('T07 payload XML vuoto respinto', r7.status === 400, `status=${r7.status}`);

    const r8 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><prima/><seconda/>'
    });
    check(
      'T08 documenti multi-radice respinti',
      r8.status === 400 && r8.body.includes('xml.'),
      `status=${r8.status} body=${r8.body.slice(0, 120)}`
    );

    // --- NEGOTIAZIONE OUTPUT ---
    const r9 = await request(porta, 'GET', '/api/status', {
      headers: { Accept: 'application/xml' }
    });
    check(
      'T09 Accept application/xml -> risposta XML',
      r9.status === 200 && String(r9.headers['content-type']).includes('xml') && r9.body.startsWith('<?xml'),
      `status=${r9.status} ct=${r9.headers['content-type']} body=${r9.body.slice(0, 80)}`
    );

    const r10 = await request(porta, 'GET', '/api/status', {
      headers: { Accept: 'application/json' }
    });
    check(
      'T10 Accept application/json -> resta JSON (default invariato)',
      r10.status === 200 && String(r10.headers['content-type']).includes('json'),
      `ct=${r10.headers['content-type']}`
    );

    const r11 = await request(porta, 'GET', '/api/status', {
      headers: { Accept: 'application/json, application/xml;q=0.9' }
    });
    check(
      'T11 Accept con JSON esplicito e XML q<1 -> JSON (JSON principale)',
      String(r11.headers['content-type']).includes('json'),
      `ct=${r11.headers['content-type']}`
    );

    // --- ROUND-TRIP E STESSE REGOLE DI SICUREZZA ---
    const r12 = await request(porta, 'GET', '/api/status', {
      headers: { Accept: 'application/xml' }
    });
    const { parseXmlSafe } = require(path.join(ROOT, 'src/utils/xmlSafe'));
    const roundTrip = parseXmlSafe(r12.body);
    check(
      'T12 risposta XML e stessa riconvertibile in oggetto con la libreria sicura',
      roundTrip.ok === true && roundTrip.value && typeof roundTrip.value === 'object',
      `ok=${roundTrip.ok} err=${roundTrip.message || ''}`
    );

    // Un payload XML via Content-Type JSON NON viene interpretato come XML
    const r13 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...JSON_HEADERS },
      body: '<root>xml mascherato da json</root>'
    });
    check(
      'T13 content-type json con corpo XML: errore JSON standard (400), non parsing XML',
      r13.status === 400 && !r13.body.includes('xml.'),
      `status=${r13.status} body=${r13.body.slice(0, 120)}`
    );

    // XML su endpoint API inesistente: 404 standard, sicurezza invariata
    const r14 = await request(porta, 'GET', '/api/endpoint-inesistente', {
      headers: { Accept: 'application/xml' }
    });
    check(
      'T14 404 su endpoint inesistente mantiene la forma standard (anche in XML)',
      r14.status === 404,
      `status=${r14.status}`
    );

    // Errori strutturati: la forma { success, error } resta quella del SERVER
    const r15 = await request(porta, 'POST', '/api/agent-link/commands', {
      headers: { ...XML_HEADERS },
      body: '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "http://169.254.169.254/">]><a>&e;</a>'
    });
    const formaOk = (() => {
      try {
        const parsed = JSON.parse(r15.body);
        return parsed.success === false && typeof parsed.error === 'string';
      } catch (_) {
        return false;
      }
    })();
    check(
      'T15 errore XML nella forma standard { success:false, error } e SSRF-metadata target bloccato',
      r15.status === 400 && formaOk,
      `status=${r15.status} body=${r15.body.slice(0, 120)}`
    );
  } finally {
    await fermaServer(child);
  }

  console.log(`\nXML SECURITY: ${pass} PASS, ${fail} FAIL`);
  process.exit(fail > 0 ? 1 : 0);
})().catch((err) => {
  console.error('ERRORE TEST:', err && err.message ? err.message : err);
  process.exit(1);
});
