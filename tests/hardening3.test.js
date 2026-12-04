// TEST FASE 18.3 — persistenza della saturazione dei blocchi (18.3-A) e
// writer SSE centralizzato (18.3-B), con verifica dei limiti del buffer
// (18.3-C): limite in BYTE UTF-8 identico per eventi, heartbeat, retry,
// snapshot e messaggi di sistema; backpressure con notifica singola per
// episodio; nessuna coda illimitata, nessuna ricorsione, nessun leak di
// listener/timer.
//
// Parti:
//   A (modulo, processo corrente): writer SSE con res fittizi.
//   B (integrazione handler): nessuna scrittura fuori dal writer, cleanup
//      idempotente, backpressure asincrona.
//   C (processi figli): persistenza della saturazione della mappa dei blocchi,
//      incluse DUE riattivazioni consecutive con il VERO sistema di
//      persistenza e serializzazione (stateStore: checksum + anchor).

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { EventEmitter } = require('events');

const ROOT = path.join(__dirname, '..');

let pass = 0;
let fail = 0;
function check(name, ok, extra = '') {
  if (ok) {
    pass += 1;
    console.log(`  PASS  ${name}${extra ? ' \u2014 ' + extra : ''}`);
  } else {
    fail += 1;
    console.log(`  FAIL  ${name}${extra ? ' \u2014 ' + extra : ''}`);
  }
}

function fakeRes() {
  const res = new EventEmitter();
  res.writeHead = () => {};
  res.writes = 0;
  res.payloads = [];
  res.write = (chunk) => {
    res.writes += 1;
    res.payloads.push(chunk);
    return res.writeResult === undefined ? true : res.writeResult;
  };
  res.end = () => {
    res.ended = true;
  };
  res.destroy = () => {
    res.ended = true;
  };
  res.writableLength = 0;
  res.writeResult = undefined;
  res.ended = false;
  return res;
}

// ================= PARTE A: WRITER SSE (modulo, processo corrente) =================

const { createClientWriter, frameEvento } = require('../src/sse/writer');
const MAX = require('../src/sse/clients').MAX_BUFFER_BYTES;

console.log('--- A1: FRAME E LIMITE IN BYTE (18.3-B) ---');

// A1.1 Evento normale consegnato, frame ben formato.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  const ev = { seq: 7, type: 'test', data: { a: 1 } };
  const r = w.writeEvent(ev);
  check('evento normale consegnato', r.ok === true && r.delivered === true && res.writes === 1);
  check('frame contiene id/event/data', res.payloads[0] === frameEvento(ev));
}

// A1.2 Dimensione segnalata = byte reali UTF-8 del frame.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  const ev = { seq: 1, type: 'u', data: { t: '\u20ac'.repeat(10) } };
  const r = w.writeEvent(ev);
  check(
    'dimensione frame in byte UTF-8 (non caratteri)',
    r.bytes === Buffer.byteLength(frameEvento(ev)) && r.bytes > frameEvento(ev).length,
    `bytes=${r.bytes}, chars=${frameEvento(ev).length}`
  );
}

// A1.3 Buffer sotto il limite: scritto.
{
  const res = fakeRes();
  res.writableLength = MAX - 1000;
  const w = createClientWriter(res);
  const r = w.writeEvent({ seq: 1, type: 't', data: { p: 'x'.repeat(100) } });
  check('buffer sotto il limite: scritto', r.ok === true && res.writes === 1);
}

// A1.4 Buffer ESATTAMENTE al limite: scritto (il limite e' strettamente ">").
{
  const res = fakeRes();
  const payload = frameEvento({ seq: 1, type: 't', data: {} });
  res.writableLength = MAX - Buffer.byteLength(payload);
  const w = createClientWriter(res);
  const r = w.writeEvent({ seq: 1, type: 't', data: {} });
  check('buffer esattamente al limite: scritto', r.ok === true && res.writes === 1);
}

// A1.5 Buffer sopra il limite di 1 byte: NON scritto, overflow segnalato.
{
  const res = fakeRes();
  const ev = { seq: 1, type: 't', data: { p: 'x'.repeat(50) } };
  const bytes = Buffer.byteLength(frameEvento(ev));
  res.writableLength = MAX - bytes + 1;
  let overflowInfo = null;
  const w = createClientWriter(res, { onOverflow: (i) => (overflowInfo = i) });
  const r = w.writeEvent(ev);
  check(
    'scrittura oltre il limite: frame droppato e client chiuso',
    r.ok === false && r.reason === 'overflow' && res.writes === 0 && w.closed === true,
    `droppedBytes=${overflowInfo && overflowInfo.droppedBytes}`
  );
  check('overflow: droppedBytes = byte del frame', overflowInfo && overflowInfo.droppedBytes === bytes);
}

// A1.6 Nessuna scrittura dopo l'overflow (niente coda nascosta).
{
  const res = fakeRes();
  res.writableLength = MAX;
  const w = createClientWriter(res);
  w.writeEvent({ seq: 1, type: 't', data: {} });
  const prima = res.writes;
  const r2 = w.writeEvent({ seq: 2, type: 't', data: {} });
  check(
    'dopo overflow: scritture rifiutate (reason closed)',
    r2.ok === false && r2.reason === 'closed' && res.writes === prima
  );
}

// A1.7 Frame Unicode: la decisione usa i BYTE, non i caratteri.
{
  const ev = { seq: 1, type: 'x', data: { t: '\u20ac'.repeat(10) } };
  const payload = frameEvento(ev);
  const charLen = payload.length;
  const byteLen = Buffer.byteLength(payload);
  const res = fakeRes();
  // Residuo calcolato sui CARATTERI: un controllo sbagliato scriverebbe.
  res.writableLength = MAX - charLen;
  let overflow = false;
  const w = createClientWriter(res, { onOverflow: () => (overflow = true) });
  const r = w.writeEvent(ev);
  check(
    'frame unicode oltre il limite in byte: droppato',
    byteLen > charLen && r.ok === false && overflow === true && res.writes === 0,
    `bytes=${byteLen}, chars=${charLen}`
  );
}

// A1.8 Frame Unicode dentro il limite: scritto per intero.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  const r = w.writeEvent({ seq: 2, type: 'x', data: { t: '\u20ac'.repeat(5) } });
  check('frame unicode entro il limite: scritto', r.ok === true && Buffer.byteLength(res.payloads[0]) === r.bytes);
}

console.log('--- A2: BACKPRESSURE E DRAIN (18.3-B) ---');

// A2.1 write() === false: backpressure, una sola notifica, client connesso.
{
  const res = fakeRes();
  res.writeResult = false;
  let bp = 0;
  const w = createClientWriter(res, { onBackpressure: () => (bp += 1) });
  w.writeEvent({ seq: 1, type: 't', data: {} });
  check(
    'write() false: backpressure segnalata, client resta connesso',
    bp === 1 && w.backpressure === true && w.closed === false
  );
  w.writeEvent({ seq: 2, type: 't', data: {} });
  w.writeEvent({ seq: 3, type: 't', data: {} });
  check('una sola notifica per episodio (no loop)', bp === 1, String(bp));
}

// A2.2 'drain' chiude l'episodio: la prossima congestione rinotifica.
{
  const res = fakeRes();
  res.writeResult = false;
  let bp = 0;
  const w = createClientWriter(res, { onBackpressure: () => (bp += 1) });
  w.writeEvent({ seq: 1, type: 't', data: {} });
  res.emit('drain');
  check('drain: stato di backpressure azzerato', w.backpressure === false);
  w.writeEvent({ seq: 2, type: 't', data: {} });
  check('dopo drain: nuovo episodio rinotificato', bp === 2, String(bp));
}

// A2.3 Il listener 'drain' e' rimosso alla chiusura (nessun leak).
{
  const res = fakeRes();
  res.writeResult = false;
  const w = createClientWriter(res);
  w.writeEvent({ seq: 1, type: 't', data: {} });
  check('listener drain registrato una sola volta', res.listenerCount('drain') === 1);
  w.close();
  check('close: listener drain rimosso', res.listenerCount('drain') === 0);
  res.emit('drain');
  check('drain dopo close: nessun effetto', w.closed === true);
}

console.log('--- A3: HEARTBEAT, RETRY, SNAPSHOT, MESSAGGI DI SISTEMA (18.3-B) ---');

// A3.1 Heartbeat sotto il limite: scritto.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  const r = w.writeHeartbeat();
  check('heartbeat consegnato', r.ok === true && res.payloads[0] === ': ping\n\n');
}

// A3.2 REGRESSIONE 18.3: heartbeat VICINO al limite — il controllo deve
// essere writableLength + byte del frame, non il solo buffer corrente.
{
  const res = fakeRes();
  res.writableLength = MAX - Buffer.byteLength(': ping\n\n') + 1;
  let overflow = false;
  const w = createClientWriter(res, { onOverflow: () => (overflow = true) });
  const r = w.writeHeartbeat();
  check(
    'heartbeat vicino al limite: droppato e client scartato (limite proiettato)',
    r.ok === false && overflow === true && res.writes === 0 && w.closed === true
  );
}

// A3.3 Heartbeat ESATTAMENTE al limite: scritto.
{
  const res = fakeRes();
  res.writableLength = MAX - Buffer.byteLength(': ping\n\n');
  const w = createClientWriter(res);
  const r = w.writeHeartbeat();
  check('heartbeat esattamente al limite: scritto', r.ok === true && res.writes === 1);
}

// A3.4 Retry scritto tramite writer; input non valido -> default.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  w.writeRetry(3000);
  w.writeRetry(Number.NaN);
  check(
    'retry e retry non valido: frame corretti',
    res.payloads[0] === 'retry: 3000\n\n' && res.payloads[1] === 'retry: 3000\n\n'
  );
}

// A3.5 Snapshot (evento grande) oltre il limite: droppato, nessuna scrittura.
{
  const res = fakeRes();
  res.writableLength = MAX - 10;
  let overflowInfo = null;
  const w = createClientWriter(res, { onOverflow: (i) => (overflowInfo = i) });
  const ev = { seq: 1, type: 'snapshot', data: { blob: 'y'.repeat(2048) } };
  const r = w.writeEvent(ev);
  check(
    'snapshot troppo grande: droppato con byte segnalati',
    r.ok === false &&
      overflowInfo &&
      overflowInfo.droppedBytes === Buffer.byteLength(frameEvento(ev)) &&
      res.writes === 0
  );
}

// A3.6 Messaggio di sistema: consegnato come evento con tipo e dati.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  const r = w.writeSystemMessage('system', { nota: 'arresto' }, 42);
  check(
    'messaggio di sistema consegnato',
    r.ok === true && res.payloads[0] === frameEvento({ seq: 42, type: 'system', data: { nota: 'arresto' } })
  );
}

// A3.7 Messaggio di sistema troppo grande: overflow.
{
  const res = fakeRes();
  res.writableLength = MAX - 5;
  let overflow = false;
  const w = createClientWriter(res, { onOverflow: () => (overflow = true) });
  const r = w.writeSystemMessage('system', { blob: 'z'.repeat(4096) }, 1);
  check('messaggio di sistema troppo grande: droppato', r.ok === false && overflow === true && res.writes === 0);
}

// A3.8 Eccezione di scrittura: chiusura e segnalazione all'owner.
{
  const res = fakeRes();
  res.write = () => {
    throw new Error('socket rotto');
  };
  let errore = null;
  const w = createClientWriter(res, { onWriteError: (e) => (errore = e) });
  const r = w.writeEvent({ seq: 1, type: 't', data: {} });
  check(
    'eccezione di scrittura: client chiuso e errore propagato al chiamante',
    r.ok === false && r.reason === 'error' && w.closed === true && errore instanceof Error
  );
}

// A3.9 close() idempotente e scritture successive rifiutate.
{
  const res = fakeRes();
  const w = createClientWriter(res);
  w.close();
  w.close();
  const r = w.writeEvent({ seq: 1, type: 't', data: {} });
  check(
    'close idempotente: nessun errore, scritture rifiutate',
    w.closed === true && r.ok === false && res.writes === 0
  );
}

console.log('--- A4: NESSUNA CODA ILLIMITATA (18.3-C) ---');

// A4.1 Client lento simulato: il buffer cresce solo fino al cap, poi overflow.
{
  const res = fakeRes();
  res.writeResult = false;
  const w = createClientWriter(res);
  let oltre = false;
  for (let i = 0; i < 5000; i += 1) {
    const r = w.writeEvent({ seq: i, type: 't', data: { p: 'q'.repeat(1024) } });
    if (r.ok) {
      res.writableLength += r.bytes;
    } else if (r.reason === 'overflow') {
      oltre = true;
      break;
    }
  }
  check(
    'nessuna coda illimitata: buffer mai sopra il cap, overflow raggiunto',
    oltre === true && res.writableLength <= MAX,
    `buffer=${res.writableLength}, cap=${MAX}`
  );
}

// ================= PARTE B: INTEGRAZIONE HANDLER (18.3-B/18.3-C) =================

console.log('--- B1: HANDLER SSE (nessuna scrittura fuori dal writer) ---');

const sseClients = require('../src/sse/clients');
const eventBus = require('../src/events/eventBus');
const { handler } = require('../src/sse/events');
const security = require('../src/security/security');

// B1.1 Tutte le scritture di connessione passano dal writer: retry + snapshot
// ben formati, nessun res.write diretto fuori dal writer.
{
  const prima = eventBus.seq;
  const res = fakeRes();
  handler(new EventEmitter(), res);
  const frameRetry = res.payloads[0];
  const frameSnapshot = res.payloads[1];
  check(
    'connessione: retry e snapshot via writer',
    res.writes === 3 &&
      frameRetry === 'retry: 3000\n\n' &&
      frameSnapshot.startsWith('id: ') &&
      frameSnapshot.includes('event: snapshot') &&
      res.payloads[2].includes('event: sse_connect')
  );
  // Ogni scrittura rispetta il limite: nessun payload oltre il cap.
  check(
    'payload entro il cap',
    res.payloads.every((p) => Buffer.byteLength(p) <= MAX)
  );
  eventBus.publish('test_183_b1', { n: 1 });
  check('evento del bus consegnato via writer', res.writes === 4 && res.payloads[3].includes('event: test_183_b1'));
  res.emit('close');
  eventBus.publish('test_183_b1b', { n: 2 });
  check('dopo close: nessuna scrittura (listener disiscritto)', res.writes === 4 && sseClients.count() === 0);
  check('seq del bus invariato dagli eventi di test', eventBus.seq >= prima);
}

// B1.2 Backpressure via handler: UNA notifica asincrona per episodio.
async function parteB() {
  let bpCount = 0;
  const off = eventBus.subscribe((ev) => {
    if (ev.type === 'sse_backpressure') bpCount += 1;
  });
  const res = fakeRes();
  res.writeResult = false;
  handler(new EventEmitter(), res);
  eventBus.publish('test_183_bp1', {});
  eventBus.publish('test_183_bp2', {});
  await new Promise((r) => setImmediate(() => setImmediate(r)));
  check('handler: una sola notifica sse_backpressure per episodio', bpCount === 1, String(bpCount));
  check('client in backpressure resta connesso', res.ended === false && sseClients.count() === 1);
  res.emit('drain');
  eventBus.publish('test_183_bp3', {});
  await new Promise((r) => setImmediate(() => setImmediate(r)));
  check('dopo drain: nuovo episodio rinotificato (totale 2)', bpCount === 2, String(bpCount));
  res.emit('close');
  off();

  // B1.3 Cleanup ripetuto: una sola disconnessione, nessun evento duplicato.
  let disconnectCount = 0;
  const offD = eventBus.subscribe((ev) => {
    if (ev.type === 'sse_disconnect') disconnectCount += 1;
  });
  const res2 = fakeRes();
  handler(new EventEmitter(), res2);
  const pre = disconnectCount;
  res2.emit('close');
  res2.emit('close');
  res2.emit('close');
  check('cleanup ripetuto: una sola sse_disconnect', disconnectCount === pre + 1);
  offD();

  // B1.4 Client lento alla connessione: scartato dal writer (retry overflow),
  // mai aggiunto al set, una sola notifica sse_slow_client ASINCRONA.
  let slowSync = 0;
  let slowAsync = 0;
  let sincrono = true;
  const offS = eventBus.subscribe((ev) => {
    if (ev.type === 'sse_slow_client') {
      if (sincrono) slowSync += 1;
      else slowAsync += 1;
    }
  });
  const resLento = fakeRes();
  resLento.writableLength = MAX + 1;
  const clientPre = sseClients.count();
  handler(new EventEmitter(), resLento);
  sincrono = false;
  check(
    'client lento alla connessione: scartato, mai nel set',
    resLento.ended === true && resLento.writes === 0 && sseClients.count() === clientPre
  );
  check('nessuna pubblicazione sincrona di sse_slow_client', slowSync === 0);
  await new Promise((r) => setImmediate(() => setImmediate(r)));
  check('esattamente una notifica asincrona di sse_slow_client', slowAsync === 1, String(slowAsync));
  resLento.emit('close');
  resLento.emit('close');
  check('client scartato: nessun evento duplicato da close ripetuti', slowAsync === 1);
  offS();
}

// ================= PARTE C: PERSISTENZA SATURAZIONE (18.3-A) =================

console.log('--- C1: COLLECT ESPONE LA SATURAZIONE (processo corrente) ---');

const collected = security.collect();
check(
  'collect(): sezione blockedOverflow presente con activeUntil numerico',
  collected.blockedOverflow && typeof collected.blockedOverflow.activeUntil === 'number',
  JSON.stringify(collected.blockedOverflow)
);

function childJson(body, envExtra, timeoutMs = 60000) {
  const script = `const security = require(${JSON.stringify(path.join(ROOT, 'src/security/security'))});
const persist = require(${JSON.stringify(path.join(ROOT, 'src/persist/stateStore'))});
${body}`;
  const res = spawnSync(process.execPath, ['-e', script], {
    encoding: 'utf8',
    timeout: timeoutMs,
    env: { ...process.env, ...envExtra }
  });
  const righe = String(res.stdout || '')
    .split('\n')
    .filter((l) => l.trim().startsWith('{'));
  try {
    return JSON.parse(righe[righe.length - 1]);
  } catch (err) {
    throw new Error(`child non JSON: ${((res.stdout || '') + (res.stderr || '')).slice(0, 400)}`);
  }
}

const ENV_BASE = { BLOCK_DURATION_MS: '300000' };
const finoA = Date.now() + 60000;

console.log('--- C2: RIPRISTINO VALIDO E GUARD (processi figli) ---');

// C2.1 Ripristino valido: saturazione riattivata, guard rifiuta le sorgenti
// non tracciate PRIMA di ogni altro controllo.
{
  const out = childJson(
    `
    security.restore({ blockedOverflow: { activeUntil: ${finoA} } });
    const req = { ip: '198.51.100.7', path: '/api/status', originalUrl: '/api/status', method: 'GET', on: () => {} };
    const resFake = { statusCode: 0, body: null, status(c) { this.statusCode = c; return this; }, json(o) { this.body = o; return this; } };
    let nextChiamato = false;
    security.guard(req, resFake, () => { nextChiamato = true; });
    console.log(JSON.stringify({ until: security.blockedOverflowUntil(), status: resFake.statusCode, reason: resFake.body && resFake.body.reason, nextChiamato }));
  `,
    ENV_BASE
  );
  check(
    'ripristino saturazione: attiva e guard 429 per sorgente non tracciata',
    out.until > Date.now() && out.status === 429 && out.reason === 'saturazione_blocchi' && out.nextChiamato === false,
    `until=${out.until}`
  );
}

// C2.2 Snapshot vecchi (senza sezione): nessun comportamento nuovo.
{
  const out = childJson(
    `security.restore({ counters: { blockedRequests: 3 }, blocked: [] });
   console.log(JSON.stringify({ until: security.blockedOverflowUntil(), sat: security.snapshot().blockedSaturated }));`,
    ENV_BASE
  );
  check('snapshot vecchio senza sezione: nessuna saturazione inventata', out.until === 0 && out.sat === false);
}

console.log('--- C3: DATI MALFORMATI E TIMESTAMP INVALIDI (processi figli) ---');

{
  const casi = [
    ['sezione null', { blockedOverflow: null }, 0],
    ['sezione array', { blockedOverflow: [] }, 0],
    ['sezione stringa', { blockedOverflow: 'saturato' }, 0],
    ['sezione vuota', { blockedOverflow: {} }, 0],
    ['timestamp assente', { blockedOverflow: { attivo: true } }, 0],
    ['timestamp NaN', { blockedOverflow: { activeUntil: 'non-numero' } }, 0],
    ['timestamp negativo', { blockedOverflow: { activeUntil: -5000 } }, 0],
    ['timestamp zero', { blockedOverflow: { activeUntil: 0 } }, 0],
    ['timestamp oggetto', { blockedOverflow: { activeUntil: { ts: 123 } } }, 0],
    ['timestamp booleano', { blockedOverflow: { activeUntil: true } }, 0],
    ['timestamp scaduto', { blockedOverflow: { activeUntil: Date.now() - 1000 } }, 0]
  ];
  for (const [nome, dato, atteso] of casi) {
    const out = childJson(
      `security.restore(${JSON.stringify(dato)});
       console.log(JSON.stringify({ until: security.blockedOverflowUntil(), sat: security.snapshot().blockedSaturated }));`,
      ENV_BASE
    );
    check(`${nome}: scartato in sicurezza`, out.until === atteso && out.sat === false, `until=${out.until}`);
  }
}

console.log("--- C4: PROTEZIONE RUNTIME PIU' LUNGA (processi figli) ---");

{
  const out = childJson(
    `
    security.restore({ blockedOverflow: { activeUntil: ${Date.now() + 50000} } });
    const prima = security.blockedOverflowUntil();
    security.restore({ blockedOverflow: { activeUntil: ${Date.now() + 5000} } });
    console.log(JSON.stringify({ prima, dopo: security.blockedOverflowUntil() }));
  `,
    ENV_BASE
  );
  check(
    'ripristino non accorcia la protezione runtime esistente',
    out.dopo === out.prima,
    `${out.prima} -> ${out.dopo}`
  );
}

{
  const out = childJson(
    `
    security.restore({ blockedOverflow: { activeUntil: ${Date.now() + 10 * 24 * 3600 * 1000} } });
    console.log(JSON.stringify({ until: security.blockedOverflowUntil(), blockMs: 300000 }));
  `,
    ENV_BASE
  );
  const orizzonte = Date.now() + 300000;
  check(
    'timestamp corrotto lontano: limitato a now + blockDurationMs (niente blocco permanente)',
    out.until > Date.now() && out.until <= orizzonte + 1000,
    `until=${out.until}, orizzonte=${orizzonte}`
  );
}

console.log('--- C5: BLOCCHI ATTIVI INSIEME ALLA SATURAZIONE (processi figli) ---');

{
  const out = childJson(
    `
    const now = Date.now();
    security.restore({
      counters: { blocksIssued: 1 },
      blocked: [{ ip: '203.0.113.9', until: now + 60000, reason: 'rate limit', at: now }],
      blockedOverflow: { activeUntil: now + 30000 }
    });
    const bloccato = { ip: '203.0.113.9', path: '/api/status', originalUrl: '/api/status', method: 'GET', on: () => {} };
    const resB = { statusCode: 0, body: null, status(c) { this.statusCode = c; return this; }, json(o) { this.body = o; return this; } };
    let nextB = false;
    security.guard(bloccato, resB, () => { nextB = true; });
    const sconosciuto = { ip: '198.51.100.77', path: '/api/status', originalUrl: '/api/status', method: 'GET', on: () => {} };
    const resS = { statusCode: 0, body: null, status(c) { this.statusCode = c; return this; }, json(o) { this.body = o; return this; } };
    let nextS = false;
    security.guard(sconosciuto, resS, () => { nextS = true; });
    console.log(JSON.stringify({
      until: security.blockedOverflowUntil(),
      attivi: security.snapshot().counters.activeBlocks,
      bloccatoStatus: resB.statusCode,
      bloccatoReason: resB.body && resB.body.reason,
      sconosciutoStatus: resS.statusCode,
      sconosciutoReason: resS.body && resS.body.reason
    }));
  `,
    ENV_BASE
  );
  check(
    'blocchi attivi e saturazione coesistono: blocco rispettato, saturazione per il resto',
    out.until > Date.now() &&
      out.attivi >= 1 &&
      out.bloccatoStatus === 429 &&
      out.bloccatoReason === undefined &&
      out.sconosciutoStatus === 429 &&
      out.sconosciutoReason === 'saturazione_blocchi',
    `attivi=${out.attivi}, until=${out.until}, bloccatoReason=${out.bloccatoReason}`
  );
}

console.log('--- C6: DUE RIAVVII CONSECUTIVI (persistenza reale, stateStore) ---');

const DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-183-'));
const ENV_PERSIST = { ...ENV_BASE, DATA_DIR };

let until1 = 0;
try {
  // Riavvio 0: attivazione + salvataggio con il VERO stateStore.
  const primo = childJson(
    `
    const now = Date.now();
    security.restore({
      counters: { blockedRequests: 7, blocksIssued: 2 },
      blocked: [{ ip: '203.0.113.9', until: now + 120000, reason: 'rate limit', at: now }],
      blockedOverflow: { activeUntil: ${finoA} }
    });
    const saved = persist.saveNow();
    console.log(JSON.stringify({ saved, until: security.blockedOverflowUntil() }));
  `,
    ENV_PERSIST
  );
  until1 = primo.until;
  check('primo ciclo: salvataggio reale completato', primo.saved === true && primo.until > Date.now());

  // Riavvio 1: load + restore + ri-salvataggio.
  const secondo = childJson(
    `
    const r = persist.load();
    security.restore(r.data.security || {});
    const saved = persist.saveNow();
    const req = { ip: '198.51.100.7', path: '/api/status', originalUrl: '/api/status', method: 'GET', on: () => {} };
    const resFake = { statusCode: 0, body: null, status(c) { this.statusCode = c; return this; }, json(o) { this.body = o; return this; } };
    security.guard(req, resFake, () => {});
    console.log(JSON.stringify({
      verdict: r.verdict,
      until: security.blockedOverflowUntil(),
      sat: security.snapshot().blockedSaturated,
      status: resFake.statusCode,
      blockedRequests: security.snapshot().counters.blockedRequests,
      saved
    }));
  `,
    ENV_PERSIST
  );
  check(
    'riavvio 1: saturazione ripristinata dal vero stato serializzato',
    secondo.verdict === 'fresh' && secondo.until > Date.now() && secondo.sat === true && secondo.status === 429,
    `verdict=${secondo.verdict}, until=${secondo.until}`
  );
  check('riavvio 1: contatori monotoni preservati', secondo.blockedRequests >= 7, String(secondo.blockedRequests));
  check('riavvio 1: ri-salvataggio completato', secondo.saved === true);

  // Riavvio 2: la saturazione sopravvive anche al SECONDO ciclo.
  const terzo = childJson(
    `
    const r = persist.load();
    security.restore(r.data.security || {});
    console.log(JSON.stringify({
      verdict: r.verdict,
      until: security.blockedOverflowUntil(),
      sat: security.snapshot().blockedSaturated,
      activeBlocks: security.snapshot().counters.activeBlocks
    }));
  `,
    ENV_PERSIST
  );
  check(
    'riavvio 2: saturazione ancora attiva (identico valore persistito)',
    terzo.until === until1 && terzo.sat === true,
    `until=${terzo.until}, atteso=${until1}`
  );
  check('riavvio 2: blocchi attivi preservati', terzo.activeBlocks >= 1, String(terzo.activeBlocks));

  // Serializzazione reale: lo stato su disco contiene la sezione.
  const raw = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'state.json'), 'utf8'));
  const payload = JSON.parse(raw.payload);
  check(
    'stato su disco: sezione security.blockedOverflow serializzata',
    payload.security && payload.security.blockedOverflow && payload.security.blockedOverflow.activeUntil === until1
  );
} catch (err) {
  check('ciclo di riavvii: esecuzione senza errori', false, err.message);
}

// ============ PARTE D: 18.3.1 — NESSUN ACCORCIAMENTO DELLA PROTEZIONE RUNTIME ============

console.log('--- D1: RUNTIME VS SNAPSHOT (18.3.1, processi figli) ---');

// Protezione runtime OLTRE il limite now + blockDurationMs: raggiungibile via
// troncamento dei blocchi ripristinati (attivaSaturazioneBlocchi riceve la
// scadenza dell'ultimo blocco scartato, che non e' limitata dal cap).
const IMPOSTA_RUNTIME = (residuoMs) => `
  const now0 = Date.now();
  const blocchi = [];
  for (let i = 0; i < 10001; i += 1) {
    blocchi.push({ ip: '10.' + ((i >> 8) & 255) + '.' + (i & 255) + '.7', until: now0 + ${residuoMs}, reason: 'test', at: now0 });
  }
  security.restore({ blocked: blocchi });
  const runtime = security.blockedOverflowUntil();
`;

// D1.1 REGRESSIONE 18.3.1: runtime ~10 minuti, snapshot con 10 giorni.
// Il vecchio codice assegnava Math.min(ripristinato, now + blockDurationMs)
// riducendo la protezione runtime (600s -> 300s con BLOCK_DURATION_MS=300000).
{
  const out = childJson(
    IMPOSTA_RUNTIME(10 * 60 * 1000) +
      `
  security.restore({ blockedOverflow: { activeUntil: now0 + 10 * 24 * 3600 * 1000 } });
  console.log(JSON.stringify({ runtime, dopo: security.blockedOverflowUntil() }));
  `,
    ENV_BASE
  );
  check(
    'runtime 10 min + snapshot 10 giorni: runtime NON accorciato',
    out.dopo === out.runtime && out.runtime > Date.now() + 9 * 60 * 1000,
    `runtime=${out.runtime}, dopo=${out.dopo}`
  );
}

// D1.2 Runtime ~10 giorni, snapshot con 5 minuti: nessuna riduzione.
{
  const out = childJson(
    IMPOSTA_RUNTIME(10 * 24 * 3600 * 1000) +
      `
  security.restore({ blockedOverflow: { activeUntil: now0 + 5 * 60 * 1000 } });
  console.log(JSON.stringify({ runtime, dopo: security.blockedOverflowUntil() }));
  `,
    ENV_BASE
  );
  check(
    'runtime 10 giorni + snapshot 5 minuti: runtime NON accorciato',
    out.dopo === out.runtime,
    `runtime=${out.runtime}, dopo=${out.dopo}`
  );
}

// D1.3 Runtime oltre il limite now + blockDurationMs: resta oltre il limite.
{
  const out = childJson(
    IMPOSTA_RUNTIME(10 * 24 * 3600 * 1000) +
      `
  security.restore({ blockedOverflow: { activeUntil: now0 + 5 * 60 * 1000 } });
  console.log(JSON.stringify({ runtime, dopo: security.blockedOverflowUntil(), orizzonte: Date.now() + 300000 }));
  `,
    ENV_BASE
  );
  check(
    'runtime oltre now + blockDurationMs: preservato oltre il limite',
    out.runtime > out.orizzonte && out.dopo === out.runtime && out.dopo > out.orizzonte,
    `runtime=${out.runtime}, orizzonte=${out.orizzonte}`
  );
}

// D1.4-1.6 Con runtime attivo: snapshot malformati, timestamp non validi e
// scaduti non modificano la protezione esistente.
{
  const casi = [
    ['sezione stringa', "'saturato'"],
    ['timestamp non valido', "'abc'"],
    ['timestamp scaduto', 'Date.now() - 1000']
  ];
  for (const [nome, valore] of casi) {
    const out = childJson(
      IMPOSTA_RUNTIME(10 * 60 * 1000) +
        `
  security.restore({ blockedOverflow: { activeUntil: ${valore} } });
  console.log(JSON.stringify({ runtime, dopo: security.blockedOverflowUntil() }));
  `,
      ENV_BASE
    );
    check(`runtime attivo, snapshot ${nome}: invariato`, out.dopo === out.runtime, `dopo=${out.dopo}`);
  }
}

// D1.7 Ripristini consecutivi: la scadenza e' monotona NON decrescente
// (cresce solo con candidati validi superiori, mai si accorcia).
{
  const out = childJson(
    `
    const now0 = Date.now();
    const blocchi = [];
    for (let i = 0; i < 10001; i += 1) {
      blocchi.push({ ip: '10.' + ((i >> 8) & 255) + '.' + (i & 255) + '.7', until: now0 + 600000, reason: 'test', at: now0 });
    }
    security.restore({ blocked: blocchi });
    const serie = [security.blockedOverflowUntil()];
    // BLOCK_DURATION_MS=1200000: il candidato puo' crescere fino a now + 20 min.
    security.restore({ blockedOverflow: { activeUntil: now0 + 900000 } });
    serie.push(security.blockedOverflowUntil());
    security.restore({ blockedOverflow: { activeUntil: now0 + 700000 } });
    serie.push(security.blockedOverflowUntil());
    security.restore({ blockedOverflow: { activeUntil: now0 + 100 * 24 * 3600 * 1000 } });
    serie.push(security.blockedOverflowUntil());
    security.restore({ blockedOverflow: { activeUntil: now0 + 300000 } });
    serie.push(security.blockedOverflowUntil());
    const monotona = serie.every((v, i) => i === 0 || v >= serie[i - 1]);
    console.log(JSON.stringify({ serie, monotona, orizzonte: Date.now() + 1200000 }));
  `,
    { BLOCK_DURATION_MS: '1200000' }
  );
  check(
    'ripristini consecutivi: scadenza monotona non decrescente e limitata',
    out.monotona === true &&
      out.serie[0] < out.serie[1] &&
      out.serie[1] === out.serie[2] &&
      out.serie[3] <= out.orizzonte + 1000 &&
      out.serie[4] === out.serie[3],
    `serie=${out.serie.join(' -> ')}`
  );
}

console.log('--- D2: PERSISTENZA REALE ATTRAVERSO PIU\u2019 RIAVVII (18.3.1) ---');

const DATA_DIR_1831 = fs.mkdtempSync(path.join(os.tmpdir(), 'lw-1831-'));
const ENV_PERSIST_1831 = { ...ENV_BASE, DATA_DIR: DATA_DIR_1831 };
try {
  // Avvio 1: runtime oltre il limite (10 min) + snapshot coerente; salvataggio.
  const avvio1 = childJson(
    IMPOSTA_RUNTIME(10 * 60 * 1000) +
      `
  security.restore({ blockedOverflow: { activeUntil: now0 + 10 * 60 * 1000 } });
  const salvato = persist.saveNow();
  console.log(JSON.stringify({ runtime, salvato }));
  `,
    ENV_PERSIST_1831
  );
  check(
    'avvio 1: runtime attivo salvato con il vero stateStore',
    avvio1.salvato === true && avvio1.runtime > Date.now() + 9 * 60 * 1000
  );

  // Avvio 2: il valore persistito e' ripristinato dentro il limite
  // (now + blockDurationMs), poi NESSUN ripristino successivo lo accorcia.
  const avvio2 = childJson(
    `
    const r = persist.load();
    security.restore(r.data.security || {});
    const ripristinato = security.blockedOverflowUntil();
    security.restore({ blockedOverflow: { activeUntil: Date.now() + 1000 } });
    security.restore({ blockedOverflow: { activeUntil: 'corrotto' } });
    const dopo = security.blockedOverflowUntil();
    const ok = persist.saveNow();
    console.log(JSON.stringify({ verdict: r.verdict, ripristinato, dopo, ok, orizzonte: Date.now() + 300000 }));
  `,
    ENV_PERSIST_1831
  );
  check(
    'riavvio 2: valore persistito ripristinato dentro il limite e non accorciabile',
    avvio2.verdict === 'fresh' &&
      avvio2.ripristinato === avvio2.dopo &&
      avvio2.ripristinato > Date.now() &&
      avvio2.ripristinato <= avvio2.orizzonte + 1000 &&
      avvio2.ok === true,
    `ripristinato=${avvio2.ripristinato}, dopo=${avvio2.dopo}`
  );

  // Avvio 3: il valore sopravvive identico anche al secondo riavvio.
  const avvio3 = childJson(
    `
    const r = persist.load();
    security.restore(r.data.security || {});
    console.log(JSON.stringify({ verdict: r.verdict, until: security.blockedOverflowUntil() }));
  `,
    ENV_PERSIST_1831
  );
  check(
    'riavvio 3: saturazione ancora identica dopo il secondo riavvio',
    avvio3.until === avvio2.ripristinato && avvio3.until > Date.now(),
    `until=${avvio3.until}, atteso=${avvio2.ripristinato}`
  );

  const raw = JSON.parse(fs.readFileSync(path.join(DATA_DIR_1831, 'state.json'), 'utf8'));
  const payload = JSON.parse(raw.payload);
  check(
    'stato su disco: activeUntil coerente con il valore ripristinato',
    payload.security.blockedOverflow.activeUntil === avvio3.until
  );
} catch (err) {
  check('ciclo 18.3.1: esecuzione senza errori', false, err.message);
}

// Riepilogo (la parte B contiene attese asincrone: si conclude al termine)
(async () => {
  await parteB();
  console.log(`\nFASE 18.3 (+18.3.1): ${pass} PASS, ${fail} FAIL`);
  process.exit(fail === 0 ? 0 : 1);
})();
