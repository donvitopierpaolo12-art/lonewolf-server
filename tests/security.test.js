// TEST UNITARI SICUREZZA (Fase 7): double-decoding, validazione IP, limiti per identità, RBAC.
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

const { decodeCandidates } = require('../src/security/security');
const { isValidIp } = require('../src/utils/netip');
const { requireRole, identityFromRequest } = require('../src/auth/auth');

async function main() {
  console.log('--- DOUBLE DECODING ---');
  const single = decodeCandidates('/api/status?file=%2e%2e%2fetc');
  check(
    'singolo encoding decodificato',
    single.some((c) => c.includes('../etc'))
  );
  const double = decodeCandidates('/api/status?file=%252e%252e%252fetc');
  check(
    'doppio encoding decodificato (anti %252e)',
    double.some((c) => c.includes('../etc')),
    `candidati=${double.length}`
  );
  const triple = decodeCandidates('/api/status?q=%25252e');
  check('triplo encoding decodificato', triple.length >= 3);
  const malformed = decodeCandidates('/api/status?q=%zz');
  check('encoding malformato non fa crash', Array.isArray(malformed) && malformed.length >= 1);

  console.log('--- VALIDAZIONE IP ---');
  check('IPv4 valido', isValidIp('127.0.0.1') === true);
  check('IPv4 out of range rifiutato', isValidIp('999.999.999.999') === false);
  check('IPv4 con ottetto >255 rifiutato', isValidIp('256.1.1.1') === false);
  check('stringa arbitraria rifiutata', isValidIp('not-an-ip') === false);
  check('IPv6 loopback valido', isValidIp('::1') === true);
  check('IPv6 completo valido', isValidIp('2001:db8:0:0:0:0:0:1') === true);
  check('IPv6 compresso valido', isValidIp('2001:db8::1') === true);
  check('IPv6 con scope valido', isValidIp('fe80::1%eth0') === true);
  check('IPv6 malformato rifiutato', isValidIp('2001:db8::1::2') === false);
  check('input lungo rifiutato', isValidIp('a'.repeat(50)) === false);

  console.log('--- LIMITE OPERAZIONI PER IDENTITÀ ---');
  const security = require('../src/security/security');
  let limited = false;
  for (let i = 0; i < 100; i += 1) {
    const verdict = security.mutationLimit('test-identity', 60000, 5);
    if (!verdict.allowed) {
      limited = true;
      break;
    }
  }
  check('limite mutazioni per identità applicato', limited === true);
  const otherIdentity = security.mutationLimit('altra-identità', 60000, 5);
  check('identità diverse hanno limiti separati', otherIdentity.allowed === true);

  console.log('--- AUTENTICAZIONE E RBAC ---');
  const noAuth = identityFromRequest({ get: () => '' });
  check('richiesta anonima senza ruolo', noAuth.role === null);
  const middleware = requireRole('admin');
  let blocked = false;
  middleware(
    { get: () => '', method: 'POST', path: '/test' },
    {
      status: () => ({
        json: () => {
          blocked = true;
        }
      })
    },
    () => {}
  );
  check('middleware blocca anonimi', blocked === true);

  console.log('--- MASCHERAMENTO IP NEGLI EVENTI (audit) ---');
  // IPv6 breve: prima della correzione restava IN CHIARO nel registro eventi
  // (maskIp tagliava solo oltre 10 caratteri). Il mascheramento deve valere
  // per ogni forma di indirizzo reale.
  {
    const eventoV6 = security.requestContainment('fe80::1', 'test-mascheramento');
    const registro = security.snapshot().events;
    const fonteV6 = registro.find((e) => e.detail && e.detail.includes('test-mascheramento'));
    check('evento di contenimento registrato per la prova IPv6', Boolean(fonteV6));
    check(
      'IPv6 breve mai in chiaro nel registro eventi',
      Boolean(fonteV6) && fonteV6.source.endsWith('…') && !fonteV6.source.includes('::1'),
      fonteV6 ? `source=${fonteV6.source}` : ''
    );
    check('decisione di contenimento restituita', Boolean(eventoV6 && eventoV6.decision));
  }

  console.log('');
  console.log(`RISULTATO: ${passed} PASS, ${failed} FAIL`);
  process.exit(failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('ERRORE TEST:', err);
  process.exit(1);
});
