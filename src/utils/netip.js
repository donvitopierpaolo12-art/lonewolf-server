// Utilità di rete condivise: validazione e CANONICALIZZAZIONE IPv4/IPv6
// senza dipendenze esterne (Node >= 20).
//
// canonicalIp(value) restituisce la forma canonica RFC 5952 dell'indirizzo o
// null se malformato. Serve a garantire che rappresentazioni testuali diverse
// dello STESSO indirizzo producano la STESSA chiave nelle strutture di
// sicurezza (hits, suspicious, blocked, limiter admin):
//   - maiuscole/minuscole hex:        2001:DB8::1 === 2001:db8::1
//   - compresso vs non compresso:     2001:db8::1 === 2001:db8:0:0:0:0:0:1
//   - zeri superflui nei gruppi:      2001:0db8:0000::1 === 2001:db8::1
//   - IPv4-mapped (decimale o hex):   ::ffff:10.0.0.1 === ::ffff:0a00:0001 === 10.0.0.1
//   - scope id (zona link-local):     fe80::1%eth0 === fe80::1 (decisione di
//     sicurezza: lo scope id non crea identita' distinte)
// Gli IPv4 non canonici (zeri iniziali: '010.0.0.1') sono AMBIGUI e vengono
// rifiutati (fail-closed), non interpretati come ottale o decimale.

const V4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function canonicalIpv4(value) {
  const m = V4_RE.exec(value);
  if (!m) return null;
  const ok = m.slice(1).every((octet) => {
    const n = Number(octet);
    return n >= 0 && n <= 255 && String(n) === octet;
  });
  if (!ok) return null;
  return `${Number(m[1])}.${Number(m[2])}.${Number(m[3])}.${Number(m[4])}`;
}

// Converte una coda IPv4 incorporata (::ffff:1.2.3.4, 64:ff9b::1.2.3.4) nei
// due gruppi esadecimali corrispondenti. Restituisce null se malformata.
function embeddedV4ToGroups(text) {
  const canon = canonicalIpv4(text);
  if (!canon) return null;
  const octets = canon.split('.').map(Number);
  const hi = ((octets[0] << 8) | octets[1]).toString(16);
  const lo = ((octets[2] << 8) | octets[3]).toString(16);
  return [hi, lo];
}

// canonicalIp: forma canonica (RFC 5952) o null.
function canonicalIp(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase();
  if (!trimmed || trimmed.length > 45) return null;
  // Scope id rimosso: la zona non e' parte dell'identita' di rete logica.
  const pct = trimmed.indexOf('%');
  const withoutScope = pct === -1 ? trimmed : trimmed.slice(0, pct);
  if (!withoutScope) return null;

  // IPv4 puro (solo forma canonica).
  if (!withoutScope.includes(':')) return canonicalIpv4(withoutScope);

  // IPv6: un solo '::', gruppi hex da 1 a 4 cifre, coda IPv4 incorporata
  // opzionale sull'ultimo gruppo.
  const doubleColon = withoutScope.split('::');
  if (doubleColon.length > 2) return null;
  const groupsOf = (section) => (section === '' ? [] : section.split(':'));
  const expandTail = (groups) => {
    if (groups.length === 0) return [];
    const last = groups[groups.length - 1];
    if (last.includes('.')) {
      const v4Groups = embeddedV4ToGroups(last);
      if (!v4Groups) return null;
      return [...groups.slice(0, -1), ...v4Groups];
    }
    return groups;
  };
  let rawGroups;
  if (doubleColon.length === 2) {
    const left = expandTail(groupsOf(doubleColon[0]));
    const right = expandTail(groupsOf(doubleColon[1]));
    if (!left || !right) return null;
    const explicit = left.length + right.length;
    if (explicit > 7) return null;
    if (explicit === 0) {
      rawGroups = new Array(8).fill('0'); // '::' -> indirizzo indefinito
    } else {
      rawGroups = [...left, ...new Array(8 - explicit).fill('0'), ...right];
    }
  } else {
    const single = expandTail(groupsOf(withoutScope));
    if (!single || single.length !== 8) return null;
    rawGroups = single;
  }
  if (!rawGroups.every((g) => /^[0-9a-f]{1,4}$/.test(g))) return null;

  const nums = rawGroups.map((g) => parseInt(g, 16));

  // IPv4-mapped (::ffff:0:0/96): forma ::ffff:a.b.c.d, poi ulteriormente
  // ridotta all'IPv4 puro dalla normalizzazione di security. ATTENZIONE
  // (Fase 18.2): la condizione NON dipende da controlli truthy/falsy sugli
  // ottetti — anche ::ffff:0.0.0.0 (tutti gli ottetti a zero) e' un
  // IPv4-mapped valido e deve coincidere con '0.0.0.0', altrimenti le due
  // forme creerebbero identita' distinte nelle mappe di sicurezza.
  const mapped =
    nums[0] === 0 && nums[1] === 0 && nums[2] === 0 && nums[3] === 0 && nums[4] === 0 && nums[5] === 0xffff;
  if (mapped) {
    const a = (nums[6] >> 8) & 0xff;
    const b = nums[6] & 0xff;
    const c = (nums[7] >> 8) & 0xff;
    const d = nums[7] & 0xff;
    return `::ffff:${a}.${b}.${c}.${d}`;
  }

  // Compressione '::': la SEQUENZA DI ZERI piu' lunga (>= 2); a parita' la
  // prima (RFC 5952). Casi particolari: tutti zero -> '::'.
  if (nums.every((n) => n === 0)) return '::';
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < nums.length; i += 1) {
    if (nums[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestLen = curLen;
        bestStart = curStart;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) bestStart = -1;
  if (bestStart === -1) return nums.map((n) => n.toString(16)).join(':');
  const head = nums
    .slice(0, bestStart)
    .map((n) => n.toString(16))
    .join(':');
  const tail = nums
    .slice(bestStart + bestLen)
    .map((n) => n.toString(16))
    .join(':');
  if (head === '') return `::${tail}`;
  if (tail === '') return `${head}::`;
  return `${head}::${tail}`;
}

function isValidIp(value) {
  return canonicalIp(value) !== null;
}

module.exports = { isValidIp, canonicalIp };
