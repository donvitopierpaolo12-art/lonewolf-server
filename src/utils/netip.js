// Utilità di rete condivise: validazione IPv4 e IPv6 senza dipendenze esterne.

function isValidIp(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 45) return false;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
  const m = v4.exec(value);
  if (m) {
    return m.slice(1).every((octet) => {
      const n = Number(octet);
      return n >= 0 && n <= 255 && String(n) === String(Number(octet));
    });
  }
  // IPv6: fino a 8 gruppi hex, compressione '::' al massimo una volta, opzionale scope id
  const withoutScope = value.split('%')[0];
  if (!/^[0-9a-fA-F:]+$/.test(withoutScope)) return false;
  const parts = withoutScope.split('::');
  if (parts.length > 2) return false;
  const groupsOf = (section) => (section === '' ? [] : section.split(':'));
  if (parts.length === 2) {
    const left = groupsOf(parts[0]);
    const right = groupsOf(parts[1]);
    if (left.length + right.length > 7) return false;
    return [...left, ...right].every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
  }
  const groups = groupsOf(withoutScope);
  if (groups.length !== 8) return false;
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

module.exports = { isValidIp };
