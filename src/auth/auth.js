const config = require('../config');
const security = require('../security/security');
const crypto = require('crypto');
const { isValidIp } = require('../utils/netip');

// RUOLI: viewer < operator < admin. Le chiavi API vengono lette da env al require,
// conservate solo come hash SHA-256 in memoria e mai loggate né restituite.
const ROLE_LEVELS = { viewer: 1, operator: 2, admin: 3 };

const keys = new Map(); // hash -> ruolo
const keyUsage = new Map(); // hash -> { count, lastAt }

function hashKey(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex');
}

function loadKeys() {
  const raw = config.auth.apiKeys;
  if (!raw || raw.__invalid) return;
  for (const [key, role] of Object.entries(raw)) {
    if (typeof key !== 'string' || key.length < 8) continue;
    if (!ROLE_LEVELS[role]) continue;
    keys.set(hashKey(key), role);
  }
}

function identityFromRequest(req) {
  const adminHeader = String(req.get(config.auth.adminHeader) || '');
  const adminValid = Boolean(config.adminToken) && timingSafe(adminHeader, String(config.adminToken));
  if (adminValid) return { role: 'admin', via: 'admin_token', id: 'admin' };

  const keyHeader = String(req.get(config.auth.keyHeader) || '');
  if (keyHeader) {
    const hash = hashKey(keyHeader);
    const role = keys.get(hash);
    if (role) {
      const usage = keyUsage.get(hash) || { count: 0, lastAt: 0 };
      usage.count += 1;
      usage.lastAt = Date.now();
      keyUsage.set(hash, usage);
      return { role, via: 'api_key', id: `key-${hash.slice(0, 12)}` };
    }
  }
  return { role: null, via: 'anonimo', id: null };
}

function timingSafe(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function requireRole(minimumRole) {
  const required = ROLE_LEVELS[minimumRole] || 3;
  return (req, res, next) => {
    const identity = identityFromRequest(req);
    req.identity = identity;
    if (!identity.role) {
      return res.status(401).json({
        success: false,
        error: `Autenticazione richiesta per questa operazione (ruolo minimo: ${minimumRole})`
      });
    }
    if (ROLE_LEVELS[identity.role] < required) {
      security.noteSystemEvent('auth_denied', `ruolo ${identity.role} insufficiente per ${req.method} ${req.path}`);
      return res.status(403).json({
        success: false,
        error: `Permesso negato: ruolo "${identity.role}" insufficiente (richiesto: ${minimumRole})`
      });
    }
    // rate limit per identità sulle operazioni in scrittura
    if (req.method !== 'GET') {
      const verdict = security.mutationLimit(identity.id, config.auth.mutationWindowMs, config.auth.mutationMax);
      if (!verdict.allowed) {
        return res.status(429).json({
          success: false,
          error: 'Troppe operazioni amministrative per questa identità',
          retryAfterMs: verdict.retryAfterMs
        });
      }
    }
    next();
  };
}

function isValidKeyConfig() {
  return Boolean(config.auth.apiKeys) && !config.auth.apiKeys.__invalid;
}

function snapshot() {
  return {
    keysConfigured: keys.size,
    keyConfigValid: isValidKeyConfig(),
    adminTokenEnabled: Boolean(config.adminToken),
    roles: Object.keys(ROLE_LEVELS),
    usage: [...keyUsage.entries()].map(([hash, u]) => ({ key: `key-${hash.slice(0, 12)}`, ...u }))
  };
}

loadKeys();

// Re-export di isValidIp (implementazione in src/utils/netip.js) per compatibilità con l'API pubblica.
module.exports = { requireRole, identityFromRequest, snapshot, isValidIp, ROLE_LEVELS };
