const config = require('../config');

// CORS configurabile: senza CORS_ORIGIN nessun header CORS viene emesso (same-origin di default).
function middleware(req, res, next) {
  const origin = config.security.corsOrigin;
  if (origin) {
    const requestOrigin = req.get('origin');
    if (requestOrigin) {
      const allowed =
        origin === '*' ||
        origin
          .split(',')
          .map((o) => o.trim())
          .includes(requestOrigin);
      if (allowed) {
        res.setHeader('Access-Control-Allow-Origin', requestOrigin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
        res.setHeader(
          'Access-Control-Allow-Headers',
          'Content-Type, x-lonewolf-admin, x-lonewolf-key, x-lonewolf-csrf'
        );
        res.setHeader('Access-Control-Max-Age', '600');
      }
    }
  }
  if (req.method === 'OPTIONS') {
    return res.status(204).end();
  }
  next();
}

module.exports = { middleware };
