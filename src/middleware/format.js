// NEGOTIAZIONE FORMATO JSON/XML (Security Foundation).
// JSON resta il formato principale e predefinito. XML e' un formato aggiuntivo:
// - input: Content-Type application/xml|text/xml -> parse sicuro in req.body;
// - output: Accept che preferisce application/xml -> serializzazione XML.
// Il middleware NON duplica alcun controllo: auth, RBAC, CSRF, rate limiting,
// audit e sicurezza restano gli stessi percorsi gia' presenti in app.js.
const security = require('../security/security');
const { parseXmlSafe, serializeResponseXml } = require('../utils/xmlSafe');

const XML_CONTENT_TYPES = new Set(['application/xml', 'text/xml']);

function isXmlRequest(req) {
  const tipo = String(req.headers['content-type'] || '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  return XML_CONTENT_TYPES.has(tipo);
}

// express.text deposita in req.body la stringa grezza per i content-type XML:
// qui la convertiamo in oggetto con gli stessi limiti e la stessa forma di
// errore del percorso JSON. Un payload XML rifiutato e' conteggiato dalla
// sicurezza come payload non valido (stessa trata del JSON malformato).
function xmlBodyParser(req, res, next) {
  if (!isXmlRequest(req)) return next();
  const raw = typeof req.body === 'string' ? req.body : '';
  const esito = parseXmlSafe(raw);
  if (!esito.ok) {
    security.noteInvalidPayload(req);
    return res.status(esito.status).json({
      success: false,
      error: `${esito.message} (${esito.code})`
    });
  }
  req.body = esito.value;
  req.xmlParsed = true;
  next();
}

// Output: solo su esplicita preferenza XML dell'Accept (default: JSON).
// L'override di res.json mantiene invariato il comportamento di tutte le
// route: nessuna route deve conoscere il formato.
function xmlResponseNegotiator(req, res, next) {
  const accetta = String(req.headers.accept || '');
  const vuoleXml = /application\/xml|text\/xml/i.test(accetta) && !/application\/json/i.test(accetta);
  if (!vuoleXml) return next();
  res.json = (payload) => {
    res.set('Content-Type', 'application/xml; charset=utf-8');
    return res.send(serializeResponseXml(payload === undefined ? null : payload));
  };
  next();
}

module.exports = { xmlBodyParser, xmlResponseNegotiator, isXmlRequest };
