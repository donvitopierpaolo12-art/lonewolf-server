// LAYER XML SICURO (Security Foundation).
// Principi:
// - Nessun DTD: ogni `<!DOCTYPE` o `<!ENTITY` e' rifiutato a monte del parsing
//   (fail-closed). fast-xml-parser non risolve entita' esterne e processa solo
//   le 5 entita' predefinite + i riferimenti numerici: non esiste un meccanismo
//   di espansione custom, quindi una XML bomb via entita' e' impossibile per
//   costruzione; i limiti di profondita'/elementi difendono il resto.
// - Conversioni deterministiche XML <-> JSON (array sempre come lista, attributi
//   con prefisso '@_', nodo testo '#text').
// - Errori strutturati con lo stesso schema del SERVER ({ success, error }).
const { XMLParser, XMLValidator } = require('fast-xml-parser');
const config = require('../config');

const PARSER_OPTIONS = Object.freeze({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  textNodeName: '#text',
  parseTagValue: true,
  parseAttributeValue: true,
  trimValues: true,
  ignoreDeclaration: true,
  ignorePiTags: true,
  processEntities: {
    // Solo le 5 entita' predefinite XML + riferimenti numerici: nessuna tabella
    // di entita' custom e' possibile.
    html: false
  },
  allowBooleanAttributes: true,
  isArray: () => false
});

function contaStruttura(raw) {
  // Scansione lineare (iterativa, nessuna ricorsione): profondita' massima e
  // numero di tag di apertura/autoclosing. I commenti e le CDATA non contano
  // come elementi ma vengono gestiti dal validator.
  let depth = 0;
  let maxDepth = 0;
  let elements = 0;
  const len = raw.length;
  let i = 0;
  while (i < len) {
    const open = raw.indexOf('<', i);
    if (open === -1) break;
    if (raw.startsWith('<!--', open)) {
      const close = raw.indexOf('-->', open);
      if (close === -1) return { malformato: true };
      i = close + 3;
      continue;
    }
    if (raw.startsWith('<![CDATA[', open)) {
      const close = raw.indexOf(']]>', open);
      if (close === -1) return { malformato: true };
      i = close + 3;
      continue;
    }
    if (raw.startsWith('</', open)) {
      depth -= 1;
      if (depth < 0) return { malformato: true };
      i = open + 2;
      continue;
    }
    const close = raw.indexOf('>', open);
    if (close === -1) return { malformato: true };
    const tag = raw.slice(open + 1, close);
    if (tag.endsWith('/')) {
      elements += 1;
    } else if (tag.startsWith('?') || tag.startsWith('!')) {
      // dichiarazioni/PI: non contano come elementi
    } else {
      elements += 1;
      depth += 1;
      if (depth > maxDepth) maxDepth = depth;
    }
    i = close + 1;
  }
  return { malformato: false, maxDepth, elements };
}

// Parse sicuro: ritorna { ok: true, value } oppure
// { ok: false, status, code, message }.
function parseXmlSafe(raw) {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return { ok: false, status: 400, code: 'xml.empty', message: 'Payload XML vuoto' };
  }
  if (/<!DOCTYPE/i.test(raw)) {
    return { ok: false, status: 400, code: 'xml.doctypeRejected', message: 'DOCTYPE non ammesso (DTD disabilitato)' };
  }
  if (/<!ENTITY/i.test(raw)) {
    return { ok: false, status: 400, code: 'xml.entityRejected', message: 'Dichiarazioni ENTITY non ammesse' };
  }
  const struttura = contaStruttura(raw);
  if (struttura.malformato) {
    return { ok: false, status: 400, code: 'xml.malformed', message: 'XML malformato' };
  }
  if (struttura.maxDepth > config.xml.maxDepth) {
    return {
      ok: false,
      status: 400,
      code: 'xml.depthExceeded',
      message: `Profondita' massima ${config.xml.maxDepth} superata`
    };
  }
  if (struttura.elements > config.xml.maxElements) {
    return {
      ok: false,
      status: 400,
      code: 'xml.elementsExceeded',
      message: `Numero massimo di elementi (${config.xml.maxElements}) superato`
    };
  }
  const validazione = XMLValidator.validate(raw, { allowBooleanAttributes: true });
  if (validazione !== true) {
    return { ok: false, status: 400, code: 'xml.malformed', message: `XML malformato: ${validazione.err.msg}` };
  }
  try {
    const parser = new XMLParser(PARSER_OPTIONS);
    const value = parser.parse(raw);
    const chiavi = Object.keys(value);
    if (chiavi.length !== 1) {
      return {
        ok: false,
        status: 400,
        code: 'xml.root',
        message: 'Un documento XML deve avere un unico elemento radice'
      };
    }
    return { ok: true, value, root: chiavi[0] };
  } catch (err) {
    return { ok: false, status: 400, code: 'xml.malformed', message: 'XML non processabile' };
  }
}

function escapeXmlText(value) {
  return String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

function escapeXmlAttr(value) {
  return escapeXmlText(value).replace(/"/g, '&quot;');
}

// Conversione JSON -> XML (deterministica, per le risposte).
// Convenzioni inverse del parse: '@_' = attributo, '#text' = contenuto testuale,
// array = ripetizione del tag.
function jsonToXml(name, value, indentazione = 0) {
  const pad = '  '.repeat(indentazione);
  if (value === null || value === undefined) {
    return `${pad}<${name}/>`;
  }
  if (Array.isArray(value)) {
    return value.map((item) => jsonToXml(name, item, indentazione)).join('\n');
  }
  if (typeof value === 'object') {
    const attributi = Object.entries(value)
      .filter(([k]) => k.startsWith('@_'))
      .map(([k, v]) => ` ${k.slice(2)}="${escapeXmlAttr(v)}"`)
      .join('');
    const figli = Object.entries(value).filter(([k]) => k !== '@_' && k !== '#text');
    const testo = typeof value['#text'] === 'string' ? value['#text'] : '';
    if (figli.length === 0 && testo === '') {
      return `${pad}<${name}${attributi}/>`;
    }
    const corpo = []
      .concat(testo !== '' ? `${pad}  ${escapeXmlText(testo)}` : [])
      .concat(figli.map(([k, v]) => jsonToXml(k, v, indentazione + 1)))
      .join('\n');
    return `${pad}<${name}${attributi}>\n${corpo}\n${pad}</${name}>`;
  }
  return `${pad}<${name}>${escapeXmlText(value)}</${name}>`;
}

// Serializza la risposta API nello stesso involucro usato da res.json,
// con radice <response>.
function serializeResponseXml(payload) {
  const body = jsonToXml('response', payload === undefined ? null : payload, 0);
  return `<?xml version="1.0" encoding="UTF-8"?>\n${body}`;
}

module.exports = { parseXmlSafe, jsonToXml, serializeResponseXml, contaStruttura };
