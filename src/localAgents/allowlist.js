// ALLOWLIST CHIUSA DELLE OPERAZIONI LOCALI (Fase 3.5, lato server).
//
// "Doppia allowlist": il server conosce questa lista E l'agente Windows
// (Fase 5) ne avra' una copia speculare compilata: un comando viene accettato
// solo se l'operazione e' presente in ENTRAMBE (il server non puo' ordinare
// operazioni che l'agente non riconosce, e viceversa).
//
// - Nessuna esecuzione arbitraria di comandi shell: ogni operazione ha uno
//   schema degli argomenti con tipi e limiti verificati dal server PRIMA di
//   entrare in coda, e riverificato dall'agente al momento dell'esecuzione.
// - Le operazioni critiche (ripristino, arresto) richiedono conferma umana
//   tramite la macchina a stati ToolPlus (Fase 3.7.3): nessun booleano
//   "confirm" accettato dal client; la conferma e' vincolata a identita',
//   agente, operazione e argomenti esatti e consumata atomicamente.
//
// Lo schema usa una rappresentazione minima:
//   { tipo: 'string'|'number'|'boolean', richiesto: bool, max?: number,
//     enum?: string[], intero?: bool, min?: number, maxVal?: number }

const OPERAZIONI = {
  'server.status': {
    descrizione: 'stato del processo server (lettura)',
    critica: false,
    schema: {}
  },
  'server.start': {
    descrizione: 'avvio del processo server',
    critica: false,
    schema: {}
  },
  'server.stop': {
    descrizione: 'arresto controllato del processo server',
    critica: true,
    schema: {
      graceful: { tipo: 'boolean', richiesto: false }
    }
  },
  'server.restart': {
    descrizione: 'riavvio controllato del processo server',
    critica: true,
    schema: {
      graceful: { tipo: 'boolean', richiesto: false }
    }
  },
  'logs.read': {
    descrizione: 'lettura delle ultime righe di log locale',
    critica: false,
    schema: {
      limit: { tipo: 'number', richiesto: false, intero: true, min: 1, maxVal: 1000 }
    }
  },
  'backup.create': {
    descrizione: 'creazione di un backup dello stato locale',
    critica: false,
    schema: {
      label: { tipo: 'string', richiesto: false, max: 60 }
    }
  },
  'backup.restore': {
    descrizione: 'ripristino di un backup autorizzato (richiede conferma ToolPlus)',
    critica: true,
    schema: {
      backupId: { tipo: 'string', richiesto: true, max: 80 }
    }
  },
  'diagnostics.snapshot': {
    descrizione: 'istantanea diagnostica locale (processo, risorse)',
    critica: false,
    schema: {}
  }
};

function elenco() {
  return Object.entries(OPERAZIONI).map(([nome, op]) => ({
    operazione: nome,
    descrizione: op.descrizione,
    critica: op.critica,
    argomenti: Object.keys(op.schema)
  }));
}

function esiste(operazione) {
  return Boolean(OPERAZIONI[String(operazione || '')]);
}

function isCritica(operazione) {
  const op = OPERAZIONI[String(operazione || '')];
  return Boolean(op && op.critica);
}

// Validazione rigorosa degli argomenti contro lo schema dell'operazione.
// Rifiuta (fail-closed) qualunque campo non previsto e qualunque valore fuori
// dai limiti: l'agente riapplica lo stesso schema prima dell'esecuzione.
function validaArgomenti(operazione, args) {
  const op = OPERAZIONI[String(operazione || '')];
  if (!op) return { ok: false, reason: 'operazione non prevista dalla allowlist' };
  const argomenti = args === null || args === undefined ? {} : args;
  if (typeof argomenti !== 'object' || Array.isArray(argomenti)) {
    return { ok: false, reason: 'argomenti non validi (atteso oggetto)' };
  }
  for (const chiave of Object.keys(argomenti)) {
    if (!op.schema[chiave]) {
      return { ok: false, reason: `argomento "${chiave}" non previsto per "${operazione}"` };
    }
  }
  for (const [chiave, regola] of Object.entries(op.schema)) {
    const valore = argomenti[chiave];
    if (valore === undefined || valore === null) {
      if (regola.richiesto) return { ok: false, reason: `argomento "${chiave}" richiesto` };
      continue;
    }
    if (regola.tipo === 'string') {
      if (typeof valore !== 'string') return { ok: false, reason: `argomento "${chiave}" deve essere una stringa` };
      if (regola.max && valore.length > regola.max) {
        return { ok: false, reason: `argomento "${chiave}" oltre il limite di ${regola.max} caratteri` };
      }
      if (regola.enum && !regola.enum.includes(valore)) {
        return { ok: false, reason: `argomento "${chiave}" non ammesso` };
      }
    } else if (regola.tipo === 'number') {
      if (typeof valore !== 'number' || !Number.isFinite(valore)) {
        return { ok: false, reason: `argomento "${chiave}" deve essere un numero` };
      }
      if (regola.intero && !Number.isInteger(valore)) {
        return { ok: false, reason: `argomento "${chiave}" deve essere un intero` };
      }
      if (regola.min !== undefined && valore < regola.min) {
        return { ok: false, reason: `argomento "${chiave}" sotto il minimo ${regola.min}` };
      }
      if (regola.maxVal !== undefined && valore > regola.maxVal) {
        return { ok: false, reason: `argomento "${chiave}" sopra il massimo ${regola.maxVal}` };
      }
    } else if (regola.tipo === 'boolean') {
      if (typeof valore !== 'boolean') {
        return { ok: false, reason: `argomento "${chiave}" deve essere booleano` };
      }
    }
  }
  return { ok: true };
}

module.exports = { elenco, esiste, isCritica, validaArgomenti };
