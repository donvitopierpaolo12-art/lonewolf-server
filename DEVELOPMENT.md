# LONEWOLF SERVER — Guida allo sviluppo

## Ambienti

| Ambiente | Attivazione | Note |
| -------- | ----------- | ---- |
| development | default (`NODE_ENV` non impostato) | `npm run dev` con riavvio automatico |
| testing | `NODE_ENV=test` + `DATA_DIR` dedicato | le suite restart/errors creano i propri DATA_DIR |
| production | `NODE_ENV=production`, `ADMIN_TOKEN` e `LONEWOLF_API_KEYS` obbligatori | dietro reverse proxy impostare `TRUST_PROXY=true` |

## Variabili di ambiente complete

### Politica di validazione (Fase 17)
Tutte le variabili numeriche sono parse con `strictInt()`: **assente/vuota -> default; il valore esplicito è SEMPRE rispettato, incluso 0; solo interi nel range documentato; un valore non valido INTERROMPE l'avvio con errore chiaro (fail-fast, nessun `Number(x) || default`)**. Range principali: `PORT` 1–65535 · finestre/window 1000–3600000 ms · soglie 1–10000 · timeout step/tool 100–600000 ms · `AI_MAX_RETRIES` e `ORCH_MAX_RETRIES` 0–10 (tentativi AGGIUNTIVI) · `AI_MAX_SESSIONS` 1–10000 · `AI_MEMORY_TTL_MS` 0–31536000000 (0 = disabilita la scadenza, documentato) · `TOOL_CONFIRM_TTL_MS` 50–86400000 (TTL corti ammessi per ambienti di test) · byte limiti 1024–10485760. `TRUST_PROXY` (Fase 17.1): `true` -> 'loopback', `false`/`0`/vuota/soli spazi -> disabilitato, numero -> hop, parole chiave Express `loopback|linklocal|uniquelocal` -> passthrough, lista di IP o CIDR IPv4/IPv6 VALIDI (separati da virgola) -> passthrough; QUALSIASI altro valore (inclusi `True`, subnet malformate, prefissi fuori range) INTERROMPE l'avvio con errore chiaro: nessuna configurazione non valida viene passata silenziosamente a Express. `MAX_PAYLOAD_BYTES` è ora REALMENTE applicato da `express.json` (prima era configurazione morta) e valida il formato (`100kb`, `1mb`, `512b`).

### Server e rete
`PORT` (3000) · `HOST` (127.0.0.1; default sicuro solo loopback — per ascoltare su tutte le interfacce impostare esplicitamente `0.0.0.0`, SOLO dietro reverse proxy fidato) · `TRUST_PROXY` (false; vedi politica di validazione) · `CORS_ORIGIN` (nessuno) · `MAX_PAYLOAD_BYTES` (100kb, applicato)

### Sicurezza
`ADMIN_TOKEN` · `LONEWOLF_API_KEYS` (JSON) · `RATE_WINDOW_MS` (60000) · `RATE_LIMIT_MAX` (120) · `BLOCK_DURATION_MS` (300000) · `SUSPICIOUS_THRESHOLD` (8) · `AUTH_ADMIN_MAX_FAILURES` (5; fallimenti di autenticazione tollerati su `/api/security/unblock` prima del blocco, Fase 17.2) · `AUTH_ADMIN_WINDOW_MS` (900000) · `AUTH_ADMIN_BLOCK_MS` (900000) · `MUTATION_WINDOW_MS` (60000) · `MUTATION_MAX` (30)

### Agenti CORE & GUARD
`CORE_CHECK_MS` (5000) · `CORE_CPU_THRESHOLD` (90) · `CORE_HEAP_THRESHOLD` (90) · `GUARD_WINDOW_MS` (60000) · `GUARD_REPEATED_THRESHOLD` (5) · `GUARD_BURST_THRESHOLD` (25) · `GUARD_CAUTION_THRESHOLD` (5) · `GUARD_ALERT_THRESHOLD` (15) · `GUARD_DIGEST_MS` (15000)

### Orchestratore
`ORCH_STEP_TIMEOUT_MS` (5000) · `ORCH_MAX_STEPS` (10) · `ORCH_MAX_RETRIES` (1)

### AI Core
`AI_PROVIDERS` (JSON array, vedi validazione sotto) · `AI_REQUEST_TIMEOUT_MS` (20000) · `AI_MAX_RETRIES` (2) · `AI_MAX_CONTEXT` (10) · `AI_MAX_SESSIONS` (200; intero in [1, 10000]; un valore non valido INTERROMPE l'avvio) · `AI_MEMORY_LIMIT` (50) · `AI_MEMORY_TTL_MS` (2592000000 = 30 giorni; 0 disabilita la scadenza delle lezioni) · `AI_MAX_OUTPUT_BYTES` (262144)

#### Validazione di AI_PROVIDERS (Fase 17.1)
Se `AI_PROVIDERS` è impostata DEVE essere rigorosamente valida, altrimenti l'avvio viene INTERROTTO (fail-fast): JSON valido, array, ogni elemento oggetto; campi obbligatori `name`, `baseUrl`, `model` (stringhe non vuote); nomi provider UNIVOCI; `baseUrl` URL valido con protocollo `http`/`https`; campi opzionali tipizzati (`type`/`apiKeyEnv` stringhe, `enabled` booleano, `timeoutMs` intero in [100, 600000] con assente -> timeout globale `AI_REQUEST_TIMEOUT_MS`, `maxRetries` intero in [0, 10], `costPer1kInput`/`costPer1kOutput` numeri FINITI >= 0, senza NaN/Infinity/negativi/stringhe). Nessun segreto nei messaggi d'errore. La stessa validazione è applicata anche a livello `providerManager` (difesa in profondità). Prima della Fase 17.1 un JSON malformato diventava silenziosamente "nessun provider".

#### Politica di retry UNICA (Fase 17.1)
TUTTO il retry vive nel Provider Manager (`providerManager.chat()`): retry per provider, backoff esponenziale e fallback lungo la catena. Il reasoning engine NON ritenta mai: passa il proprio validator di output a `chat()` tramite `options.validate`, così anche una risposta strutturalmente valida ma semanticamente non utilizzabile conta come un tentativo fallito della STESSA politica. **Numero totale di richieste HTTP per richiesta logica = SOMMA su ogni provider abilitato di (maxRetries + 1)** — nessuna moltiplicazione esterno × interno (prima della Fase 17.1 il caso "risposta rifiutata dal validator" poteva arrivare a (maxRetries+1)² richieste). `AI_MAX_RETRIES=0` -> UNA SOLA richiesta totale per richiesta logica. Esaurito il budget -> fallback deterministico, senza ulteriori richieste. Verificato sul numero esatto di richieste HTTP in `tests/aiReasoningRetry.test.js` e `tests/aiProvider.test.js`.

#### Semantica di maxRetries (Fase 16.1)
`maxRetries` (per provider in `AI_PROVIDERS`, oppure globale via `AI_MAX_RETRIES`) è il numero di TENTATIVI AGGIUNTIVI dopo il primo: `maxRetries=0` -> una sola chiamata; `1` -> due chiamate totali; `2` -> tre. Coerente con il ciclo di retry di `reasoningEngine`. Solo interi da 0 a 10: valori negativi, decimali, stringhe o superiori al limite INTERROMPONO l'avvio (fail-fast). Backoff esponenziale deterministico tra i tentativi (500ms, 1000ms, 2000ms... plafoniera 5s), interrompibile via `AbortSignal`; il ciclo si ferma alla prima risposta valida.

#### Validazione delle risposte provider (Fase 16.1)
Una risposta HTTP 200 NON è automaticamente un successo: deve rispettare il protocollo openai-compatible (`choices` array non vuoto, `message` oggetto, `content` stringa non vuota). Risposte con `choices: []`, senza `choices`, con `message` mancante, `content` vuoto o di tipo errato, con errore applicativo (`{error: ...}`) o con struttura non supportata producono un errore controllato (`PROVIDER_RESPONSE`), NON marcano il provider come `operativo` e NON contabilizzano token/costo/chiamate. `usage` è opzionale: i campi mancanti producono 0, mai valori inventati.

### ToolPlus
`TOOL_TIMEOUT_MS` (5000) · `TOOL_MAX_OUTPUT_BYTES` (262144) · `TOOL_CONFIRM_TTL_MS` (300000)

### Sessioni web (Fase 3.1)
`SESSION_TTL_MS` (43200000 = 12 h) · `SESSION_IDLE_MS` (1800000 = 30 min) · `SESSION_MAX` (100) · `SESSION_SECURE` (cookie Secure solo con modalità HTTPS remota esplicita). Le sessioni sono SOLO in memoria: nessun flag di persistenza esiste per scelta di sicurezza.

### Log di processo (Fase 3.4)
`LOG_BUFFER_MAX` (1000; range 100–100000) · `LOG_MAX_LINE_LENGTH` (2000) · `LOG_MAX_LIMIT` (500; cap della paginazione GET /api/logs)

### Backup (Fase 3.3) e agente locale (Fasi 3.5/3.6)
`BACKUP_MAX` (50; numero massimo di backup conservati in `<DATA_DIR>/backups`) · `AGENT_STDIN` (`1` = canale di arresto controllato via stdin ATTIVO; default disattivo). Il TTL dei comandi agente è FISSO a 5 minuti (vincolo di progetto, non configurabile).

### Persistenza
`DATA_DIR` · `STATE_SAVE_MS` (10000) · `SHUTDOWN_TIMEOUT_MS` (5000) · `PERSIST_HMAC_KEY` (min 32 caratteri; HMAC-SHA256 dello stato E dell'ancora esterna, rotazione con `PERSIST_HMAC_KEY_PREVIOUS`) · `PERSIST_HMAC_REQUIRED` (`true` = fail-closed senza chiave) · `PERSIST_HMAC_MIGRATE` (`legacy` = migrazione una tantum degli stati pre-HMAC). Il server e SINGLE-INSTANCE per `DATA_DIR`: il lock `server.lock` rifiuta avvii concorrenti e si auto-ripristina dopo un crash.

## Comandi

```bash
npm start | npm run dev
npm run test:unit | npm test | npm run test:agents | npm run test:restart | npm run test:errors | npm run test:load
npm run lint | npm run format:check | npm run format
```

## CI (GitHub Actions)

Workflow `.github/workflows/ci.yml`, matrice Node 20/22:

1. install -> 2. eslint -> 3. prettier --check -> 4. `npm audit --audit-level=critical` -> 5. test unitari -> 6. test integrazione con server dedicato (attesa con `tests/wait_for_server.js`) -> 7. test persistenza/recovery -> 8. test carico SSE -> 9. verifica avvio/arresto controllato.

La pipeline fallisce su errori reali di lint, formattazione, audit critici o test.

## Convenzioni

- CommonJS, nessuna dipendenza runtime oltre express e helmet.
- Ogni nuovo modulo persistente registra collector + validator in `stateStore`.
- Nessun segreto nel codice: solo env. Nessun dato simulato: stato dichiarato onestamente.
- Nuovi endpoint mutanti: sempre `requireRole` e audit via `security.noteSystemEvent`.
