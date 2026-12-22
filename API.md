# LONEWOLF SERVER — API Reference

Tutte le risposte JSON hanno `success: true|false`. Le mutazioni richiedono autenticazione (RBAC).

## Autenticazione

| Header | Ruolo |
| ------ | ----- |
| `x-lonewolf-admin: $ADMIN_TOKEN` | admin |
| `x-lonewolf-key: <chiave>` | ruolo assegnato in `LONEWOLF_API_KEYS` |

Ruoli: `viewer` (lettura aree protette) < `operator` (esecuzione AI/tool/task) < `admin` (kill switch, conferme, sblocchi, memoria).

## API storiche (Fasi 1-5)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/status` | pubblico | Stato, uptime, timestamp |
| GET | `/api/time` | pubblico | Data/ora ISO, it-IT, unix |
| GET | `/api/metrics` | viewer | Metriche reali + snapshot sicurezza |
| GET | `/api/security` | viewer | Protezioni, contatori, blocchi, eventi |
| GET | `/api/events` | viewer | Flusso SSE (snapshot, metrics, security, agents); richiede sessione/chiave |
| GET | `/api/agents` | viewer | Stato CORE e GUARD, registro, comunicazioni |
| POST | `/api/security/unblock` | Sblocco IP (admin; IPv4 e IPv6) |
| POST | `/api/security/keys/create` | Crea una nuova API key a runtime (admin; Fase 20; valore mostrato UNA sola volta) |
| POST | `/api/security/keys/reload` | Ricarica le API key dall'ambiente senza riavvio (admin; Fase 19) |
| POST | `/api/security/keys/revoke` | Revoca (o ripristina) una chiave API a runtime (admin; Fase 19) |

### Sblocco amministrativo e limiter dedicato (Fase 17.2)

`POST /api/security/unblock` con header `x-lonewolf-admin: $ADMIN_TOKEN` e body
`{"ip": "<IPv4 o IPv6>"}`. Il confronto del token usa `crypto.timingSafeEqual`
e il token non è mai scritto in log o eventi.

Questo endpoint è VOLUTAMENTE escluso dal rate limiting generale e dal controllo
dei blocchi IP (eccezione `adminEscape`: un IP bloccato deve poter richiedere lo
sblocco). Per impedire il brute force del token, l'autenticazione di QUESTO
endpoint ha un limiter dedicato per IP normalizzato:

- fallimenti di autenticazione (header assente o errato): `401`;
- al superamento di `AUTH_ADMIN_MAX_FAILURES` (default 5) nella finestra
  `AUTH_ADMIN_WINDOW_MS` (default 15 min): la sorgente è bloccata e riceve
  `429` con `retryAfterMs` — indipendentemente dal token fornito (anche
  corretto) finché il blocco non scade (`AUTH_ADMIN_BLOCK_MS`, default 15 min);
- un'autenticazione VALIDA azzera il contatore della sorgente;
- lo sblocco manuale di un IP azzera anche il suo contatore di fallimenti;
- gli altri endpoint NON sono influenzati da questo limiter.

### Gestione runtime delle chiavi API (Fase 19)

Endpoint NON pubblici: richiedono il ruolo `admin` (via `x-lonewolf-admin` o
chiave API con ruolo admin) e restano coperti dal limiter di mutazione per
identita (`MUTATION_MAX`/`MUTATION_WINDOW_MS`).

- `POST /api/security/keys/revoke` con body `{"id": "key-<prefisso hash>"}`:
  revoca IMMEDIATA della chiave; le richieste successive con quella chiave
  ricevono `401` e generano l'evento `auth_key_rivocata_usata`. La revoca
  vince sempre su reload e riavvii (e persistita nello stato). Con
  `{"id": "...", "ripristina": true}` una chiave revocata viene riabilitata.
- `POST /api/security/keys/reload` (nessun body): ricarica `LONEWOLF_API_KEYS`
  dall'ambiente aggiornato SENZA riavvio; le chiavi revocate restano revocate.
- `POST /api/security/keys/create` con body `{"role": "viewer|operator|admin"}`
  (Fase 20): genera una nuova chiave con CSPRNG (32 byte), la conserva SOLO
  come hash SHA-256 e la restituisce UNA sola volta nella risposta (`{"id",
  "role", "key"}`): il valore in chiaro non esiste piu da nessuna parte dopo
  questa risposta. La chiave creata e subito utilizzabile, persistita nello
  stato (sopravvive a riavvii e reload), revocabile con `/keys/revoke`. Le
  chiavi create a runtime sono limitate (`CUSTOM_CAP` 100).
- Le risposte contengono solo id pubblici (`key-<prefisso hash>`) e conteggi:
  le chiavi in chiaro non compaiono mai in risposte, log o eventi.

## AI Core (Fase 8)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/ai/status` | viewer | Modalita, statistiche, provider, token, costi, memoria |
| POST | `/api/ai/reason` | operator | `{goal, sessionId?, correction?}` -> risultato con audit trail; `goal` deve essere stringa (400 se non-stringa), max `goalMaxChars` (default 8000, 413 oltre) |
| GET | `/api/ai/memory?limit=N` | viewer | Lezioni in memoria controllata |
| POST | `/api/ai/memory/clear` | admin | Azzera la memoria |

## Orchestratore (Fase 9, piani Fase 15)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/orchestrator/status` | viewer | Statistiche, specialisti, cronologia, limiti |
| POST | `/api/orchestrator/task` | operator | `{description}` -> steps eseguiti con esito verificato |
| POST | `/api/orchestrator/plan` | operator | `{description}` -> piano di task con dipendenze, priorita e agente assegnato (Fase 15.2) |
| GET | `/api/orchestrator/plans/:planId` | viewer | Piano con stato dei task e prossimi task pronti |
| POST | `/api/orchestrator/plans/:planId/execute` | operator | Esegue il piano attraverso l'orchestrator: governance, dipendenze, retry con backoff; 409 se gia in esecuzione |
| POST | `/api/orchestrator/plans/:planId/cancel` | operator | Cancellazione controllata di un piano in esecuzione |

### Piani di task (Fase 15.2)

`POST /api/orchestrator/plan` suddivide la descrizione in sotto-attivita con
dipendenze (`dependsOn`), priorita (`normale`/`alta`) e agente selezionato per
parola chiave (developer/researcher/planner/analyst). Il piano e validato prima
della restituzione: duplicati, dipendenze inesistenti, cicli (algoritmo di
Kahn), descrizioni vuote e numero massimo di step sono rifiutati con `400`.
I task transitano per `pending -> running -> completed/failed/timeout` con
retry controllati (cap `ORCH_MAX_RETRIES`); i task `running` interrotti da un
riavvio tornano `pending` o `failed` oltre `ORCH_STEP_TIMEOUT_MS`.

## Agent Governance (Fase 15.1)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/agents/governance` | viewer | Registro agenti: identita, ruolo, permessi, stato, health, attivita |
| POST | `/api/agents/governance/:id/disable` | admin | Disattiva un agente (anche a livello di servizio) |
| POST | `/api/agents/governance/:id/enable` | admin | Riattiva un agente |

Nessun agente puo aumentare autonomamente i propri privilegi: le mutazioni
(enable/disable/revoke/permessi) sono consentite solo a un'identita admin o al
sistema, e ogni esecuzione strumento passata a ToolPlus e ogni messaggio in
uscita e sottoposto ad `assertAllowed()` (least privilege, fail-closed).

## Cross-Review (Fase 15.3)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/agents/cross-review` | viewer | Riepilogo revisioni per classificazione e conflitti aperti |
| GET | `/api/agents/cross-review?taskId=X` | viewer | Revisioni e verdetto (`unreviewed/agreed/conflict/arbitrated`) di un task |
| POST | `/api/agents/cross-review/arbitrate` | admin | `{taskId, classification, motivation}` arbitraggio di un conflitto |

Classificazioni ammesse: `Verified`, `Partially verified`, `Unverified`,
`Contradictory`, `Rejected`. Un `Verified` richiede evidenze non vuote; la
self-review e bloccata e il revisore deve essere un agente abilitato in
governance, diverso dall'executor: il revisore analizza INDIPENDENTEMENTE il
risultato grezzo (non il verdetto dell'executor) e lo confronta con
l'obiettivo originale. In caso di disaccordo tra revisioni interviene
automaticamente un TERZO agente (diverso da executor e reviewer) che arbitra
sul risultato grezzo; il controllo amministrativo via endpoint resta
disponibile. Se non esistono agenti indipendenti disponibili il risultato
resta `Unverified` con il motivo registrato.

## ToolPlus (Fase 10, conferme Fase 14)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/tools` | viewer | Registry, statistiche, audit, kill switch |
| POST | `/api/tools/:name/execute` | operator | `{args, confirmationId?}`; i tool `high` senza `confirmationId` rispondono 409 con una richiesta di conferma |
| GET | `/api/tools/confirmations` | admin | Richieste attive (pending/approved) e cronologia |
| POST | `/api/tools/confirmations/:id/confirm` | admin | Approva: `pending -> approved` (NON esegue il tool) |
| POST | `/api/tools/confirmations/:id/reject` | admin | Rifiuta: `pending -> rejected` |
| POST | `/api/tools/kill-switch` | admin | `{reason}` attiva il kill switch |
| DELETE | `/api/tools/kill-switch` | admin | Rilascia |

### Macchina a stati delle conferme (Fase 14)

Ogni richiesta di conferma segue una macchina a stati esplicita, senza
transizioni inverse:

```
pending ---> approved ---> consumed
   |             |
   |             +--> expired
   +--> rejected
   +--> expired
```

- `pending`: richiesta creata (da un operator tramite execute su un tool
  `high`), in attesa di approvazione.
- `approved`: approvata da un amministratore; l'autorizzazione NON e ancora
  stata usata.
- `consumed`: autorizzazione utilizzata con successo (una sola volta).
- `rejected`: rifiutata esplicitamente da un amministratore.
- `expired`: scaduta (TTL `TOOL_CONFIRM_TTL_MS`, default 300000) prima
  dell'approvazione o dell'uso.

Regole applicate a livello di servizio (non solo HTTP):

- Solo un'identita `admin` puo approvare o rifiutare; i tentativi non autorizzati
  sono tracciati nell'audit delle conferme (`approve_denied`, `reject_denied`).
- L'approvazione NON consuma e NON esegue nulla.
- Il consumo accetta solo richieste `approved` non scadute e verifica che tool,
  parametri e richiedente corrispondano ESATTAMENTE alla richiesta originale.
- Il consumo e atomico: una stessa autorizzazione non puo essere usata due
  volte, nemmeno con richieste HTTP simultanee.
- Le richieste in stato terminale (`consumed`, `rejected`, `expired`) non sono
  piu riutilizzabili e vengono rimosse dalle richieste attive.

### Esempio completo (flusso valido)

```bash
# 1. L'operator esegue un tool high senza confirmationId -> 409 + richiesta
POST /api/tools/maintenance.message/execute
x-lonewolf-key: <chiave operator>
{"args": {"message": "manutenzione programmata"}}
# -> 409 {"requiresConfirmation": true, "confirmationId": "<uuid>", "state": "pending", ...}

# 2. L'admin approva -> 200, stato approved (nessuna esecuzione)
POST /api/tools/confirmations/<uuid>/confirm
x-lonewolf-admin: $ADMIN_TOKEN
{}
# -> 200 {"success": true, "state": "approved", "confirmationId": "<uuid>", ...}

# 3. L'operator esegue con l'autorizzazione approvata -> 200 (una sola volta)
POST /api/tools/maintenance.message/execute
x-lonewolf-key: <chiave operator>
{"args": {"message": "manutenzione programmata"}, "confirmationId": "<uuid>"}
# -> 200 {"success": true, ...}

# 4. Una seconda esecuzione con lo stesso id -> 403 (autorizzazione consumata)
# -> 403 {"success": false, "error": "richiesta di conferma inesistente o gia utilizzata"}
```

Errori tipici: `403` approvazione non admin / parametri o richiedente non
conformi / autorizzazione gia utilizzata; `400` richiesta scaduta, gia
approvata o gia rifiutata; `409` richiesta di conferma necessaria.

## Monitoraggio (Fase 11)

| Metodo | Endpoint | Descrizione |
| ------ | -------- | ----------- |
| GET | `/api/monitoring` | viewer | Vista aggregata server/agenti/AI/tool/alert |
| GET | `/api/monitoring/prometheus` | viewer | Export Prometheus (`text/plain; version=0.0.4`) |
| GET | `/api/monitoring/alerts` | viewer | Alert engine con deduplica |

## Eventi SSE (tipi)

`snapshot`, `metrics`, `security`, `security_observation`, `agents`, `sse_connect`, `sse_disconnect`, `ai`, `tools`, `alert`, `alert_resolved`, `bus_error`.

## Sessioni web (Fase 3.1)

Autenticazione browser senza token in localStorage: sessione in memoria
(CSPRNG 32 byte), cookie `lw_session` HttpOnly, SameSite=Strict, Path=/.
TTL assoluto 12 h, inattivita 30 min, massimo 100 sessioni (eviction LRU).
Al riavvio tutte le sessioni muoiono (nessuna persistenza, scelta di
sicurezza). L'id di sessione non compare mai in log, eventi o risposte.

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| POST | `/api/auth/login` | pubblico | `{key: "<chiave o ADMIN_TOKEN>"}` -> cookie di sessione + token CSRF nel corpo (una sola volta) |
| GET | `/api/auth/csrf` | sessione | Token CSRF della sessione corrente |
| POST | `/api/auth/logout` | sessione (CSRF) | Revoca della sessione corrente |
| GET | `/api/auth/session` | sessione | Stato della sessione (ruolo, scadenze; nessun id) |
| GET | `/api/auth/sessions` | admin | Elenco delle sessioni attive |
| POST | `/api/auth/sessions/:id/revoke` | admin (CSRF) | Revoca individuale |
| POST | `/api/auth/sessions/revoke-all` | admin (CSRF) | Revoca globale |

Rotazione: ogni login revoca la sessione precedente e ne crea una nuova
(l'id cambia sempre). La revoca di una chiave API invalida a catena le
sessioni create con quella chiave.

## CSRF (Fase 3.2)

Token autenticato vincolato alla sessione: `HMAC-SHA256(segretoDiSessione,
idHash)`, segreto casuale indipendente conservato solo in memoria, verifica
timing-safe, consegnato UNA volta (mai in cookie). Obbligatorio su TUTTE le
richieste mutative autenticate a cookie nell'header `x-lonewolf-csrf`; le
richieste via header `x-lonewolf-*` sono esenti; policy Origin/Referer
esplicita (allowlist loopback + CORS configurate, mai `*`).

## Backup e ripristino (Fase 3.3)

Backup in `<DATA_DIR>/backups`, identificativi e nomi generati dal server,
scrittura atomica, verifica multi-livello (checksum per file, indice,
HMAC e COERENZA DI GENERAZIONE tra stato e ancora: un HMAC valido con
stato/ancora di generazioni diverse e rifiutato).

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/backups` | admin | Elenco con esito verifica |
| POST | `/api/backups` | admin (CSRF) | Creazione backup |
| GET | `/api/backups/:id/verify` | admin | Verifica integrita |
| POST | `/api/backups/:id/restore` | admin (CSRF) | Senza `confirm: true` -> 409 `requiresConfirmation`; con conferma -> snapshot automatico dello stato corrente, staging e riavvio controllato |

Il restore non puo riattivare credenziali revocate: al riavvio le revoche
sono l'UNIONE tra stato corrente e stato ripristinato, un kill switch attivo
resta attivo (sia quello dei tool sia quello degli agenti), gli agenti
revocati restano revocati, i comandi agente non terminali provenienti dal
backup sono ANNULLATI (un backup non rimette in moto operazioni di una
generazione precedente) e i backup manomessi al boot sono quarantenati senza
essere applicati. Gli stati correnti non vengono sovrascritti in place: lo
staging viene attivato solo dopo la verifica completa.

## Log di processo (Fase 3.4)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/logs?since=&limit=` | viewer | Ring buffer stdout/stderr redatto, con paginazione `since`/`limit` (default 200, cap `LOG_MAX_LIMIT`) |

Redazione preventiva PRIMA della conservazione: ADMIN_TOKEN, chiavi
provider (`sk-`), token GitHub/AWS, JWT, chiavi private PEM, assegnamenti
`password/secret/token=`, cookie di sessione, id di sessione mascherati.
Buffer solo in memoria (default 1000 righe, `LOG_BUFFER_MAX`); righe oltre
`LOG_MAX_LINE_LENGTH` troncate. NON e il flusso eventi: quelli restano su
`/api/events` (SSE).

## Agenti locali — lato server (Fase 3.5)

Governance per l'agente Windows del Control Center (il servizio appartiene
alla Fase 5): pairing con approvazione admin, identita Ed25519, ruolo
separato, coda comandi con TTL 5 minuti, stati
`pending -> delivered -> running -> executed | failed`, terminali
`expired`/`cancelled` immutabili, firme con nonce e finestra timestamp
(60 s), doppia allowlist con schema argomenti, kill switch persistente,
audit. Consegn AT-MOST-ONCE per id: in caso di crash del server tra
esecuzione e registrazione dell'esito il comando e perso (nessuna garanzia
exactly-once dichiarata); l'agente registra gli id eseguiti e rifiuta un id
gia eseguito; l'admin puo riemettere il comando con nuovo id.

| Metodo | Endpoint | Autenticazione | Descrizione |
| ------ | -------- | -------------- | ----------- |
| POST | `/api/agent-link/pair-requests` | NESSUNA (bootstrap) | Richiesta di pairing: crea SOLO una richiesta pending (limitata: max 20 totali, 3 per IP) |
| GET | `/api/agent-link/pair-requests` | admin | Elenco richieste pending + audit |
| POST | `/api/agent-link/pair-requests/:id/approve` | admin | Approva -> `agentId` assegnato |
| POST | `/api/agent-link/pair-requests/:id/deny` | admin | Rifiuta |
| GET | `/api/agent-link/allowlist` | viewer | Operazioni ammesse con schema argomenti |
| GET | `/api/agent-link/agents` | admin | Agenti collegati, kill switch, coda |
| POST | `/api/agent-link/agents/:id/revoke` | admin | Revoca (persistente) |
| POST | `/api/agent-link/kill-switch` | admin | `{attivo: true|false}` blocca TUTTI gli agenti locali |
| POST | `/api/agent-link/commands` | admin | `{agentId, operazione, args, confirmationId?}`; operazioni critiche (server.stop, server.restart, backup.restore) senza `confirmationId` -> 409 `requiresConfirmation` con richiesta ToolPlus vincolata a identità+agente+operazione+argomenti; con `confirmationId` -> consumo atomico (riuso/alterazioni -> 403); saturazione -> 503. Il booleano `confirm: true` NON è più accettato |
| GET | `/api/agent-link/commands` | admin | Elenco coda con filtri |
| POST | `/api/agent-link/commands/:id/cancel` | admin | Annullamento (non terminale, non running) |
| GET | `/api/agent-link/commands/poll` | firma Ed25519 | Consegna comandi pending |
| POST | `/api/agent-link/commands/:id/state` | firma Ed25519 | `{stato: "running"}` |
| POST | `/api/agent-link/commands/:id/result` | firma Ed25519 | `{ok, detail}` -> esito terminale |

Richieste firmate: header `x-agent-id`, `x-agent-ts` (ms, stringa decimale
pura, finestra 60 s), `x-agent-nonce` (8-64 caratteri alfanumerici,
anti-replay), `x-agent-sign` (Ed25519 su `id\nts\nnonce\nsha256(corpo)`,
sempre 64 byte); verifica fail-closed, rifiuti in audit. I nonce visti sono
PERSISTITI con salvataggio sincrono dopo la verifica completa: un replay di
una richiesta già accettata è bloccato ANCHE dopo un crash/riavvio del
server (limite dichiarato: nessuna protezione da crash del sistema operativo
o perdita di alimentazione prima del fsync). La coda comandi è pure
persistita: dopo un riavvio gli stati e le scadenze ORIGINALI sono
conservati (il TTL non è rinnovato), i terminali restano immutabili e un
comando non terminale scaduto durante il fermo diventa `expired`.

## Shutdown via stdin (Fase 3.6)

Con `AGENT_STDIN=1` il server legge lo stdin: l'unica riga valida e
`LONEWOLF_SHUTDOWN` -> arresto controllato (stessa procedura dei segnali,
lock rilasciato, idempotente). Qualunque altra riga e ignorata; la chiusura
della pipe NON arresta il server. Il canale NON e raggiungibile via HTTP
(POST /api/shutdown -> 404). Motivazione: su Windows SIGINT non e
consegnabile in modo affidabile a un processo figlio con pipe; stdin si.
