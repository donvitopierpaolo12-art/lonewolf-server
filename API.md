# LONEWOLF SERVER — API Reference

Tutte le risposte JSON hanno `success: true|false`. Le mutazioni richiedono autenticazione (RBAC).

## Autenticazione

| Header | Ruolo |
| ------ | ----- |
| `x-lonewolf-admin: $ADMIN_TOKEN` | admin |
| `x-lonewolf-key: <chiave>` | ruolo assegnato in `LONEWOLF_API_KEYS` |

Ruoli: `viewer` (lettura aree protette) < `operator` (esecuzione AI/tool/task) < `admin` (kill switch, conferme, sblocchi, memoria).

## API storiche (Fasi 1-5)

| Metodo | Endpoint | Descrizione |
| ------ | -------- | ----------- |
| GET | `/api/status` | Stato, uptime, timestamp |
| GET | `/api/time` | Data/ora ISO, it-IT, unix |
| GET | `/api/metrics` | Metriche reali + snapshot sicurezza |
| GET | `/api/security` | Protezioni, contatori, blocchi, eventi |
| GET | `/api/events` | Flusso SSE (snapshot, metrics, security, agents) |
| GET | `/api/agents` | Stato CORE e GUARD, registro, comunicazioni |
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
| GET | `/api/ai/status` | pubblico | Modalita, statistiche, provider, token, costi, memoria |
| POST | `/api/ai/reason` | operator | `{goal, sessionId?, correction?}` -> risultato con audit trail |
| GET | `/api/ai/memory?limit=N` | viewer | Lezioni in memoria controllata |
| POST | `/api/ai/memory/clear` | admin | Azzera la memoria |

## Orchestratore (Fase 9, piani Fase 15)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/orchestrator/status` | pubblico | Statistiche, specialisti, cronologia, limiti |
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
| GET | `/api/tools` | pubblico | Registry, statistiche, audit, kill switch |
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
| GET | `/api/monitoring` | Vista aggregata server/agenti/AI/tool/alert |
| GET | `/api/monitoring/prometheus` | Export Prometheus (`text/plain; version=0.0.4`) |
| GET | `/api/monitoring/alerts` | Alert engine con deduplica |

## Eventi SSE (tipi)

`snapshot`, `metrics`, `security`, `security_observation`, `agents`, `sse_connect`, `sse_disconnect`, `ai`, `tools`, `alert`, `alert_resolved`, `bus_error`.
