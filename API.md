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

## AI Core (Fase 8)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/ai/status` | pubblico | Modalita, statistiche, provider, token, costi, memoria |
| POST | `/api/ai/reason` | operator | `{goal, sessionId?, correction?}` -> risultato con audit trail |
| GET | `/api/ai/memory?limit=N` | viewer | Lezioni in memoria controllata |
| POST | `/api/ai/memory/clear` | admin | Azzera la memoria |

## Orchestratore (Fase 9)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/orchestrator/status` | pubblico | Statistiche, specialisti, cronologia, limiti |
| POST | `/api/orchestrator/task` | operator | `{description}` -> steps eseguiti con esito verificato |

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
