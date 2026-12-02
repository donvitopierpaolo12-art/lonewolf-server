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

## ToolPlus (Fase 10)

| Metodo | Endpoint | Ruolo | Descrizione |
| ------ | -------- | ----- | ----------- |
| GET | `/api/tools` | pubblico | Registry, statistiche, audit, kill switch |
| POST | `/api/tools/:name/execute` | operator | `{args, confirmationId?}`; i tool `high` rispondono 409 con richiesta di conferma |
| GET | `/api/tools/confirmations` | admin | Conferme pendenti |
| POST | `/api/tools/confirmations/:id/confirm` | admin | Conferma |
| POST | `/api/tools/confirmations/:id/reject` | admin | Rifiuta |
| POST | `/api/tools/kill-switch` | admin | `{reason}` attiva il kill switch |
| DELETE | `/api/tools/kill-switch` | admin | Rilascia |

## Monitoraggio (Fase 11)

| Metodo | Endpoint | Descrizione |
| ------ | -------- | ----------- |
| GET | `/api/monitoring` | Vista aggregata server/agenti/AI/tool/alert |
| GET | `/api/monitoring/prometheus` | Export Prometheus (`text/plain; version=0.0.4`) |
| GET | `/api/monitoring/alerts` | Alert engine con deduplica |

## Eventi SSE (tipi)

`snapshot`, `metrics`, `security`, `security_observation`, `agents`, `sse_connect`, `sse_disconnect`, `ai`, `tools`, `alert`, `alert_resolved`, `bus_error`.
