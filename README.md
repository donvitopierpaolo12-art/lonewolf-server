# LONEWOLF SERVER

Pannello di controllo web dinamico, monitorato e protetto, evoluto in una **piattaforma AI modulare, multi-agente, sicura e monitorabile** (Fasi 1-11).

## Novita Fasi 6-11

| Fase | Contenuto |
| ---- | --------- |
| 6 | CI/CD GitHub Actions (Node 20/22), ESLint + Prettier, audit dipendenze, test unitari e integrazione, ambienti |
| 7 | Sicurezza avanzata: RBAC con API key, anti double-encoding, IPv4/IPv6, CORS, trust proxy, limiti per identita |
| 8 | LONEWOLF AI CORE: provider manager, reasoning engine, contesto, memoria controllata, validatore, guardrail prompt injection |
| 9 | LONEWOLF ORCHESTRATOR: 4 agenti specialisti (ANALYST, DEVELOPER, RESEARCHER, PLANNER) con task reali, timeout, retry, anti-cicli, cross-check |
| 10 | TOOLPLUS: tool registry con schemi/versioni/permessi, esecuzione con timeout, conferma umana, kill switch globale |
| 11 | Dashboard estesa (AI, orchestratore, tool, alert), export Prometheus, alert engine |

## Avvio

```bash
npm install
npm start          # http://localhost:3000
```

LONEWOLF WEBSITE (sito ufficiale dell'ecosistema) è servito dalla stessa app su
`/website`: http://localhost:3000/website/ — guida in [docs/ECOSYSTEM.md](docs/ECOSYSTEM.md).

Node.js 20 o superiore. SINGLE-INSTANCE: un solo processo per `DATA_DIR`
(lock `server.lock` con pid; dopo un crash il lock stantio viene reclamato
automaticamente, quindi i riavvii non restano mai bloccati).

## Variabili di ambiente

Vedi [DEVELOPMENT.md](DEVELOPMENT.md) per l'elenco completo. Principali:

| Variabile | Default | Descrizione |
| --------- | ------- | ----------- |
| `PORT` | `3000` | Porta HTTP |
| `HOST` | `127.0.0.1` | Bind HTTP: solo loopback di default (il server NON è raggiungibile dalla rete); impostare esplicitamente `0.0.0.0` solo dietro reverse proxy fidato |
| `ADMIN_TOKEN` | nessuno | Abilita endpoint admin (ruolo admin) |
| `LONEWOLF_API_KEYS` | nessuno | JSON `{"chiave":"viewer|operator|admin"}` |
| `AI_PROVIDERS` | `[]` | JSON array di provider (baseUrl, model, apiKeyEnv, costi) |
| `TRUST_PROXY` | `false` | `true` dietro reverse proxy (X-Forwarded-For) |
| `CORS_ORIGIN` | nessuno | Origin consentiti per CORS |
| `DATA_DIR` | `<repo>/data` | Persistenza stato |
| `PERSIST_HMAC_KEY` | nessuno | Chiave HMAC-SHA256 dello stato persistito E dell'ancora esterna (min 32 caratteri; autenticazione crittografica oltre al checksum) |
| `PERSIST_HMAC_KEY_PREVIOUS` | nessuno | Chiave precedente durante la rotazione (accetta gli stati ancora firmati con la vecchia chiave) |
| `PERSIST_HMAC_REQUIRED` | `false` | Fail-closed: senza chiave nessun ripristino ne salvataggio non autenticato |
| `PERSIST_HMAC_MIGRATE` | nessuno | `legacy` per la migrazione UNA TANTUM degli stati salvati prima dell'HMAC |

## AI Core

Senza provider configurato il reasoning engine opera in **modalita deterministica** dichiarata come tale. Un provider e marcato `operativo` **solo dopo una chiamata reale riuscita**: nessun risultato simulato. Le API key vivono solo in variabili d'ambiente (`apiKeyEnv`), mai nel codice o nei log.

```bash
AI_PROVIDERS='[{"name":"mistral","baseUrl":"https://api.mistral.ai/v1","model":"mistral-small-latest","apiKeyEnv":"MISTRAL_API_KEY"}]' MISTRAL_API_KEY=... npm start
```

## Multi-agente

LONEWOLF ORCHESTRATOR coordina ANALYST, DEVELOPER, RESEARCHER e PLANNER tramite il protocollo whitelistato CORE <-> agenti: pianificazione, analisi, revisione codice e verifica fonti, con timeout per passo, retry controllato, scarto duplicati (anti-ciclo) e verifica incrociata dei risultati.

## ToolPlus e autonomia controllata

I tool sono registrati con schema argomenti, versione, permessi minimi e livello di pericolo. Le operazioni `high` richiedono conferma umana esplicita. Il **kill switch globale** arresta ogni esecuzione e puo revocare permessi o agenti; lo stato sopravvive ai riavvii via persistenza.

## Monitoraggio

- `GET /api/monitoring` — vista aggregata (server, agenti, AI, tool, alert)
- `GET /api/monitoring/prometheus` — export Prometheus
- `GET /api/monitoring/alerts` — alert engine con deduplica

## Test

```bash
npm run test:unit     # toolplus, ai core, sicurezza, orchestratore (nessun server richiesto)
npm test              # integrazione (richiede server attivo)
npm run test:agents   # agenti CORE & GUARD (server attivo)
npm run test:restart  # persistenza e recovery (server autonomi)
npm run test:errors   # corruzione e manomissione (server autonomi)
npm run test:load     # carico SSE
npm run lint          # ESLint
npm run format:check  # Prettier
```

La CI GitHub Actions esegue tutto su Node 20 e 22 a ogni push.

## Documentazione

- [ARCHITECTURE.md](ARCHITECTURE.md) — architettura e flussi
- [SECURITY.md](SECURITY.md) — modello di sicurezza, threat model e limiti noti
- [API.md](API.md) — reference completa delle API
- [DEVELOPMENT.md](DEVELOPMENT.md) — ambienti, variabili, test, CI
- [CHANGELOG.md](CHANGELOG.md) — cronologia delle fasi

## Vincoli

Nessun database, nessun Docker, nessun servizio cloud richiesti. Dipendenze runtime: `express`, `helmet`.
