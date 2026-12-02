# Changelog

## 2.1.0 — Fase 14 (in corso, non ancora rilasciata)

### ToolPlus — Confirmation Flow (macchina a stati)
- Macchina a stati esplicita per le conferme: `pending -> approved -> consumed`, rami terminali `rejected` ed `expired`; nessuna transizione inversa.
- `approve()`/`confirm()` (solo admin, controllo a livello di servizio): `pending -> approved`, registra approvatore e data; NON consuma e NON esegue il tool.
- Nuovo `consume()`: solo richieste `approved` non scadute, con verifica di tool, parametri e richiedente; claim atomico (una stessa autorizzazione non e utilizzabile due volte, nemmeno in concorrenza).
- `reject()` (solo admin): `pending -> rejected`; rifiuti e approvazioni negate tracciati in audit (`approve_denied`, `reject_denied`).
- Route aggiornate: `/confirmations/:id/confirm` approva senza eseguire; execute con `confirmationId` consuma l'autorizzazione (403 se non valida); execute senza `confirmationId` resta 409 `requiresConfirmation`.
- Stati terminali rimossi dalle richieste attive e tracciati in cronologia (cap 50); persistenza delle richieste pending/approved con ripristino fail-safe (scadute -> expired).
- Nuovo tool built-in `maintenance.message` (operator, dangerLevel high) per esercitare il flusso completo richiedente/approvatore.
- Nuova suite E2E `tests/confirmations_e2e.test.js` (server dedicato): flusso valido, auto-approvazione bloccata, doppia esecuzione, parametri modificati, scadenza, concorrenza; aggiunta alla CI.

### Configurazione — validazione rigorosa di AI_MAX_SESSIONS
- `parseMaxSessions()`: accetta esclusivamente interi in [1, 10000], default 200; rifiuta negativi, zero, decimali, non numerici, notazione esponenziale e valori oltre il massimo.
- Un valore non valido INTERROMPE l'avvio con errore descrittivo (fail-fast), senza fallback silenziosi.
- Limite LRU letto dinamicamente nel context manager con minimo garantito a 1: l'eviction termina sempre (nessun ciclo infinito possibile).

### Test
- `tests/tools.test.js`: sezione conferme riscritta sulla macchina a stati (45 check totali).
- `tests/ai.test.js`: test del validatore `AI_MAX_SESSIONS` (casi ammessi/rifiutati, interruzione avvio, LRU dinamico, event loop non bloccato; 53 check totali).
- `tests/confirmations_e2e.test.js`: 26 check E2E su server dedicato.

## 2.0.0 — Fasi 6-11 (2026-12-02)

### Fase 6 — Professional Engineering & CI/CD
- GitHub Actions: matrice Node 20/22, lint, formatting check, audit critici, test unitari, integrazione con server dedicato, persistenza/recovery, carico SSE, verifica avvio/arresto.
- ESLint 9 (flat config) e Prettier con script `lint`, `format:check`, `format`.
- Configurazione ambienti development/testing/production documentata.

### Fase 7 — Advanced Security
- Correzioni audit pregresse: anti double-encoding (decodifica progressiva), sblocco IPv4+IPv6, `TRUST_PROXY` per reverse proxy.
- RBAC a tre ruoli con API key hashate in memoria, limiti mutazioni per identita, CORS configurabile.
- Guardrail prompt injection su input e output del motore AI.

### Fase 8 — AI Core
- `src/ai/`: provider manager (retry, fallback, tracking token/costi), reasoning engine con piano multi-step, context manager, memory manager persistito, response validator.
- Provider operativi solo dopo chiamata reale; modalita deterministica dichiarata quando nessun provider e configurato.

### Fase 9 — Multi-agent
- `src/agents/orchestrator.js` + specialista factory: ANALYST, DEVELOPER, RESEARCHER, PLANNER.
- Protocollo esteso con whitelist; timeout per passo, retry controllato, anti-ciclo via scarto duplicati, verifica incrociata risultati.

### Fase 10 — ToolPlus
- `src/tools/`: registry (schema, versioni, permessi, enable/disable), runner con timeout e controllo output, conferme umane per operazioni high, kill switch globale persistito.

### Fase 11 — Dashboard & Monitoring
- Nuovi pannelli dashboard (AI, orchestratore, tool, alert) in `public/js/panels.js` senza modifiche a `dashboard.js`.
- Alert engine con deduplica; export Prometheus su `/api/monitoring/prometheus`.

### Test e documentazione
- Nuove suite: `tools.test.js`, `ai.test.js`, `security.test.js`, `orchestrator.test.js`; helper `wait_for_server.js`.
- Nuovi documenti: ARCHITECTURE.md, SECURITY.md, API.md, DEVELOPMENT.md; README aggiornato.

## 1.0.0 — Fasi 1-5 (2026-11-19)

- Server Express con dashboard SSE, metriche reali, sicurezza integrata (rate limit, anomaly detection, blocchi IP).
- Agenti LONEWOLF CORE & GUARD con protocollo whitelistato e registro append-only con catena SHA-256.
- Persistenza con scrittura atomica, checksum e classificazione fresh/ok/incomplete/corrupt/tamper.
