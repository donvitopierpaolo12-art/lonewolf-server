# LONEWOLF SERVER — Architettura

## Panoramica

```
                         +----------------------------------------------+
   Dashboard  <-- SSE -> |  app.js (Express + helmet + CORS + guard)     |
   (public/)             |    |-- routes/api.js        API storiche     |
                         |    |-- routes/ai.js         AI Core          |
                         |    |-- routes/tools.js      ToolPlus         |
                         |    |-- routes/orchestrator.js Multi-agente   |
                         |    +-- routes/monitoring.js Metriche/Prom    |
                         +------+--------------------+------------------+
                                |                    |
                 +--------------v----+   +-----------v--------------+
                 | SECURITY ENGINE   |   | LONEWOLF AGENTS          |
                 | guard, rate limit |   | CORE (monitor)           |
                 | anomaly detect    |   | GUARD (minacce, chain)   |
                 | blocchi IP        |   | ORCHESTRATOR             |
                 | RBAC (auth.js)    |   |  |- ANALYST  |- DEVELOPER|
                 +---------+---------+   |  |- RESEARCHER|- PLANNER   |
                           |             |  +- protocollo whitelist  |
                 +---------v---------+   | GOVERNANCE (Fase 15)     |
                 | AI CORE           |   |  registro, least privilege|
                 | providerManager   |   | TASK PLANNER (15.2)      |
                 | reasoningEngine   |   | CROSS-REVIEW (15.3)      |
                 | context/memory    |   |  verifiche indipendenti  |
                 | responseValidator |   +-----------+--------------+
                 | AI CORE           |               |
                 | providerManager   |   +-----------v----------+
                 | reasoningEngine   |   | TOOLPLUS             |
                 | context/memory    |   | registry/runner      |
                 | responseValidator |   | confirmations        |
                 +---------+---------+   | killSwitch           |
                           |             +---------+------------+
                 +---------v----------------------------+----------+
                 | EVENT BUS (seq monotoni, bootId)                  |
                 | PERSIST (state.json + anchor.json, atomic)        |
                 | MONITORING (alerts, prometheus)                   |
                 +---------------------------------------------------+
```

## Principi

1. **Moduli indipendenti** con interfacce esplicite; dipendenze iniettate dove utile (specialist factory, collectors di persistenza).
2. **Event bus centrale**: ogni modulo pubblica e sottoscrive eventi; SSE inoltra alla dashboard; l'alert engine reagisce.
3. **Persistenza unica**: solo `stateStore.js` fa I/O su disco; ogni modulo registra collector/validator.
4. **Nessun dato simulato**: provider AI dichiarato operativo solo dopo chiamata reale; agenti deterministici dichiarati come tali.
5. **Comunicazioni agenti whitelistate**: mittenti e tipi di messaggio sono vincolati in `protocol.js`.

## Flussi principali

- **Reasoning**: richiesta -> guardrail prompt injection -> piano (analizza / pianifica / elabora) -> provider con fallback+retry oppure esecuzione deterministica -> response validator -> contesto + memoria -> risposta con audit trail.
- **Task multi-agente**: POST /api/orchestrator/task -> planner -> analyst (retry 1) -> developer/researcher condizionali -> verifyResult cross-check -> cross-review registrata (Fase 15.3) -> risposta aggregata; timeout per passo, scarto duplicati.
- **Tool execution**: check kill switch -> governance assertAllowed (Fase 15.1) -> permessi RBAC -> schema args -> (dangerLevel high -> conferma umana) -> handler con timeout -> controllo dimensione output -> audit.
- **Persistenza**: ogni cambio stato -> save debounced -> scrittura atomica con checksum -> all'avvio classificazione fresh/ok/incomplete/corrupt/tamper.

## Agent Governance (Fase 15)

- **Governance (`src/agents/governance.js`)**: registro centralizzato dei sei agenti con identita univoca, ruolo gerarchico (worker < sentinel < supervisor), permessi granulari derivati da RBAC, health (online/offline/degraded via heartbeat), attivazione/disattivazione e revoca solo admin/sistema (fail-closed, audit `gov_denied`). Ogni invio messaggio nel protocollo e ogni consumo di autorizzazione ToolPlus passa da `assertAllowed()`: nessun agente puo auto-elevare i privilegi. Stato persistito con `restore()` che sovrascrive le registrazioni automatiche (il persist ha autorita).
- **Task Planner (`src/agents/taskPlanner.js`)**: piani con sotto-attivita, dipendenze, priorita, agente selezionato per competenza; validazione con rilevamento cicli (Kahn); retry controllati (cap `ORCH_MAX_RETRIES`); recupero dei task `running` interrotti oltre `ORCH_STEP_TIMEOUT_MS`; piani persistiti come `taskPlans`.
- **Cross-Review (`src/agents/crossReview.js`)**: ogni passo orchestrato riceve una revisione indipendente (reviewer diverso dall'executor); classificazioni `Verified/Partially verified/Unverified/Contradictory/Rejected`; `Verified` richiede evidenze; disaccordi -> `conflict` arbitrabile solo da un soggetto esterno ai reviewer; revisioni persistite come `crossReview`.
- **Protocollo esteso (`src/agents/protocol.js`)**: busta con `messageId` (dedupe su finestra di 500), `correlationId`, limite payload 8192 byte; il mittente e autenticato lato server tramite governance (identita non contraffatabile dal client); whitelist invariata.
- **Memory (Fase 15.4)**: lezioni di memoria deduplicate (confronto normalizzato), scan anti-segreti (pattern api_key/assignment, chiavi `sk-`/`AKIA`/`ghp_`, JWT, blocchi private key: la voce contenente un segreto NON e mai memorizzata) e scadenza TTL (`AI_MEMORY_TTL_MS`, 0 = disabilitata); le voci ripristinate da persistenza sono sottoposte allo stesso scan.
- **Observability (Fase 15.6)**: metriche Prometheus di governance/planner/cross-review (`lonewolf_agent_governance_*`, `lonewolf_task_planner_*`, `lonewolf_cross_review_*`), snapshot `/api/agents` esteso e sezione dashboard "Governance degli agenti" (estensione della dashboard esistente, nessuna seconda dashboard).

## Compatibilita

Tutte le API e i comportamenti delle Fasi 1-5 sono preservati: stessi endpoint, stesse soglie, stessi verdetti di persistenza, stessa dashboard di base (estesa, non sostituita).
