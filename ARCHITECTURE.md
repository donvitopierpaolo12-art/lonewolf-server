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
                 +---------v---------+   +-----------+--------------+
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
- **Task multi-agente**: POST /api/orchestrator/task -> planner -> analyst (retry 1) -> developer/researcher condizionali -> verifyResult cross-check -> risposta aggregata; timeout per passo, scarto duplicati.
- **Tool execution**: check kill switch -> permessi RBAC -> schema args -> (dangerLevel high -> conferma umana) -> handler con timeout -> controllo dimensione output -> audit.
- **Persistenza**: ogni cambio stato -> save debounced -> scrittura atomica con checksum -> all'avvio classificazione fresh/ok/incomplete/corrupt/tamper.

## Compatibilita

Tutte le API e i comportamenti delle Fasi 1-5 sono preservati: stessi endpoint, stesse soglie, stessi verdetti di persistenza, stessa dashboard di base (estesa, non sostituita).
