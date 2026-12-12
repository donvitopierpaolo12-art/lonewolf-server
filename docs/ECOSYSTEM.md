# LONEWOLF ECOSYSTEM — Guida all'ecosistema (v1.0)

ONE ECOSYSTEM. INFINITE POSSIBILITIES.

LONEWOLF SERVER è il nucleo centrale dell'ecosistema: ogni area si integra con le
sue API esistenti, senza secondi backend e senza duplicazioni.

## Composizione

| Area | Stato | Integrazione |
| ---- | ----- | ------------ |
| LONEWOLF SERVER | Operativo (v2.7.4) | Backend centrale Express: API, RBAC, AI Core, Orchestrator, ToolPlus, monitoraggio |
| LONEWOLF WEBSITE | Operativo (v1.0 WHITE) | Sito statico same-origin servito dalla stessa app Express su `/website` |
| LONEWOLF OSINT | Coming Soon | Nessuna API dedicata nel backend: integrazione pianificata, nessuna simulazione |
| LONEWOLF GAMING | In preparazione | Predisposto per future integrazioni via API del Server |
| LONEWOLF ACCOUNT | Predisposto | Nessuna API di autenticazione nel backend: form disabilitati, nessuna simulazione |

## Struttura

```
lonewolf-server/
  server.js            # entrypoint backend (invariato)
  src/app.js           # monta il sito su /website (unica modifica backend)
  public/              # dashboard/console di controllo su "/" (invariata)
  frontend/            # LONEWOLF WEBSITE (HTML5 + CSS3 + JS vanilla)
    index.html         # homepage WHITE
    server.html        # stato live dalle API pubbliche
    osint.html         # vista preliminare OSINT (Coming Soon)
    gaming.html         # vista preliminare Gaming
    account.html       # Login/Register predisposti e disabilitati
    css/style.css      # design system WHITE
    js/main.js         # nav, reveal, stato server (solo API pubbliche)
    js/server.js       # dati live pagina Server
    assets/            # logo e favicon SVG
  scripts/
    run_server_test.sh # helper locale per test con server dedicato
  docs/
    ECOSYSTEM.md       # questa guida
    DEPLOYMENT.md      # pubblicazione futura su dominio personalizzato
```

## Avvio locale

Requisiti: Node.js 20 o superiore.

```bash
npm install
npm start
```

- Dashboard/console: http://localhost:3000/
- LONEWOLF WEBSITE: http://localhost:3000/website/
- API di stato usata dal sito: http://localhost:3000/api/status

Il server ascolta di default solo su `127.0.0.1` (HOST non modificato): nessun
servizio locale è esposto alla rete. Configurazione opzionale in `.env`
(copiare da `.env.example`); non inserire mai credenziali reali nei file committati.

Per lo sviluppo con riavvio automatico: `npm run dev`.

## Scelte di integrazione

- **Same-origin**: il sito è montato con `express.static` su `/website` nella
  stessa app Express. Zero CORS da configurare, stessi header Helmet (CSP,
  nosniff, X-Frame-Options) e nessun secondo processo.
- **La dashboard resta su `/`**: il test di integrazione richiede che `GET /`
  serva la console esistente; il sito non la sostituisce.
- **CSP**: Helmet blocca script e stili inline: tutto il CSS e il JS del sito
  sono file esterni, senza handler inline.
- **Solo API pubbliche**: il sito legge esclusivamente `/api/status` e
  `/api/monitoring` (sola lettura, ruolo pubblico). Non invia mai token o API
  key: le credenziali RBAC restano meccanismi server-side (header).
- **Degradazione onesta**: se il backend non risponde, il sito mostra OFFLINE,
  senza dati inventati.

## Test

```bash
npm run lint                                   # ESLint
npm run format:check                           # Prettier
node tests/tools.test.js                       # suite unitarie
node tests/security.test.js
scripts/run_server_test.sh 3171 /tmp/lw-test \
  env ADMIN_TOKEN=lw-admin-TEST BASE=http://127.0.0.1:3171 \
  node tests/integration.test.js               # integrazione con server dedicato
```

Verifiche frontend eseguite su v1.0: tutte le pagine e gli asset rispondono
200 su `/website`, redirect `/website` → `/website/`, dashboard intatta su `/`,
404 corretto per percorsi siti inesistenti, header di sicurezza presenti,
nessuno stile o script inline nel markup.
