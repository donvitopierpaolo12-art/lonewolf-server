# LONEWOLF ECOSYSTEM — Pubblicazione futura su dominio personalizzato

Documento di predisposizione: nessuna pubblicazione, nessun acquisto di dominio,
nessuna configurazione remota è stata eseguita. Il backend NON è presunto
pubblicamente raggiungibile.

## 1. Architettura di riferimento

```
Internet ──> Reverse proxy (HTTPS) ──> LONEWOLF SERVER (Express, HOST 127.0.0.1)
                                        ├── /website   -> frontend/ (sito statico)
                                        ├── /          -> public/   (console)
                                        └── /api/...   -> API REST + SSE
```

Poiché sito, console e API sono serviti dalla stessa app Express, il deployment
più semplice e sicuro è **un solo processo Node dietro un reverse proxy**:
nessun CORS da aprire, nessun secondo servizio da proteggere.

## 2. Hosting del backend

- Server Linux con Node.js 20+; eseguire `npm ci --omit=dev && npm start` con
  un process manager (systemd, PM2) e riavvio automatico.
- Il backend deve restare in binding loopback (`HOST` non impostato o
  `127.0.0.1`): è il reverse proxy a essere raggiungibile, non Node.
- Variabili d'ambiente obbligatorie in produzione (vedi `DEVELOPMENT.md` e
  `.env.example`):
  - `NODE_ENV=production`;
  - `ADMIN_TOKEN` e `LONEWOLF_API_KEYS` (obbligatori in produzione);
  - `PERSIST_HMAC_KEY` (minimo 32 caratteri; genera con
    `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`),
    valutare `PERSIST_HMAC_REQUIRED=true`;
  - `DATA_DIR` su storage persistente;
  - `TRUST_PROXY=true` (dietro il proxy locale) per derivare correttamente
    l'IP del client da `X-Forwarded-For`;
  - `CORS_ORIGIN`: lasciare VUOTO (same-origin: il proxy instrada tutto alla
    stessa app). Compilarlo solo se una parte del frontend fosse servita da
    un dominio diverso. Formato accettato dal middleware
    (`src/middleware/cors.js`): **lista di origin separati da virgola** (o `*`
    per qualsiasi origin) — NON un JSON array. Esempi validi:
    `CORS_ORIGIN=https://www.example.com` oppure
    `CORS_ORIGIN=https://www.example.com,https://app.example.com`.

## 3. Hosting del frontend

Con questa architettura il frontend NON richiede un hosting separato: è il
layout statico servito da Express (`/website`). Alternative possibili (CDN
statico tipo GitHub Pages/Cloudflare Pages) richiederebbero:
- `CORS_ORIGIN` configurato sull'API;
- l'API esposta su un sottodominio (es. `api.example.com`);
- la variabile di base delle chiamate nel frontend attualmente assente (le
  chiamate sono relative e presuppongono same-origin).
Per v1.0 si raccomanda il reverse proxy unico.

## 4. DNS

Una volta registrato il dominio (es. `example.com`):
- `A`/`AAAA` di `example.com` e `www.example.com` verso l'IP del server/proxy;
- (opzionale) `api.example.com` solo se si separa il backend;
- TTL moderati (300–3600s) durante la prima configurazione.

## 5. HTTPS

- Certificato con Let's Encrypt/ACME (es. Certbot o gestione nativa del proxy).
- Redirect permanente 80 → 443; HSTS già emesso dall'app (Helmet).
- SSE (`/api/events`) attraverso il proxy: disabilitare il buffering per
  quell'endpoint e alzare il timeout di lettura.

## 6. Reverse proxy (esempio Nginx)

```nginx
server {
  listen 443 ssl http2;
  server_name example.com www.example.com;

  ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
  ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;

  location / {
    proxy_pass         http://127.0.0.1:3000;
    proxy_set_header   Host $host;
    proxy_set_header   X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto $scheme;
    proxy_http_version 1.1;
    proxy_set_header   Connection "";
  }

  # SSE: niente buffering, timeout lunghi
  location /api/events {
    proxy_pass          http://127.0.0.1:3000;
    proxy_set_header    Host $host;
    proxy_set_header    X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header    X-Forwarded-Proto $scheme;
    proxy_http_version  1.1;
    proxy_set_header    Connection "";
    proxy_buffering     off;
    proxy_read_timeout  24h;
  }
}

server {
  listen 80;
  server_name example.com www.example.com;
  return 301 https://$host$request_uri;
}
```

## 7. Collegamento dominio ↔ API

- Le chiamate del sito sono relative (`/api/...`): con il proxy unico non serve
  alcuna modifica al frontend né al backend quando il dominio viene attivato.
- Se si separano i domini: impostare `CORS_ORIGIN` sul backend con l'origin del
  sito (il middleware CORS esistente consentisce header
  `x-lonewolf-admin`/`x-lonewolf-key` solo se esplicitamente richiesti) e
  verificare che il proxy non riscriva i path in modo incompatibile.

## 8. Protezione dei servizi

- ADMIN_TOKEN e API key: SOLO variabili d'ambiente sul server, mai nel client.
- Rate limiting, blocchi IP e limiter admin sono già attivi nel backend:
  dietro proxy impostare `TRUST_PROXY=true`, altrimenti il limite per IP
  conterebbe l'IP del proxy per tutti i visitatori.
- Esporre pubblicamente SOLO la 443 del proxy; database non esistono e nessun
  altro servizio deve essere pubblicato.
- Monitorare con `/api/monitoring` e `/api/monitoring/prometheus` (proteggere
  l'export Prometheus a livello di proxy se si vuole limitarne la visibilità).
- Aggiornamenti: `npm audit`, dipendenze runtime limitate a express e helmet.

## 9. Checklist pre-pubblicazione

1. Dominio registrato e DNS configurato.
2. Certificato TLS attivo e redirect 80→443.
3. Backend in binding loopback, `NODE_ENV=production`, `TRUST_PROXY=true`.
4. `ADMIN_TOKEN`, `LONEWOLF_API_KEYS`, `PERSIST_HMAC_KEY` configurati.
5. `CORS_ORIGIN` vuoto (same-origin) o valorizzato correttamente.
6. Test di integrazione eseguiti sull'ambiente di produzione.
7. Backup di `DATA_DIR` e delle variabili d'ambiente (in un gestore segreti).
