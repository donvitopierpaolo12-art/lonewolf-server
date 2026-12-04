# LONEWOLF SERVER — Modello di sicurezza

## Difese attive (Fasi 1-7)

| Vettore | Difesa |
| ------- | ------ |
| Rate abuse | Rate limiting per IP (120/min), limite mutazioni per identita (30/min) |
| Double encoding | Decodifica progressiva fino a 3 passaggi prima dell'anomaly detection |
| Path traversal, XSS, SQLi, control chars | Pattern su tutte le forme decodificate -> 400 + evento |
| Blocchi IPv4/IPv6 | Blocco e sblocco validati su entrambe le famiglie |
| Replay dei token | Confronto timing-safe di ADMIN_TOKEN e API key (hash SHA-256 in memoria) |
| Escalation di privilegi | RBAC viewer < operator < admin su ogni endpoint mutante |
| Prompt injection | Sanitizzazione input + validazione output (pattern, dimensioni, control chars) |
| Agenti fuori controllo | Protocollo whitelistato, permessi minimi, nessuna esecuzione comandi |
| Tool pericolosi | dangerLevel + conferma umana obbligatoria (macchina a stati) + kill switch globale |
| Auto-approvazione delle conferme | Controllo ruolo admin nel livello di servizio `approve()`/`reject()` (fail-closed, prima della verifica di esistenza); approvazione e consumo separati; il richiedente non puo auto-approvare le proprie operazioni |
| Riutilizzo di un'autorizzazione | Stati `pending -> approved -> consumed` senza transizioni inverse; consumo atomico con verifica di tool, parametri e richiedente; doppio consumo e consumi concorrenti rifiutati |
| Manipolazione della configurazione | `AI_MAX_SESSIONS` validata in modo rigoroso all'avvio (intero in [1, 10000], default 200): un valore non valido interrompe l'avvio con errore chiaro, nessun fallback silenzioso |
| Tamper dei log | Catena SHA-256 + ancora esterna su file separato + verifica al load |
| Manipolazione dello stato persistito | Autenticazione HMAC-SHA256 opzionale (`PERSIST_HMAC_KEY`): il checksum da solo non basta piu; HMAC alterato/errato o file legacy senza HMAC con chiave configurata -> verdict `tamper`, quarantena e nessun dato ripristinato. Nessun downgrade automatico HMAC->checksum; migrazione legacy solo con flag esplicito `PERSIST_HMAC_MIGRATE=legacy`; rotazione con `PERSIST_HMAC_KEY_PREVIOUS` |
| Chiavi API compromesse | Revoca runtime immediata (`POST /api/security/keys/revoke`, solo admin, rate-limited): la chiave revocata e rifiutata a ogni richiesta successiva, sopravvive a reload e riavvii (lista revoca persistita), mai in chiaro in log/eventi/risposte |
| Segreti | Solo variabili d'ambiente; mai nel codice, mai nei log, mai nelle risposte |
| Header | Helmet CSP, nosniff, x-powered-by rimosso |
| Reverse proxy | `TRUST_PROXY` per derivare req.ip da X-Forwarded-For solo da hop fidati |

## Limiti noti e documentati

1. **Ancora esterna nello stesso processo**: un attaccante con accesso completo al filesystem puo riscrivere checksum e ancora. Con `PERSIST_HMAC_KEY` configurata lo stato e'autenticato con una chiave esterna al file: la sola riscrittura di checksum e ancora NON basta piu a far accettare uno stato manomesso (la chiave HMAC non vive nel DATA_DIR). La protezione completa richiede comunque storage esterno per l'ancora (fuori scope).
2. **Sandbox dei tool**: i tool built-in operano solo su stato in memoria; un tool futuro con effetti esterni richiedera sandbox dedicata.
3. **Rate limiting in memoria**: non distribuito; con piu istanze serve uno store condiviso.
4. **CORS**: disattivato di default; abilitare solo con origin espliciti.

## Segnalazione

Vulnerabilita: aprire una issue privata o contattare il maintainer. Non aprire issue pubbliche con dettagli sfruttabili.

## Autenticazione HMAC della persistenza (Fase 19)

- `PERSIST_HMAC_KEY` (minimo 32 caratteri; chiave troppo corta -> avvio interrotto): ogni salvataggio aggiunge al busto un HMAC-SHA256 del payload. La chiave non entra mai nel file di stato, nei log o negli eventi.
- Verifica al load sempre timing-safe: HMAC assente/alterato/errato -> verdict `tamper` + quarantena `state.json.suspect-*` + nessun dato ripristinato.
- **Nessun downgrade automatico**: un file firmato letto senza chiave -> `tamper` (ripristinare la chiave e rinominare la copia di prova); un file legacy senza HMAC con chiave configurata -> `tamper`, salvo migrazione esplicita `PERSIST_HMAC_MIGRATE=legacy` (una tantum: il primo salvataggio firma lo stato con HMAC).
- `PERSIST_HMAC_REQUIRED=true`: chiave assente -> il server parte in modalita degradata senza ripristinare NE scrivere stati non autenticabili (fail-closed).
- Rotazione: impostare la nuova `PERSIST_HMAC_KEY` e la vecchia come `PERSIST_HMAC_KEY_PREVIOUS`; gli stati firmati con la vecchia chiave sono accettati (con evento) e il primo salvataggio completa la rotazione; poi rimuovere `_PREVIOUS`.
- Recovery operativo: file in quarantena `*.suspect-*`/`*.corrupt-*` conservano le prove; NON vengono mai sovrascritti (suffisso progressivo) e il file originale resta al suo posto se la rinomina fallisce.

## Revoca runtime delle chiavi API (Fase 19)

- `POST /api/security/keys/revoke` (solo admin, rate-limited come ogni mutazione): revoca immediata; le richieste successive con la chiave -> `401` + evento `auth_key_rivocata_usata`.
- La lista delle chiavi revocate e PERSISTITA nello stato (sezione `auth`): una revoca sopravvive a reload e riavvii. `ripristina: true` riabilita una chiave.
- `POST /api/security/keys/reload` ricarica `LONEWOLF_API_KEYS` dall'ambiente senza riavvio; la revoca vince sempre sulla ricongigurazione.
- Solo hash SHA-256 in memoria e id pubblici (`key-<prefisso hash>`) in eventi/risposte: nessuna chiave in chiaro.
