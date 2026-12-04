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
| Tamper dei log | Catena SHA-256 + ancora esterna su file separato + verifica al load; con `PERSIST_HMAC_KEY` anche l'ancora e' firmata HMAC-SHA256 (Fase 20) |
| Manipolazione dello stato persistito | Autenticazione HMAC-SHA256 opzionale (`PERSIST_HMAC_KEY`): il checksum da solo non basta piu; HMAC alterato/errato o file legacy senza HMAC con chiave configurata -> verdict `tamper`, quarantena e nessun dato ripristinato. Nessun downgrade automatico HMAC->checksum; migrazione legacy solo con flag esplicito `PERSIST_HMAC_MIGRATE=legacy`; rotazione con `PERSIST_HMAC_KEY_PREVIOUS` |
| Chiavi API compromesse | Revoca runtime immediata (`POST /api/security/keys/revoke`, solo admin, rate-limited): la chiave revocata e rifiutata a ogni richiesta successiva, sopravvive a reload e riavvii (lista revoca persistita), mai in chiaro in log/eventi/risposte. Creazione controllata di nuove chiavi con `POST /api/security/keys/create` (solo admin; valore generato dal server con CSPRNG, mostrato UNA sola volta, conservato solo come hash SHA-256) |
| Segreti | Solo variabili d'ambiente; mai nel codice, mai nei log, mai nelle risposte |
| Header | Helmet CSP, nosniff, x-powered-by rimosso |
| Esposizione di rete | Bind HTTP di default SOLO su loopback `127.0.0.1` (Fase 1-bis): senza `HOST` esplicito il server non è raggiungibile dalla LAN; un binding su tutte le interfacce richiede configurazione esplicita ed è giustificato solo dietro reverse proxy fidato |
| Reverse proxy | `TRUST_PROXY` per derivare req.ip da X-Forwarded-For solo da hop fidati |

## Limiti noti e documentati

1. **Ancora esterna nello stesso processo (aggiornato Fase 20)**: con `PERSIST_HMAC_KEY` configurata lo stato E l'ancora esterna sono autenticati con HMAC-SHA256 (chiave esterna ai file, confronto timing-safe): la sola riscrittura di checksum, stato e ancora NON basta piu a far accettare un perimetro fabbricato. Ancore legacy senza firma accettate solo come migrazione segnalata; firma alterata o chiave errata -> `tamper`. La protezione completa contro un attaccante che possiede ANCHE la chiave richiede storage/HSM esterno (fuori scope).
2. **Sandbox dei tool**: i tool built-in operano solo su stato in memoria; un tool futuro con effetti esterni richiedera sandbox dedicata.
3. **Rate limiting in memoria**: non distribuito; con piu istanze serve uno store condiviso. Il server e' SINGLE-INSTANCE per `DATA_DIR` (lock `server.lock` con pid e recupero dei lock stantii): avvii concorrenti sullo stesso DATA_DIR vengono rifiutati con errore esplicito.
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

## Ancora esterna firmata HMAC (Fase 20)

- Con `PERSIST_HMAC_KEY` configurata, l'ancora esterna (`anchor.json`) viene firmata con HMAC-SHA256 del canone `{seq, hash, stateChecksum, savedAt}` con la STESSA chiave dello stato (mai nel file, mai nei log; confronto sempre timing-safe).
- Verifica al load: firma valida -> verdict normale; firma alterata/errata o di tipo errato -> verdict `tamper` + quarantena `state.json.suspect-*` + guard bloccato; ancora senza firma (formato pre-Fase 20) -> accettata SOLO come migrazione segnalata (finding esplicito) e ri-firmata al primo salvataggio; firma con `PERSIST_HMAC_KEY_PREVIOUS` -> accettata per la rotazione con evento.
- Ordine di scrittura in `save()`: PRIMA l'ancora firmata, POI lo stato (con fsync): dopo un crash l'abbinamento resta coerente (mai stato nuovo con ancora vecchia).
- **Nessun downgrade**: un'ancora firmata letta senza chiave -> `tamper` (fail-closed); nessuna modalita che accetti silenziosamente dati non autenticati.
- **Fase 20.1 - anti-downgrade dell'ancora**: con `PERSIST_HMAC_KEY` configurata, un'ancora SENZA firma (campo mancante, `null` o stringa vuota) viene RIFIUTATA (`tamper`) salvo migrazione esplicita `PERSIST_HMAC_MIGRATE=legacy` (unica accettazione, segnalata con finding; il primo salvataggio la firma e il formato legacy smette di essere accettato senza il flag).

## Istanza singola (Fase 20)

- Un solo processo per `DATA_DIR`: il lock `server.lock` e creato con `O_EXCL`; un secondo avvio concorrente esce con errore esplicito (`istanza gia in uso (pid ...)`) prima di toccare lo stato.
- Crash-safety: il lock contiene il pid del possessore; se quel processo non e piu vivo il lock stantio viene reclamato automaticamente (i riavvii non restano mai bloccati). Con `DATA_DIR` inutilizzabile il lock viene saltato (il server gira gia in modalita degradata senza persistenza).
- **Fase 20.1 - recupero atomico e sicuro**: il reclaim avviene con rename verso un claim univoco e riverifica del file SPOSTATO; se un reclaim disloca il lock FRESCO di un altro processo (corsa ABA), il file viene RIPRISTINATO con `link()` (mai sovrascritture) e il creatore che nel frattempo aveva occupato il percorso SI RITIRA (regola di ritiro post-creazione): non possono esistere due istanze che credano di possedere il lock, ne processi che cancellano il lock altrui. Un lock con contenuto illeggibile o pid non valido NON e' considerato obsoleto (fail-closed, rimozione manuale, file conservato).
- **Fase 20.1 - rilascio a fine shutdown**: il lock viene rilasciato SOLO dopo la chiusura completa del server HTTP e dei servizi (mai all'inizio di `shutdown()`); una seconda istanza non puo' partire mentre la prima sta ancora chiudendo. Con `DATA_DIR` inutilizzabile il lock e' saltato: modalita degradata SEGNALATA con evento `lock_istanza_saltato` e avviso nei log (single-instance NON garantita in quella modalita).
- **Fase 20.2 - controllo directory fail-closed**: se la scansione dei lock concorrenti fallisce (errore di `fs.readdirSync`, es. EACCES/EIO/ENOENT), l'assenza di altre istanze NON e' dimostrabile: l'acquisizione viene RIFIUTATA (`verifica del lock non completabile`), il proprio lock viene ritirato solo dopo verifica del pid e i lock estranei non vengono mai toccati. Nessun fallback permissivo, nessuna modalita degradata dichiarata per un errore di scansione.

## Revoca runtime delle chiavi API (Fase 19)

- `POST /api/security/keys/revoke` (solo admin, rate-limited come ogni mutazione): revoca immediata; le richieste successive con la chiave -> `401` + evento `auth_key_rivocata_usata`.
- La lista delle chiavi revocate e PERSISTITA nello stato (sezione `auth`): una revoca sopravvive a reload e riavvii. `ripristina: true` riabilita una chiave.
- `POST /api/security/keys/reload` ricarica `LONEWOLF_API_KEYS` dall'ambiente senza riavvio; la revoca vince sempre sulla ricongigurazione.
- Solo hash SHA-256 in memoria e id pubblici (`key-<prefisso hash>`) in eventi/risposte: nessuna chiave in chiaro.
