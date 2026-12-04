# Changelog

## 2.8.1 — Fase 3.7: hardening post-revisione (persistenza coda, anti-replay, conferme ToolPlus)

### Persistenza della coda agenti (3.7.1)
- La coda comandi è ora realmente persistita (collector `localAgentQueue` + validator nel stateStore): dopo un crash/riavvio (anche SIGKILL) stati, argomenti, timestamp e scadenze ORIGINALI sono conservati; il riavvio NON rinnova il TTL di 5 minuti, i terminali restano immutabili, un comando non terminale già scaduto diventa `expired`, gli item corrotti sono scartati fail-closed. Il registro agenti (pairing) è ora realmente ripristinato al boot (prima un riavvio perdeva le approvazioni). Overlay di ripristino backup: i comandi non terminali provenienti da un backup sono ANNULLATI.

### Anti-replay resistente ai riavvii (3.7.2)
- La cache dei nonce è persistita (`agentNonces`) con salvataggio SINCRONO dopo la verifica completa: un replay di una richiesta già accettata è bloccato anche dopo crash/riavvio. Timestamp rigoroso (stringa decimale pura, niente `parseInt` permissivo), nonce 8-64 caratteri, firma Ed25519 sempre 64 byte, cache con cap 10000 ed eviction FIFO. Limite dichiarato: nessuna protezione da crash del sistema operativo o power loss prima del fsync.

### Conferme ToolPlus per i comandi critici (3.7.3)
- `POST /api/agent-link/commands`: le operazioni critiche non accettano più `confirm: true` dal client; usano la macchina a stati ToolPlus con conferma vincolata a identità + agente + operazione + argomenti esatti, consumo atomico monouso, riverifica di kill switch/revoca/allowlist al consumo (fallimento = 403 con approvazione NON consumata), saturazione -> 503. Campo `confirm` rimosso dagli argomenti di `backup.restore`.

### Audit di sicurezza integrativo (3.7.4)
- Overlay di ripristino esteso: un backup più vecchio non può riattivare agenti revocati, non può spegnere il kill switch AGENTI attivo e non può rimettere in moto comandi non terminali. Verificate senza modifiche: sessioni (mai persistite), CSRF, redazione log, shutdown stdin, revoche di chiavi.

### Test
- Nuova suite `tests/localAgentsPersistenza.test.js` (crash-restart SIGKILL per ogni transizione della coda, replay dopo riavvio, ripristino backup con overlay): 35 verifiche, in CI Ubuntu e Windows. Parte D di `tests/localAgents.test.js` estesa alle conferme ToolPlus. `package.json` 2.8.1; nessuna nuova dipendenza runtime.


## 2.8.0 — Fase 3: backend per LONEWOLF ECOSYSTEM

### Sessioni web (3.1)
- Autenticazione browser senza token in localStorage: sessioni SOLO in memoria (ID CSPRNG 32 byte), cookie `lw_session` HttpOnly/SameSite=Strict/Path=/, Secure solo in modalità HTTPS remota configurata. TTL assoluto 12 h (`SESSION_TTL_MS`), inattività 30 min (`SESSION_IDLE_MS`), max 100 sessioni con eviction LRU (`SESSION_MAX`). Rotazione dell'ID a ogni login; revoca individuale e globale; invalidazione a catena alla revoca della chiave API; nessuna persistenza (riavvio = invalidazione globale); l'ID non compare mai in log, eventi o risposte.

### CSRF (3.2)
- Token autenticato vincolato alla sessione: HMAC-SHA256 con segreto casuale indipendente (solo memoria), confronto timing-safe, rotazione con la sessione, consegna una volta sola nel login (mai in cookie/localStorage). Obbligatorio su tutte le richieste mutative a cookie; header-auth esente; policy Origin/Referer esplicita (allowlist loopback + CORS, mai `*`). Test per token mancante/errato/scaduto/altra sessione e richieste cross-site.

### Backup e ripristino (3.3)
- Elenco, creazione e verifica in `<DATA_DIR>/backups` (`BACKUP_MAX`, default 50): identificativi generati dal server, scrittura atomica, verifica multi-livello con COERENZA DI GENERAZIONE tra stato e ancora (HMAC valido con generazioni diverse = rifiutato), path traversal rifiutato (anche dal security guard).
- Restore con conferma umana esplicita (409 `requiresConfirmation`), snapshot automatico pre-ripristino, staging verificato e riavvio controllato (mai sovrascrittura in place). Overlay di sicurezza al boot: le revoche di chiavi sono l'UNIONE tra stato corrente e ripristinato (un restore non riattiva credenziali revocate), il kill switch attivo resta attivo, i backup manomessi al boot sono quarantenati senza applicazione.

### Log di processo (3.4)
- Ring buffer in memoria di stdout/stderr (`LOG_BUFFER_MAX`, default 1000; `LOG_MAX_LINE_LENGTH`, troncatura) installato prima di ogni output; redazione preventiva di ADMIN_TOKEN, `sk-`/`ghp_`/AKIA/JWT/PEM, assegnamenti password/secret/token, cookie e ID di sessione. Lettura autorizzata `GET /api/logs` (viewer) con paginazione `since`/`limit` (`LOG_MAX_LIMIT`). Separati dagli eventi SSE.

### Agenti locali, lato server (3.5)
- Nuovo dominio `src/localAgents` + `POST/GET /api/agent-link/*`: pairing con richiesta pending e approvazione admin (bootstrap senza autenticazione limitato a richieste inattive: max 20 totali, 3 per IP), identità Ed25519, ruolo separato, revoche persistenti, kill switch globale persistente, audit.
- Coda comandi con TTL fisso 5 minuti, stati `pending -> delivered -> running -> executed | failed`, terminali `expired`/`cancelled` immutabili. Richieste agente firmate Ed25519 su `id\nts\nnonce\nsha256(corpo)` con finestra timestamp 60 s e cache nonce anti-replay. Doppia allowlist chiusa con schema argomenti validato server-side (nessun comando shell arbitrario); operazioni critiche richiedono `confirm: true` (409 `requiresConfirmation`). Consegna AT-MOST-ONCE documentata (nessuna garanzia exactly-once).

### Shutdown via stdin (3.6)
- Canale opt-in `AGENT_STDIN=1`: l'unica riga valida è `LONEWOLF_SHUTDOWN` (arresto controllato idempotente, lock rilasciato); righe sconosciute ignorate; pipe chiusa NON arresta il server; NON raggiungibile via HTTP. Motivazione: SIGINT non è consegnabile in modo affidabile a un processo figlio con pipe su Windows; stdin è nativo su entrambe le piattaforme. Test portabile `tests/stdinShutdown.test.js` in CI Ubuntu e Windows.

### Infrastruttura
- Nuovi file: `src/auth/session.js`, `src/auth/csrf.js`, `src/routes/auth.js`, `src/persist/backup.js`, `src/routes/backup.js`, `src/logs/processLog.js`, `src/routes/logs.js`, `src/localAgents/{allowlist,registry,queue,protocol}.js`, `src/routes/agentLink.js`; test `tests/{sessions,csrf,backup,logs,localAgents,stdinShutdown}.test.js` (tutte in CI Ubuntu + Windows dove compatibili).
- `package.json` 2.8.0; nessuna nuova dipendenza runtime (crypto nativo per Ed25519/HMAC/CSPRNG).


## 2.7.4 — Fase 1-bis: stabilizzazione, sicurezza e compatibilità Windows

### Bind HTTP sicuro di default (config)
- `HOST` predefinito passa da `0.0.0.0` a `127.0.0.1` (solo loopback): senza configurazione esplicita il server NON è raggiungibile dalla rete locale. Un binding su tutte le interfacce richiede `HOST` esplicito ed è giustificato solo dietro reverse proxy fidato (`TRUST_PROXY`).
- Test nuovi in `tests/config.test.js` (110 check): default loopback, `HOST` esplicito rispettato, `0.0.0.0` esplicito rispettato (scelta consapevole), porta già occupata -> secondo processo esce da solo con errore gestito e messaggio chiaro (`Porta <n> già in uso`).
- Documentazione aggiornata (README, DEVELOPMENT.md, SECURITY.md, `.env.example`).

### Lock single-instance: pubblicazione atomica del contenuto (stateStore)
- Corretta la causa REALE della race in `tests/hardening6.test.js` B2 (contesa senza vincitore, riprodotta 1 volta su 2): la creazione con `open 'wx' + writeSync` rendeva il file di lock visibile PRIMA del contenuto; un lettore concorrente poteva osservare un file vuoto/parziale, classificarlo malformato (fail-closed) e far RITIRARE il creatore legittimo.
- Ora il contenuto è scritto COMPLETO su un provvisorio `.lock-istanza-<pid>-<hex>` (fuori dallo spazio `server.lock*`, invisibile alla scansione) e pubblicato con `fs.linkSync()`: EEXIST se il percorso è occupato (stessa semantica O_EXCL), contenuto sempre atomico. Fallback a creazione diretta solo su filesystem senza hardlink (FAT/exFAT).
- Requisiti di sicurezza invariati: nessun lock altrui toccato, fail-closed su contenuto illeggibile e su errori di scansione, ritiro post-creazione. `hardening6` stabile: 5/5 esecuzioni consecutive 71 PASS, 0 FAIL.

### CI Windows (GitHub Actions)
- Matrice `ubuntu-latest` + `windows-latest` su Node 20 e 22 (fail-fast disattivato), shell `bash` uniforme, `timeout-minutes` esplicito. Permessi invariati (`contents: read`).
- Limitazione DOCUMENTATA in testa al workflow: Node non può consegnare SIGTERM cross-process su Windows (l'invio equivale a SIGKILL); le suite che asseriscono l'arresto grazioso (config, restart, errors, hardening4, hardening5, hardening6 B3/C, confirmations_e2e) restano Linux-only e le esclusioni Windows sono stampate nel job. Soluzione proposta per l'ecosistema (Fase 3): canale di controllo esplicito per l'arresto (IPC o endpoint admin locale).
- Windows verifica comunque: lint, format, audit, 16 suite unitarie compatibili, integrazione con server dedicato, carico SSE, avvio reale + risposta API + pulizia processi.

### Compatibilità percorsi Windows (test)
- Eliminati i percorsi POSIX hardcoded `/tmp/...` nei test (config, hardening, hardening2, securityUnblock): ora `os.tmpdir()` + `path.join`.
- `BASE` configurabile via env e default su `http://127.0.0.1:3000` in integration/agents/load_sse (coerente con il bind loopback di default).

## 2.7.3 — Audit finale: hardening memoria GUARD e mascheramento IPv6

### Cap memoria delle sorgenti ripetute (guard)
- Corretta una crescita illimitata REALE (dimostrata con prova su processo reale: heap +13.3 MB a 200.000 sorgenti distinte, mai liberata): la mappa `repeatedSources` del GUARD non aveva né cap né eviction, a differenza di tutte le altre strutture limitate (Fase 18).
- Ora la mappa è limitata a 10.000 sorgenti con eviction della meno recente (ordine di inserimento); nessuna evidenza distrutta: i findings già emessi restano nel registro con catena hash intatta.
- Nuovo campo osservabile `repeatedSourcesTracked` nel snapshot del GUARD; nuovo blocco di test E in `tests/hardening6.test.js` (71 check).

### Mascheramento IPv6 negli eventi di sicurezza (security)
- Corretta una lacuna reale di mascheramento: gli IPv6 brevi (≤ 10 caratteri, es. `fe80::1`) comparivano IN CHIARO nel registro eventi pubblico `/api/security` (il taglio maskIp agiva solo oltre 10 caratteri). Ora ogni IPv6 è sempre troncato con ellissi (primi 4 caratteri ≈ 16 bit, analogo ai 2 ottetti dell'IPv4).
- Il check di integrazione "IP mascherati" distingue ora esplicitamente le etichette interne non-IP (`invalida`, `sistema`: bucket fail-closed e sorgente di sistema, nessun indirizzo in esse contenuto).
- Nuovi test in `tests/security.test.js` (21 check): IPv6 breve mai in chiaro nel registro eventi.

## 2.7.2 — Fase 20.2: controllo directory del lock fail-closed

### Fail-closed della scansione dei lock (stateStore)
- `altriLockVivi()` ritorna ora un esito strutturato `{ok, vivi, malformati, error}`: `ok:false` significa controllo NON completabile (errore di `fs.readdirSync`, es. EACCES/EIO/ENOENT), MAI "directory vuota".
- `confermaDopoCreazione()` rifiuta l'acquisizione (`istanza già in uso: verifica del lock non completabile (...)`) quando la scansione fallisce: impossibilità di verificare = impossibilità di confermare il lock. Il proprio lock viene ritirato (solo dopo verifica che appartenga a questo processo) e i lock estranei non vengono mai toccati.
- Nessun fallback permissivo e nessun declassamento a modalità degradata: un errore filesystem durante la scansione produce un rifiuto esplicito (riprovare o rimozione manuale), mai un'acquisizione confermata senza verifica.

### Test
- `tests/hardening6.test.js` estesa a 68 check (sezione D): acquisizione in directory vuota, lock estraneo vivo, lock malformato, errori simulati EACCES/EIO/ENOENT su `fs.readdirSync` in processi figli reali (rifiuto fail-closed, nessuna modalità degradata, lock estraneo intatto, ritiro del solo lock proprio), rilascio del lock altrui negato con verifica di identità e reclaim del lock stantio.

## 2.7.1 — Fase 20.1: sicurezza e concorrenza (anti-downgrade ancora, lock atomico rev. 2, rilascio lock a fine shutdown)

### Anti-downgrade dell'ancora esterna (stateStore)
- Con `PERSIST_HMAC_KEY` configurata un'ancora PRIVA di firma (campo mancante, `null` o stringa vuota) viene RIFIUTATA (`tamper`, fail-closed): niente piu' accettazione silenziosa del formato legacy.
- Accettazione legacy SOLO con migrazione esplicita `PERSIST_HMAC_MIGRATE=legacy` (variabile esistente, nessuna nuova env): finding segnalato, il primo salvataggio firma l'ancora e il formato legacy smette di essere accettato senza il flag.
- HMAC alterato -> fallimento; nessun bypass con `null`/stringa vuota/proprieta mancante; rotazione con `PERSIST_HMAC_KEY_PREVIOUS` invariata.

### Lock single-instance atomico rev. 2 (stateStore)
- Corretta una corsa reale del reclaim (dimostrata dalla nuova suite): un reclaim poteva dislocare il lock FRESCO di un altro processo (ABA) lasciando il percorso libero a un terzo processo -> due credenti contemporanei.
- Nuova REGOLA DI RITIRO POST-CREAZIONE: chi crea il proprio lock scansiona gli altri `server.lock*` e si ritira se esiste un pid vivo (incluso un lock dislocato in un claim); il lock dislocato viene RIPRISTINATO con `link()` atomico (mai clobber) entro un tetto temporale, altrimenti il claim resta come prova intatta (fail-closed).
- Un lock malformato o con pid non valido NON e' considerato obsoleto (fail-closed, file conservato, rimozione manuale richiesta).
- I claim orfani di possessore morti vengono rimossi (best effort); loop con tetto fisso (max 6 tentativi), gestione EEXIST/ENOENT/EPERM.

### Rilascio del lock a fine shutdown (server)
- Il lock NON viene piu' rilasciato all'inizio di `shutdown()`: resta detenuto fino alla chiusura COMPLETA di HTTP, servizi e persistenza (callback di `server.close()` e timer di timeout); doppie chiamate di shutdown idempotenti; EADDRINUSE rilascia prima dell'exit.
- `DATA_DIR` inutilizzabile: modalita degradata SEGNALATA con evento `lock_istanza_saltato` + avviso nei log (single-instance NON dichiarata in quel caso).

### Test
- Nuova suite `tests/hardening6.test.js` (43 check): anti-downgrade ancora (11), lock atomico con processi reali e ripetuti (contese 6x6 con barriera, avvii simultanei reali), shutdown/degrado (lock trattenuto durante la chiusura, doppio SIGTERM, DATA_DIR inutilizzabile).
- `tests/hardening5.test.js` aggiornato: lock illeggibile atteso fail-closed (45 check).

## 2.7.0 — Fase 20: hardening definitivo (ancora firmata HMAC, creazione chiavi runtime, istanza singola)

### Ancora esterna autenticata HMAC-SHA256 (stateStore)
- Con `PERSIST_HMAC_KEY` configurata l'ancora esterna (`anchor.json`) viene firmata con HMAC-SHA256 del canone `{seq, hash, stateChecksum, savedAt}` (stessa chiave dello stato, mai nel file ne nei log; confronto sempre timing-safe).
- Load: firma valida -> verdict normale; firma alterata/errata o di tipo errato -> `tamper` + quarantena `state.json.suspect-*` + guard bloccato; ancora legacy senza firma -> accettata SOLO come migrazione SEGNALATA e ri-firmata al primo salvataggio (nessun dato perso); firma con `PERSIST_HMAC_KEY_PREVIOUS` -> accettata per la rotazione con evento.
- Nessun downgrade: un'ancora firmata letta senza chiave -> `tamper` (fail-closed).
- Ordine di scrittura in `save()`: PRIMA l'ancora firmata, POI lo stato (con fsync della directory): dopo un crash l'abbinamento resta coerente (mai stato nuovo con ancora vecchia).
- Nuova suite `tests/hardening5.test.js` (43 check): ancora valida/alterata, chiave mancante, rotazione, file incompleto, tentativo di downgrade, recovery post-crash, persistenza reale delle chiavi create attraverso 3 riavvii, lock single-instance end-to-end.

### Creazione controllata di API key a runtime (auth + API)
- `POST /api/security/keys/create` (SOLO admin, RBAC + autenticazione + limiter di mutazione): valore generato dal server con CSPRNG (32 byte), conservato SOLO come hash SHA-256, restituito UNA sola volta nella risposta; mai in log/eventi/snapshot.
- Le chiavi create sono subito utilizzabili, PERSISTITE nello stato (sezione `auth`, solo hash + ruolo + data; cap 100), sopravvivono a riavvii e reload dell'ambiente e sono revocabili con `/keys/revoke`; una chiave creata revocata non torna mai attiva.
- Eventi di audit: `auth_key_creata` (solo id pubblico).

### Istanza singola per DATA_DIR (stateStore + server)
- Lock `server.lock` creato con `O_EXCL`: un secondo avvio concorrente sullo stesso `DATA_DIR` esce con errore esplicito `istanza gia in uso (pid ...)` PRIMA di toccare lo stato (rate limiting e revoche vivono nella memoria di processo: due istanze sullo stesso DATA_DIR non sono supportate).
- Crash-safety: il lock contiene il pid del possessore; se il processo non e piu vivo il lock stantio viene reclamato automaticamente (i riavvii non restano mai bloccati). Con `DATA_DIR` inutilizzabile il lock viene saltato (modalita degradata senza persistenza).
- Rilascio del lock nell'arresto controllato.

## 2.6.0 — Fase 19: hardening finale (quarantena unica, HMAC della persistenza, revoca runtime delle API key)

### Quarantena condivisa anti-collisione (stateStore)
- NUOVA funzione unica `quarantaFile(source, tipo)` per i rami `corrupt` e `tamper`: rinomina sempre il file EFFETTIVAMENTE selezionato (anche `state.json.tmp`), genera nomi univoci con suffisso progressivo `-N` (mai sovrascritture di prove, nemmeno nello stesso millisecondo), gestisce file mancanti ed errori di rinomina PRESERVANDO il file originale.
- Nuova suite `tests/hardening4.test.js` (44 check): tamper su main, tamper su tmp, collisione destinazione, errore di rinomina (chmod), doppia quarantena, recupero successivo.

### Autenticazione HMAC della persistenza (Fase 19)
- `PERSIST_HMAC_KEY` (min 32 caratteri, fail-fast se debole): ogni salvataggio aggiunge un HMAC-SHA256 del payload al busto; chiave esterna al file, mai loggata, confronto sempre timing-safe.
- Load fail-closed: HMAC alterato/errato o di tipo errato -> `tamper` + quarantena + nessun dato; file firmato letto senza chiave -> `tamper` (NESSUN downgrade automatico); file legacy senza HMAC con chiave configurata -> `tamper` salvo migrazione esplicita `PERSIST_HMAC_MIGRATE=legacy` (il primo salvataggio firma lo stato); `PERSIST_HMAC_REQUIRED=true` senza chiave -> modalita degradata senza ripristini ne salvataggi non autenticati.
- Rotazione senza perdita di dati: `PERSIST_HMAC_KEY_PREVIOUS` accetta gli stati firmati con la chiave precedente (con evento) e il primo salvataggio completa la rotazione.
- Test dedicati: HMAC valido/alterato/payload modificato con checksum ricalcolato, chiave mancante/errata, tipo errato (no bypass), rotazione, migrazione, downgrade bloccato, recovery post-crash dal `.tmp` firmato.

### Revoca runtime delle API key (Fase 19)
- `POST /api/security/keys/revoke` e `POST /api/security/keys/reload` (SOLO admin, coperti dal limiter di mutazione): revoca immediata e aggiornamento delle chiavi SENZA riavvio.
- La revoca vince sempre: chiave revocata -> `401` + evento `auth_key_rivocata_usata` a ogni tentativo, sopravvive a reload E riavvii (lista hash revocati persistita nella nuova sezione `auth` dello stato; i vecchi stati senza sezione restano compatibili).
- Solo hash SHA-256 in memoria e id pubblici `key-<prefisso hash>` in eventi/risposte: nessuna chiave in chiaro (verificato sui log reali del server).

### Dipendenze
- `prettier` 3.10.1 -> 3.10.2 (patch, lockfile aggiornato).
- Major NON aggiornate volutamente (documentate): `express` 4.x -> 5.x (API routing/path-to-regexp incompatibili, alto rischio di regressione), `eslint` 9.x -> 10.x e `globals` 15.x -> 17.x (tool di sviluppo, config API incompatibile), `@eslint/js` 9.x -> 10.x (accoppiato a eslint 10). Nessuna vulnerabilita nota su tutte.

## 2.5.2 — Fase 17.2: limiter dedicato all'autenticazione di /api/security/unblock (in corso, non ancora rilasciata)

### Sicurezza — anti brute force del token amministratore (Fase 17.2)
- CORRETTO un accesso per brute force: l'eccezione `adminEscape` nel guard (necessaria perché un IP bloccato possa richiedere lo sblocco) bypassava rate limiting generale E controllo dei blocchi IP; i blocchi "sospetti" generati dal fallimento dell'autenticazione venivano a loro volta bypassati, lasciando tentativi illimitati sul token.
- NUOVO limiter dedicato per IP normalizzato in `security.js`: `adminAuthGate()` (verifica blocco attivo), `noteAdminAuthFailure()` (registra il fallimento; al superamento di `AUTH_ADMIN_MAX_FAILURES`, default 5, nella finestra `AUTH_ADMIN_WINDOW_MS`, default 15 min, blocca la sorgente), `resetAdminAuthFailures()` (azzeramento su autenticazione valida). Durante il blocco la sorgente riceve `429` indipendentemente dal token fornito (anche corretto).
- Configurazione: `AUTH_ADMIN_MAX_FAILURES` (1–100, default 5), `AUTH_ADMIN_WINDOW_MS` e `AUTH_ADMIN_BLOCK_MS` (1000–3600000, default 900000) — parser `strictInt` fail-fast come tutte le variabili.
- Mappa limitata: cap 10000 sorgenti con eviction delle più vecchie + pulizia periodica nel timer di cleanup esistente; sblocco manuale di un IP azzera anche il suo contatore; `snapshot()` espone `adminAuthTracked` e i nuovi limiti; il token NON è mai scritto in log o eventi; confronto token invariato con `crypto.timingSafeEqual`.
- Nuova suite `tests/securityUnblock.test.js` (25 check): test a livello modulo con soglie corte deterministiche (soglia, blocchi indipendenti per IP, IP normalizzato, reset, scadenza, cap mappa) + test HTTP end-to-end su server reale con `TRUST_PROXY` (200/401/429, niente bypass adminEscape con token corretto, IP indipendenti, scadenza, reset, nessuna regressione sugli altri endpoint, nessun token nei log/eventi).

## 2.5.1 — Fase 17.1: politica di retry unica, validazione rigorosa AI_PROVIDERS/timeout/costi, TRUST_PROXY con CIDR (in corso, non ancora rilasciata)

### Politica di retry UNICA (Fase 17.1)
- ELIMINATO definitivamente il doppio livello di retry: `reasoningEngine.reason()` NON ritenta mai più `providerManager.chat()`. Il validator di output del reasoning engine è passato a `chat()` via `options.validate`: una risposta strutturalmente valida ma semanticamente rifiutata conta come un tentativo fallito della STESSA politica (retry per provider + backoff + fallback sulla catena).
- Richieste HTTP totali per richiesta logica = SOMMA su ogni provider abilitato di (maxRetries + 1); prima: fino a (maxRetries+1)² nel caso "risposta rifiutata dal validator". `AI_MAX_RETRIES=0` -> UNA SOLA richiesta totale (verificato sui contatori HTTP reali).
- `chat()` restituisce `attempts` (richieste HTTP effettuate per la richiesta logica): contatore usato dal reasoning engine per le statistiche e verificato comportamentalmente in `tests/aiReasoningRetry.test.js` (19 check: risposta accettata, rifiutata dal validator, non valida ripetuta, primo provider invalido + secondo valido, errori HTTP ripetuti, timeout, abort in backoff, fallback deterministico, budget su catena di 3 provider).

### AI_PROVIDERS — validazione rigorosa e fail-fast (Fase 17.1)
- PRIMA: JSON malformato diventava silenziosamente l'oggetto sentinella `{__invalid}` -> di fatto "nessun provider", senza errori. ORA: se `AI_PROVIDERS` è impostata deve essere rigorosamente valida, altrimenti l'avvio viene INTERROTTO con errore chiaro.
- Regole: JSON valido, array, elementi oggetto; campi obbligatori `name`/`baseUrl`/`model`; nomi univoci; `baseUrl` URL http/https valido; campi opzionali tipizzati (`type`, `apiKeyEnv`, `enabled`, `timeoutMs`, `maxRetries`, costi). Nessun segreto nei messaggi d'errore.

### Provider Manager — timeoutMs e costi rigorosi (Fase 17.1)
- ELIMINATO `Number(p.timeoutMs) || config.ai.requestTimeoutMs` (stesso difetto `||` corretto in Fase 17 per l'env): ora `timeoutMs` assente -> timeout globale; presente deve essere intero in [100, 600000], altrimenti fail-fast. Negativi, decimali, stringhe, NaN, Infinity e fuori range rifiutati.
- `costPer1kInput`/`costPer1kOutput`: devono essere numeri FINITI >= 0 (rifiutati NaN, Infinity, negativi, stringhe); assenti -> 0. Contabilizzazione costi invariata.
- Validazione applicata anche a livello `config.js` (prima dell'uso) E `providerManager.js` (difesa in profondità); testata in `tests/config.test.js` (106 check) e `tests/aiProvider.test.js` (62 check).

### TRUST_PROXY — CIDR IPv4/IPv6 e rifiuto valori arbitrari (Fase 17.1)
- Ora accettati: `true`/`false`/`0`, numero di hop, parole chiave Express `loopback|linklocal|uniquelocal`, IP o CIDR IPv4/IPv6 VALIDI (anche in lista separata da virgole, es. `10.0.0.0/8, 172.16.0.0/12`, `2001:db8::/32`).
- QUALSIASI altro valore (valori arbitrari, `True` maiuscolo, subnet malformate, prefissi > 32/> 128, IP impossibili) -> ERRORE fail-fast: non viene più passato silenziosamente a Express.

### CI
- Nuova suite `tests/aiReasoningRetry.test.js` inclusa nella pipeline (Node 20/22).

## 2.5.0 — Fase 17: configurazione hardening, doppio retry eliminato, durabilità persistenza (in corso, non ancora rilasciata)

### Configurazione — validazione rigorosa e fail-fast (Fase 17)
- CORRETTO il bug `Number(env) || default` su `AI_MAX_RETRIES`: il valore esplicito `0` veniva silenziosamente trasformato nel default 2. Ora `AI_MAX_RETRIES=0` -> una sola chiamata; parser puro fail-fast (solo interi 0–10; assente/vuota -> 2).
- PRECEDENZA verificata con test comportamentali sui contatori HTTP reali: provider specifico > globale `AI_MAX_RETRIES` > default 2 (tabella completa in tests/aiProvider.test.js).
- TUTTE le variabili numeriche passano da `strictInt()` (stessa politica: assente/vuota -> default, 0 esplicito riservato, range documentati, valore non valido -> avvio interrotto). Nessun fallback silenzioso.
- `TRUST_PROXY=false` ora significa davvero disabilitato (prima la stringa "false" veniva passata a Express come subnet); numeri di hop convertiti in numero.
- `MAX_PAYLOAD_BYTES` ora realmente applicato da `express.json` (prima configurazione morta: limit cablato a '100kb') e validato nel formato.
- Nuova suite `tests/config.test.js` (47 check): parser puri + AVVIO REALE del processo e del server con configurazioni valide e non valide.

### Reasoning Engine — doppio livello di retry eliminato (Fase 17)
- Il ciclo esterno di `reason()` ripeteva `providerManager.chat()` (che ha già retry per provider + fallback su tutta la catena): peggior caso con default 2 fino a (2+1)×(2+1) = 9 chiamate HTTP per step. Ora il ciclo esterno ritenta SOLO quando il provider risponde ma il response validator invalida la risposta; un fallimento completo della catena passa direttamente al fallback deterministico.

### Persistenza — fsync della directory (Fase 17)
- Dopo il rename atomico, `stateStore` esegue il fsync della directory (best-effort e portabile: ignorato silenziosamente su piattaforme/filesystem non supportati), riducendo la finestra di perdita in caso di crash del SO o perdita di alimentazione. La garanzia di base (fsync file + rename atomico) è invariata.

## 2.4.0 — Fase 16.1: affidabilità provider AI, validazione risposte e retry hardening (in corso, non ancora rilasciata)

### Provider Manager — validazione rigorosa delle risposte
- Una risposta HTTP 200 NON è più automaticamente un successo: `validateProviderBody()` verifica struttura JSON, presenza di `choices` (array non vuoto), `message` oggetto e `content` stringa NON vuota secondo il protocollo openai-compatible.
- Risposte con `choices: []`, senza `choices`, `message` mancante, `content` vuoto/di tipo errato, errore applicativo (`{error: ...}`), `usage` di tipo errato o struttura non supportata -> errore controllato `PROVIDER_RESPONSE`, nessun falso stato `operativo`, nessuna contabilizzazione di chiamate/token/costo.
- `usage` opzionale: campi mancanti -> 0, nessun valore inventato; il provider resta `non_verificato` finché non arriva una risposta realmente valida e utilizzabile.

### Semantica di maxRetries (migrazione documentata)
- `maxRetries` (per provider o globale `AI_MAX_RETRIES`) ora significa TENTATIVI AGGIUNTIVI dopo il primo: 0 -> 1 chiamata, 1 -> 2 chiamate, 2 -> 3 chiamate (prima: tentativi totali). Coerente con `reasoningEngine`; totale verificato sui contatori HTTP reali (tests/aiProvider.test.js).
- Solo interi da 0 a 10: valori negativi, decimali o non numerici INTERROMPONO l'avvio (fail-fast, nessun fallback silenzioso).
- Backoff esponenziale deterministico (500ms, 1000ms, ... plafoniera 5s), interrompibile via `AbortSignal` (annullamento durante il backoff senza retry residui); il ciclo si ferma alla prima risposta valida.

### Test
- `tests/aiProvider.test.js` ampliato a 40 check: 10 scenari di validazione risposta (200 non validi), numero esatto di richieste per ogni configurazione di retry, timeout ripetuti, HTTP 429, errore di rete, fallback con contabilità singola, annullamento in backoff, API key assente, fail-fast di `maxRetries`.

## 2.3.0 — Fase 15R: revisione e hardening dell'integrazione (in corso, non ancora rilasciata)

### Governance — autorizzazioni granulari reali
- Il protocollo applica ora `governance.assertAllowed()` con PERMESSO GRANULARE per tipo di messaggio (task_assign -> `assign_tasks`, task_result -> `reply_to_core`, threat_report -> `report_to_core`, ...), oltre all'abilitazione del mittente; anche il DESTINATARIO deve essere un agente abilitato.
- Validazione strutturale del payload: oggetto richiesto, `taskId` obbligatorio per i messaggi di task (anti-injection sul routing).
- Test: escalation (un agente non puo auto-elevare permessi/ruolo ne mutare il registro), impersonificazione (mittente non registrato rifiutato), permesso mancante, revisore disabilitato rifiutato (39 check).

### Cross-Review — revisione indipendente reale
- Il revisore NON e piu fisso su `core`: viene selezionato un SECONDO AGENTE diverso dall'executor (preferiti gli specialisti con capacita di analisi reale, poi guard/core come riserva), che analizza indipendentemente il risultato GREZZO (non il verdetto) e lo confronta con l'obiettivo originale.
- Evidenze reali: digest del risultato executor + analisi indipendente del revisore; nessuna evidenza inventata; se non ci sono agenti indipendenti disponibili l'esito resta `Unverified` con motivo.
- ARBITRAGGIO AUTOMATICO: in caso di disaccordo tra revisioni un TERZO agente (diverso da executor e reviewer, abilitato in governance) valuta il risultato grezzo e produce il verdetto; il controllo amministrativo via `POST /api/agents/cross-review/arbitrate` resta invariato.
- Il revisore deve essere un agente abilitato in governance (fail-closed); l'arbitro automatico solo lato sistema.
- Test: disaccordo/conflict/arbitrato, arbitro non registrato rifiutato, arbitraggio senza conflitto rifiutato (25 check).

### Task Planner — ciclo di esecuzione completo
- Nuovo `src/agents/planRunner.js`: collega i piani all'orchestrator — task pronti (dipendenze completate) -> controllo governance dell'agente assegnato -> esecuzione passo via protocollo -> registrazione esito -> task successivi -> chiusura del piano.
- Prevenzione doppia esecuzione (lock in-process; task running non riavviabile), retry limitati (cap `ORCH_MAX_RETRIES`) con backoff esponenziale breve, nessun ciclo infinito (cap iterazioni), cancellazione controllata.
- Nuovi endpoint: `POST /api/orchestrator/plans/:planId/execute` (operator, 409 se gia in esecuzione) e `POST /api/orchestrator/plans/:planId/cancel` (operator).
- Test dedicati: esecuzione end-to-end, doppia esecuzione, agente disabilitato, cancellazione, orchestratore fermo (15 check).

### Memory & Protocollo — hardening
- Scan anti-segreti: correzione bypass con prefisso maiuscolo (`SK-...` ora bloccato, regex case-insensitive).
- Metriche Prometheus aggiuntive: `lonewolf_task_planner_tasks_pending` e `lonewolf_task_planner_tasks_running` (stati reali dei task).

### Test end-to-end della catena integrata
- Nuovo `tests/intelligence_chain.test.js` (25 check): dimostra la catena completa Task Planner -> Governance -> Protocollo -> Executor -> Cross-Review -> Persistenza (recovery) -> Monitoring con agenti deterministici; aggiunto alla CI insieme a `tests/planRunner.test.js`.

## 2.2.0 — Fase 15 (in corso, non ancora rilasciata)

### 15.1 — Agent Governance
- `src/agents/governance.js`: registro centralizzato dei sei agenti (identita univoca, ruoli gerarchici worker < sentinel < supervisor, permessi granulari, health via heartbeat, attivazione/disattivazione/revoca admin-only a livello di servizio, activity log cap 100, persistenza con restore che sovrascrive le registrazioni automatiche).
- `assertAllowed()` applicato al protocollo di comunicazione e al consumo delle conferme ToolPlus: least privilege fail-closed, nessuna auto-elevazione possibile.

### 15.2 — Intelligent Task Planner
- `src/agents/taskPlanner.js`: piani con sotto-attivita, dipendenze, priorita, selezione agente per competenza; validazione con rilevamento cicli (algoritmo di Kahn); retry controllati (cap `ORCH_MAX_RETRIES`); recupero automatico dei task `running` interrotti da un riavvio; persistenza `taskPlans`.
- Endpoint: `POST /api/orchestrator/plan` (operator), `GET /api/orchestrator/plans/:planId` (viewer).
- L'orchestrator valida ora il piano dello specialista con `validatePlan` prima di eseguirlo: un piano ciclico o malformato fallisce il task con motivazione.

### 15.3 — Multi-Agent Cross-Review
- `src/agents/crossReview.js`: revisioni indipendenti per ogni passo orchestrato (reviewer diverso dall'executor, self-review bloccata), classificazioni `Verified/Partially verified/Unverified/Contradictory/Rejected`, evidenze obbligatorie per `Verified`, verdetto `unreviewed/agreed/conflict/arbitrated`, arbitraggio admin-only da soggetto esterno ai reviewer; persistenza `crossReview`.
- Endpoint: `GET /api/agents/cross-review` (viewer, `?taskId=` per il dettaglio), `POST /api/agents/cross-review/arbitrate` (admin).

### 15.4 — Memory & Context Management
- Memory manager: deduplicazione delle lezioni (confronto normalizzato spazi/maiuscole), scan anti-segreti fail-closed (assignment credenziali, chiavi `sk-`/`AKIA`/`ghp_`, JWT, blocchi private key: la voce e rifiutata, mai memorizzata ne ripristinata), scadenza TTL delle voci (`AI_MEMORY_TTL_MS`, default 30 giorni, 0 disabilita).
- Context manager (LRU, isolamento sessioni, limiti per messaggio) gia verificato in Fase 13/14: non modificato.

### 15.5 — Agent Communication Protocol
- Busta standard con `messageId` (dedupe su finestra di 500 messaggi), `correlationId`, timestamp, limite payload 8192 byte; mittente autenticato lato server via governance (identita non contraffatabile dal client); tracciamento esteso (bytes, motivazioni dei rifiuti); whitelist e semantica invariate.

### 15.6 — Observability & Agent Monitoring
- Metriche Prometheus: `lonewolf_agent_governance_registered/enabled/revoked`, `lonewolf_agent_governance_by_status`, `lonewolf_task_planner_plans/tasks_completed_total/tasks_failed_total/avg_duration_ms`, `lonewolf_cross_review_total` (per classificazione), `lonewolf_cross_review_open_conflicts`.
- Snapshot `/api/agents` e `/api/monitoring` estesi con governance, planner e cross-review; nuova sezione dashboard "Governance degli agenti" (estensione della dashboard esistente, non una seconda dashboard).

### 15.7 — Security & Human Control
- Verifica senza modifiche: RBAC per endpoint, conferme umane ToolPlus con macchina a stati (Fase 14), kill switch, guard, audit log. I controlli di governance si aggiungono ai precedenti (difesa in profondita).

### Test
- Nuove suite: `tests/governance.test.js` (30 check), `tests/crossReview.test.js` (20 check), `tests/taskPlanner.test.js` (27 check), aggiunte alla CI.
- `tests/ai.test.js`: 12 nuovi check per dedupe/anti-segreti/TTL della memoria (65 totali).
- `tests/tools.test.js`: correzione audit Fase 14 — confronto parametri canonico (`canonicalJson`) ordine-indipendente + test manipolazione annidata e restore post-riavvio (52 totali).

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
