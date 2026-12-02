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
| Tool pericolosi | dangerLevel + conferma umana obbligatoria + kill switch globale |
| Tamper dei log | Catena SHA-256 + ancora esterna su file separato + verifica al load |
| Segreti | Solo variabili d'ambiente; mai nel codice, mai nei log, mai nelle risposte |
| Header | Helmet CSP, nosniff, x-powered-by rimosso |
| Reverse proxy | `TRUST_PROXY` per derivare req.ip da X-Forwarded-For solo da hop fidati |

## Limiti noti e documentati

1. **Ancora esterna nello stesso processo**: un attaccante con accesso completo al filesystem puo riscrivere checksum e ancora. La protezione reale richiede storage esterno (fuori scope).
2. **Sandbox dei tool**: i tool built-in operano solo su stato in memoria; un tool futuro con effetti esterni richiedera sandbox dedicata.
3. **Rate limiting in memoria**: non distribuito; con piu istanze serve uno store condiviso.
4. **CORS**: disattivato di default; abilitare solo con origin espliciti.

## Segnalazione

Vulnerabilita: aprire una issue privata o contattare il maintainer. Non aprire issue pubbliche con dettagli sfruttabili.
