# Risultati Linux già eseguiti

Ambiente: Linux, Node `22.24.0` e Node `20.20.2` tramite `npx -y node@20`.

Questi risultati non costituiscono validazione Windows.

| Controllo | Risultato |
|---|---|
| Sintassi helper, Prettier, ESLint, `git diff --check` | `PASS` |
| `npm audit --audit-level=critical` | `PASS`: 0 vulnerabilities |
| Suite unitaria Linux, 27 file | `PASS`: 1236 PASS, 0 FAIL |
| Integrazione | `PASS`: 47 PASS, 0 FAIL |
| Test agenti | `PASS`: 37 PASS, 0 FAIL |
| Recovery | `PASS`: restart 22, errors 33, confirmations 26; 0 FAIL |
| Frontend API PR #10 | `PASS`: 6 PASS, 0 FAIL |
| Node 20 `aiProvider.test.js` | `PASS`: 62 PASS, 0 FAIL |
| Node 20 `sessions.test.js` | `PASS`: 81 PASS, 0 FAIL |
| Server disponibile, 20 ripetizioni per runtime | `PASS`: 20/20 ready exit 0, status online, server attivo, shutdown pulito |
| Porta non disponibile, 20 ripetizioni per runtime | `PASS`: 20/20 exit non zero |
| HTTP 503 | `PASS`: exit 1 con diagnostica HTTP |
| Risposta HTTP incompleta | `PASS`: exit 1, senza SIGKILL necessario |
| Body incompleta dopo header | `PASS`: exit 1, `signal:null`, Node 20 e 22 |
| Avvio fallito per porta occupata | `PASS`: exit 1 e stderr conservato |
| Riavvi consecutivi Node 22 | `PASS`: 5/5 |
| `UV_HANDLE_CLOSING` Linux | Assente nelle esecuzioni finali |
| Avvio senza `ADMIN_TOKEN`, readiness e shutdown via stdin | `PASS`: helper 0, HTTP 200, status online, server exit 0 |

File inclusi:

- JSON completi dei risultati lifecycle Node 20 e Node 22;
- riepilogo degli exit code dei 27 file unitari;
- log frontend API, body incompleta, restart e load test finale;
- risultato del test Linux senza `ADMIN_TOKEN`.

Una prima esecuzione del load test è fallita perché il token amministratore passato manualmente non corrisponde a quello costante nel test. La prova valida inclusa è la riesecuzione con il token usato dalla CI, che risulta `PASS` con 50 client SSE e 0 connessioni residue.
