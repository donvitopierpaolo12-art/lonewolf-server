# Controllo statico degli script Windows

Esito complessivo: `PARTIAL` perché l’esecuzione dinamica Windows non è disponibile in questa sandbox.

Gli script inclusi sono corretti rispetto alla prima bozza. Non sono stati modificati `server.js` o altri file applicativi.

| Requisito | Esito statico | Evidenza / limite |
|---|---|---|
| Node.js 20 e 22 | `PASS` | Rilevamento di `node --version`, accettazione solo dei major 20/22 e confronto con il parametro opzionale `NodeMajor`. |
| 20 cicli | `PASS` | Valore predefinito `-Iterations 20`; il wrapper CMD passa `-Iterations 20`. |
| Porte dinamiche | `PASS` | `TcpListener` loopback con porta `0`; resta la normale race condition tra release della porta e avvio. |
| Nessuna interferenza con server attivi | `PARTIAL` | Porta loopback dinamica e `DATA_DIR` separato; nessun test Windows eseguito. |
| Nessun cancellazione di dati esistenti | `PASS` | Lo script non cancella file o directory esistenti. |
| Directory dati temporanea isolata | `PASS` | `DATA_DIR` sotto `%TEMP%` con GUID per ogni iterazione. |
| Solo processi creati dal test | `PASS` | Avvia `node server.js` e `node tests/wait_for_server.js`; non avvia altri servizi. |
| Verifica `/api/status` | `PASS` | Readiness helper, `Invoke-RestMethod` e controllo `status -eq 'online'`; verifica anche che il server sia ancora attivo. |
| Graceful shutdown | `NOT RUN` | Invia `LONEWOLF_SHUTDOWN`, attende 30 secondi e richiede exit code `0`; da eseguire su Windows. |
| Raccolta stdout/stderr | `PASS` | Task asincroni, file separati per helper e server e fallimento se l’output non è completato o leggibile. |
| Registrazione exit code | `PASS` | Exit code helper e server stampati e registrazioni nei log. |
| Assenza di processi residuali | `PASS` statico | Inventario dei discendenti con WMI/CIM e controllo dei PID con `Get-Process`; da verificare dinamicamente. |
| Controllo `UV_HANDLE_CLOSING` | `PASS` statico | Ricerca dell’asserzione in stdout, stderr e output del helper; presenza = fallimento. |
| Nessun kill forzato come criterio di successo | `PASS` | `Kill()` è riservato al cleanup dopo anomalia e `forcedCleanup` forza il fallimento dell’iterazione. |
| Interruzione controllata in caso di anomalia | `PASS` statico | `catch`/`finally`, logging, cleanup e fallimento esplicito; da verificare dinamicamente. |

## Limiti della verifica

PowerShell, PSScriptAnalyzer e un runtime Windows non sono disponibili in questa sandbox. quindi non è stato possibile eseguire il parser PowerShell o gli script. La validazione Windows resta `BLOCKED` fino all’esecuzione reale con Node 20 e Node 22.
