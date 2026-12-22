# Controllo degli script Windows

Esito complessivo: `PARTIAL`, perché l’esecuzione dinamica su Windows non è disponibile in questa sandbox.

## Verifiche eseguite

- Parser PowerShell 7.4.6 sul file `.ps1`: `PASS`.
- Ventinove test della logica di identità con WMI simulato: 10 verification, 8 test dell’albero e 11 test temporali, tutti `PASS`.
- `node --check` sul helper: `PASS`.
- Controlli statici di CMD su quoting, parametri ed exit code: `PASS`.
- Esecuzione reale di PowerShell 5.1, CMD e Node.js su Windows: `NOT RUN`.

| Requisito | Esito | Evidenza e limiti |
|---|---|---|
| Node.js 20 e 22 | `PASS` statico | Rilevamento di `node --version`, accettazione solo dei major 20/22 e confronto con `NodeMajor`. |
| 20 cicli | `PASS` | Valore predefinito `-Iterations 20`; il wrapper CMD passa `-Iterations 20`. |
| Porte dinamiche | `PARTIAL` | `TcpListener` loopback con porta `0`; resta la race condition tra rilascio della porta e avvio. Una collisione causa fallimento controllato, mai un falso `PASS`. |
| Nessun impatto su server esistenti | `PARTIAL` | Porta loopback dinamica e `DATA_DIR` separato; nessuna prova Windows eseguita. |
| Cancellazione di dati esistenti | `PASS` | Lo script non cancella file o directory preesistenti. |
| Directory dati temporanea isolata | `PASS` | `DATA_DIR` sotto `%TEMP%` con GUID per ogni iterazione. |
| Pulizia delle directory temporanee | `PARTIAL` | Le directory appena create sono conservate per diagnostica; non esiste una pulizia automatica. Rimuoverle solo dopo aver verificato i processi. |
| Processi avviati dal test | `PASS` | Avvia `node server.js` e `node tests/wait_for_server.js`; non avvia altri servizi. |
| Verifica `/api/status` | `PASS` | Readiness helper, `Invoke-RestMethod` e controllo `status -eq 'online'`; verifica anche che il server sia ancora attivo. |
| Shutdown graceful | `NOT RUN` | Invia `LONEWOLF_SHUTDOWN`, attende al massimo 30 secondi complessivi e richiede exit code `0`; da eseguire su Windows. |
| Raccolta stdout/stderr | `PASS` statico | Task asincroni, file separati e fallimento se l’output è incompleto o illeggibile. |
| Registrazione exit code | `PASS` statico | Exit code di helper e server stampati e registrati nei log. |
| Identità dei processi | `PASS` con test simulato | PID, PID del padre, data di creazione e riga di comando redatta; `KnownRecords` separati per iterazione, ordine temporale stretto, rifiuto di timestamp identici, identità ambigue e catene cicliche. |
| Precisione temporale CIM/WMI | `PASS` con test simulato | Il formato CIM `DATETIME` prevede sei cifre frazionarie, ma la risoluzione effettiva del provider non è garantita; timestamp identici o non interpretabili sono `INCONCLUSIVE`. |
| PID riutilizzato | `PASS` con test simulato | Un processo estraneo con data di creazione diversa non è contato come residuo; casi ambigui o con nome tipico di test sono `INCONCLUSIVE`. |
| Assenza di processi residuali | `PASS` con test simulato; `NOT RUN` Windows | Verifica CIM con riferimento iniziale e albero dei processi; validazione Windows ancora necessaria. |
| Controllo `UV_HANDLE_CLOSING` | `PASS` statico | Ricerca nell’output completo di helper e server; la presenza causa fallimento. |
| Nessun kill forzato come criterio di successo | `PASS` | `Kill()` è riservato alla pulizia del solo processo diretto dopo un’anomalia e forza il fallimento dell’iterazione. |
| Interruzione controllata in caso di anomalia | `PASS` statico | `catch`/`finally`, registrazione dei log, pulizia e fallimento esplicito. |
| CMD: quoting ed exit code | `PASS` statico | Parametri opzionali, percorsi tra virgolette e propagazione dell’exit code PowerShell; esecuzione CMD non effettuata. |
| Windows PowerShell 5.1 | `PARTIAL` | Sintassi rivista per compatibilità 5.1; parser disponibile solo PowerShell 7.4.6, nessun runtime 5.1. |

## Limiti della verifica

Il parser PowerShell 7.4.6 è stato usato temporaneamente in `/tmp`; PSScriptAnalyzer e un runtime Windows non sono stati utilizzati. I test con WMI simulato verificano la logica, non il comportamento di Windows, WMI o Node.js. La validazione reale con Node 20/22 resta `BLOCKED` fino all’esecuzione sull’host Windows dell’Owner.
