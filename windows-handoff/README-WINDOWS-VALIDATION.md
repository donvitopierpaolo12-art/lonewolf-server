# LONEWOLF — validazione Windows readiness

## Stato

- Helper e risultati Linux: `PASS`.
- Validazione reale Windows con Node 20 e Node 22: `BLOCKED`.
- Script PowerShell/CMD: parser PowerShell 7 statico `PASS`; esecuzione Windows `NOT RUN` perché non è disponibile un runtime Windows in questa sandbox.
- Il pacchetto non modifica `server.js` né il helper radice `tests/wait_for_server.js`.

## Contenuto del pacchetto

- `tests/wait_for_server.js`: helper corretto.
- `patches/wait_for_server.pr11-to-final.patch`: diff completo dalla versione PR #11.
- `original/wait_for_server.pr11.js`: copia esatta della versione PR #11 per il ripristino.
- `lonewolf-windows-readiness.ps1`: script di validazione corretti.
- `lonewolf-windows-readiness.cmd`: wrapper CMD con log ed exit code.
- `linux-results/`: risultati Linux già eseguiti.
- `SCRIPT-CONTROL.md`: controllo statico dei requisiti.
- `SHA256SUMS.txt`: hash di tutti i file del pacchetto, escluso il proprio file.

Hash dei file principali:

```text
29be02229c709ee07bdbae1c2d1bb93f6a0eaf96fdc2879f14126963aee5a9f8  tests/wait_for_server.js
be0ec4e2361bcf632d3c1aa075be36f1df06014af93aa527ae35a09f9a59e4d4  original/wait_for_server.pr11.js
37a3342af7c4a67b32074385e8734b5136408652b35d0008578d80bd1a5ad6fc  lonewolf-windows-readiness.ps1
3e13a2c847a36f46b2b40efc1182d483fd87103c4a0a6989e9935e7b30402ad8  lonewolf-windows-readiness.cmd
2a9dc58201e1664c36643d1bcf3c48e6d470618845da80987bee6fe87236d279  patches/wait_for_server.pr11-to-final.patch
```

## 1. Preparazione sul PC Windows

Estrarre il pacchetto in:

```text
C:/Users/Vital/lonewolf-windows-handoff
```

Il repository da verificare è:

```text
C:/Users/Vital/lonewolf-server
```

Se hai clonato il branch, la directory del pacchetto è `C:/Users/Vital/lonewolf-server/windows-handoff`; usa quel percorso al posto della directory di estrazione nei comandi seguenti.

Verificare gli hash principali con PowerShell:

```powershell
cd C:/Users/Vital/lonewolf-windows-handoff
Get-FileHash ./tests/wait_for_server.js -Algorithm SHA256
Get-FileHash ./original/wait_for_server.pr11.js -Algorithm SHA256
Get-FileHash ./lonewolf-windows-readiness.ps1 -Algorithm SHA256
Get-FileHash ./lonewolf-windows-readiness.cmd -Algorithm SHA256
```

Confrontare i valori con `SHA256SUMS.txt`. Con Git Bash o WSL è possibile verificare tutto il pacchetto con:

```bash
sha256sum -c SHA256SUMS.txt
```

Gli hash si riferiscono ai byte del pacchetto. Se Git converte i file in CRLF, lo script PowerShell accetta il helper con line endings normalizzati; per la verifica generale dei file usare l’archivio originale o disabilitare la conversione CRLF nel checkout.

Conservare il helper attualmente presente nel repository:

```powershell
Copy-Item `
  C:/Users/Vital/lonewolf-server/tests/wait_for_server.js `
  C:/Users/Vital/lonewolf-server/tests/wait_for_server.js.pre-handoff.bak
```

Applicare il helper corretto solo dopo aver creato il backup:

```powershell
cd C:/Users/Vital/lonewolf-windows-handoff
Copy-Item ./tests/wait_for_server.js `
  C:/Users/Vital/lonewolf-server/tests/wait_for_server.js -Force
Get-FileHash C:/Users/Vital/lonewolf-server/tests/wait_for_server.js -Algorithm SHA256
```

L’hash deve essere `29be02229c709ee07bdbae1c2d1bb93f6a0eaf96fdc2879f14126963aee5a9f8`, oppure il file deve avere lo stesso contenuto con line endings normalizzati.

In alternativa, su un working tree pulito alla versione PR #11:

```powershell
cd C:/Users/Vital/lonewolf-server
git apply --unidiff-zero --check C:/Users/Vital/lonewolf-windows-handoff/patches/wait_for_server.pr11-to-final.patch
```

Non applicare il patch se il file è già corretto o se sono presenti modifiche di altri lavori.

## 2. Node.js 20 — 20 cicli

Se è installato nvm-windows:

```powershell
nvm use 20.20.2
node --version
```

Deve risultare una versione `v20.x`. Senza nvm, attivare Node 20 e ripetere il controllo.

Eseguire lo script con log ed exit code:

```powershell
cd C:/Users/Vital/lonewolf-windows-handoff
powershell -NoProfile -ExecutionPolicy Bypass `
  -File ./lonewolf-windows-readiness.ps1 `
  -RepoPath 'C:/Users/Vital/lonewolf-server' `
  -NodeMajor 20 `
  -Iterations 20 > ./windows-node20.log 2>&1
$code20 = $LASTEXITCODE
Get-Content ./windows-node20.log
```

Risultati attesi:

- `NODE_MAJOR=20`;
- 20 righe `PASS iteration ... HELPER_EXIT=0 SERVER_EXIT=0`;
- riga finale `PASS: 20 Windows iterations completed NODE=20`;
- `$code20 -eq 0`;
- status `/api/status` `online` e server ancora attivo prima dello shutdown;
- shutdown normale con exit code server `0`;
- assenza di `UV_HANDLE_CLOSING`;
- nessun processo residuo creato dal test.

## 3. Node.js 22 — 20 cicli

```powershell
nvm use 22.24.0
node --version
```

Deve risultare una versione `v22.x`. Ripetere con un log separato:

```powershell
cd C:/Users/Vital/lonewolf-windows-handoff
powershell -NoProfile -ExecutionPolicy Bypass `
  -File ./lonewolf-windows-readiness.ps1 `
  -RepoPath 'C:/Users/Vital/lonewolf-server' `
  -NodeMajor 22 `
  -Iterations 20 > ./windows-node22.log 2>&1
$code22 = $LASTEXITCODE
Get-Content ./windows-node22.log
```

Risultati attesi analoghi, con `$code22 -eq 0` e 20 cicli completati.

## 4. Utilizzo del wrapper CMD

Il wrapper accetta repository, major Node e file di log come parametri opzionali:

```cmd
.\lonewolf-windows-readiness.cmd "C:\Users\Vital\lonewolf-server" "20" "C:\Users\Vital\windows-node20-cmd.log"
.\lonewolf-windows-readiness.cmd "C:\Users\Vital\lonewolf-server" "22" "C:\Users\Vital\windows-node22-cmd.log"
```

Alla fine stampa il log e le righe `LOG_FILE=...` ed `EXIT_CODE=...`. L’exit code deve essere `0` solo se tutti i cicli sono riusciti.

## 5. Log e diagnostica

Lo script stampa `LOG_DIR=...` e crea, per ogni iterazione:

- `iteration-N-helper-stdout.log`;
- `iteration-N-helper-stderr.log`;
- `iteration-N-server-stdout.log`;
- `iteration-N-server-stderr.log`;
- `iteration-N-process-verification.log`: PID, PID del padre, data di creazione, riga di comando redatta e risultato della verifica dell’identità.

In caso di errore conservare il log principale, la directory `LOG_DIR`, gli exit code e il file `PROCESS_LOG` stampato:

```powershell
Get-Content ./windows-node20.log -Raw
Get-Content ./windows-node22.log -Raw
$code20
$code22
$processLog = '<percorso PROCESS_LOG stampato>'
Get-Content $processLog -Raw
```

Nel file `PROCESS_LOG`, `TERMINATED` e `PID_REUSED_FOREIGN` sono risultati accettabili; `RESIDUAL`, `INCONCLUSIVE_*` e processi tipici di test non tracciati devono causare fallimento. `PREEXISTING_NOT_TEST_CREATED` è informativo. Le righe di comando sono redatte per non pubblicare eventuali segreti. Non terminare processi estranei.

La ricostruzione dell’albero usa `KnownRecords` e verifica ogni link padre-figlio con PID, `CreationDate`, command line e `ParentProcessId`. Il timestamp del figlio deve essere strettamente successivo a quello del padre: nessun link con timestamp precedente o identico è accettato. I timestamp identici o non interpretabili producono `INCONCLUSIVE`, perché il formato CIM `DATETIME` prevede sei cifre frazionarie ma non garantisce la risoluzione effettiva del provider. Padri mancanti, identità ambigue, catene incomplete o cicliche producono `INCONCLUSIVE`; nessuna tolleranza temporale rende valida una relazione impossibile.

## 6. Ripristino del file originale PR #11

```powershell
cd C:/Users/Vital/lonewolf-windows-handoff
Copy-Item ./original/wait_for_server.pr11.js `
  C:/Users/Vital/lonewolf-server/tests/wait_for_server.js -Force
Get-FileHash C:/Users/Vital/lonewolf-server/tests/wait_for_server.js -Algorithm SHA256
```

L’hash deve tornare `be0ec4e2361bcf632d3c1aa075be36f1df06014af93aa527ae35a09f9a59e4d4`.

Non usare `git reset --hard`, `git clean` o operazioni che eliminino le modifiche di altri lavori.

## 7. Criteri di accettazione e limiti

La validazione Windows è `PASS` solo con 20 cicli Node 20 e 20 cicli Node 22, status `online`, exit code server `0`, shutdown normale, nessun processo residuo e assenza di `UV_HANDLE_CLOSING`.

Fino all’esecuzione sul PC dell’Owner lo stato resta `BLOCKED`. Il kill forzato presente nello script è riservato alla pulizia dopo un’anomalia e rende sempre fallita quell’iterazione; non può produrre un `PASS`.

Le directory dati e i log temporanei nuovamente creati sono conservati per diagnostica; non vengono eliminate directory preesistenti. La race condition tra scelta della porta e avvio del server resta documentata: una collisione causa fallimento controllata, mai un `PASS`.
