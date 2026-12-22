param(
  [string]$RepoPath = 'C:\Users\Vital\lonewolf-server',
  [int]$Iterations = 20,
  [string]$NodeMajor = ''
)

$ErrorActionPreference = 'Stop'

if ($Iterations -lt 1) {
  throw 'Iterations must be greater than zero.'
}
if ($NodeMajor -and (@('20', '22') -notcontains $NodeMajor)) {
  throw 'NodeMajor must be 20 or 22.'
}

Set-Location -LiteralPath $RepoPath
$serverPath = Join-Path $RepoPath 'server.js'
$helperPath = Join-Path $RepoPath 'tests/wait_for_server.js'
if (-not (Test-Path -LiteralPath $serverPath -PathType Leaf)) {
  throw "server.js not found in $RepoPath"
}
if (-not (Test-Path -LiteralPath $helperPath -PathType Leaf)) {
  throw "tests/wait_for_server.js not found in $RepoPath"
}

$expectedHelperHash = '29be02229c709ee07bdbae1c2d1bb93f6a0eaf96fdc2879f14126963aee5a9f8'

function Get-NormalizedFileHash {
  param([string]$Path)

  $text = [System.IO.File]::ReadAllText($Path)
  $text = [regex]::Replace($text, "\r\n?", [string][char]10)
  $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    return ([System.BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
  } finally {
    $sha.Dispose()
  }
}

$actualHelperHash = (Get-FileHash -LiteralPath $helperPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualHelperHash -ne $expectedHelperHash) {
  $normalizedHelperHash = Get-NormalizedFileHash -Path $helperPath
  if ($normalizedHelperHash -ne $expectedHelperHash) {
    throw "Unexpected helper SHA-256: $actualHelperHash. Expected: $expectedHelperHash"
  }
  Write-Output 'HELPER_HASH_NORMALIZED=1'
}

function Get-NodeMajor {
  $versionOutput = & node --version 2>&1
  if ($LASTEXITCODE -ne 0) {
    throw "node --version failed with exit code $LASTEXITCODE"
  }
  $versionText = ($versionOutput | Out-String).Trim()
  if ($versionText -notmatch '^v(\d+)\.') {
    throw "Unable to parse node --version output: $versionText"
  }
  return $matches[1]
}

function Get-FreePort {
  $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
  $listener.Start()
  $port = ($listener.LocalEndpoint).Port
  $listener.Stop()
  return $port
}

function Get-CreationTicks {
  param($Value)

  if ($null -eq $Value) {
    return $null
  }
  try {
    if ($Value -is [DateTime]) {
      return $Value.ToUniversalTime().Ticks
    }
    $parsed = [DateTime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    return $parsed.ToUniversalTime().Ticks
  } catch {
    return $null
  }
}

function Get-CimProcessSnapshot {
  return @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, CommandLine, CreationDate, Name)
}

function Get-SafeCommandLine {
  param([string]$CommandLine)

  if ([string]::IsNullOrWhiteSpace($CommandLine)) {
    return $CommandLine
  }
  if ($CommandLine -match '(?i)(token|key|secret|password|credential|authorization)') {
    return '<REDACTED_SENSITIVE_COMMAND_LINE>'
  }
  return $CommandLine
}

function New-ProcessRecord {
  param($Item)

  $creationTicks = Get-CreationTicks $Item.CreationDate
  $commandLine = [string]$Item.CommandLine
  if ($null -eq $creationTicks -or [string]::IsNullOrWhiteSpace($commandLine)) {
    throw "INCONCLUSIVE: incomplete process identity for PID $([int]$Item.ProcessId)."
  }
  $record = [pscustomobject]@{
    Pid = [int]$Item.ProcessId
    ParentPid = [int]$Item.ParentProcessId
    CommandLine = $commandLine
    SafeCommandLine = (Get-SafeCommandLine $commandLine)
    CreationDate = [string]$Item.CreationDate
    CreationTicks = $creationTicks
    Name = [string]$Item.Name
  }
  return $record
}

function Get-ProcessTreeRecords {
  param(
    [int]$RootProcessId,
    [DateTime]$RootStartedAt,
    [AllowEmptyCollection()][array]$KnownRecords = @()
  )

  $snapshot = @(Get-CimProcessSnapshot)
  $roots = @($snapshot | Where-Object { [int]$_.ProcessId -eq $RootProcessId })
  if ($roots.Count -ne 1) {
    throw "INCONCLUSIVE: root process PID $RootProcessId was not found exactly once."
  }
  $rootRecord = New-ProcessRecord $roots[0]
  if ($rootRecord.CommandLine -notmatch 'server[.]js') {
    throw "INCONCLUSIVE: root process PID $RootProcessId does not identify server.js."
  }
  $rootStartedTicks = $RootStartedAt.ToUniversalTime().Ticks
  if ([Math]::Abs($rootRecord.CreationTicks - $rootStartedTicks) -gt 300000000) {
    throw "INCONCLUSIVE: root process creation time does not match PID $RootProcessId."
  }

  $records = @($rootRecord)
  foreach ($known in $KnownRecords) {
    if ($null -eq $known -or $null -eq $known.Pid -or $null -eq $known.ParentPid -or
        $null -eq $known.CreationTicks -or [string]::IsNullOrWhiteSpace([string]$known.CommandLine)) {
      throw 'INCONCLUSIVE: incomplete known process identity.'
    }
    try {
      [void][long]$known.CreationTicks
    } catch {
      throw 'INCONCLUSIVE: incomplete known process identity.'
    }
    if ($known.ParentPid -eq $known.Pid) {
      throw "INCONCLUSIVE: process PID $($known.Pid) is its own parent."
    }
    $samePid = @($records | Where-Object { $_.Pid -eq $known.Pid })
    if ($samePid.Count -gt 0) {
      $sameIdentity = @($samePid | Where-Object {
        $_.CreationTicks -eq $known.CreationTicks -and
        $_.CommandLine -eq $known.CommandLine -and
        $_.ParentPid -eq $known.ParentPid
      })
      if ($samePid.Count -ne 1 -or $sameIdentity.Count -ne 1) {
        throw "INCONCLUSIVE: ambiguous process identity for PID $($known.Pid)."
      }
      continue
    }
    $records += $known
  }

  $knownRoots = @($KnownRecords | Where-Object { $_.Pid -eq $RootProcessId })
  if ($knownRoots.Count -gt 0) {
    $matchingRoots = @($knownRoots | Where-Object {
      $_.CreationTicks -eq $rootRecord.CreationTicks -and
      $_.CommandLine -eq $rootRecord.CommandLine -and
      $_.ParentPid -eq $rootRecord.ParentPid
    })
    if ($matchingRoots.Count -ne 1) {
      throw "INCONCLUSIVE: root process PID $RootProcessId identity changed."
    }
  }

  foreach ($known in $KnownRecords) {
    $current = @($snapshot | Where-Object { [int]$_.ProcessId -eq $known.Pid })
    if ($current.Count -gt 1) {
      throw "INCONCLUSIVE: multiple current processes found for PID $($known.Pid)."
    }
    if ($current.Count -eq 1) {
      $currentRecord = New-ProcessRecord $current[0]
      if ($currentRecord.CreationTicks -ne $known.CreationTicks -or
          $currentRecord.CommandLine -ne $known.CommandLine -or
          $currentRecord.ParentPid -ne $known.ParentPid) {
        throw "INCONCLUSIVE: known process PID $($known.Pid) identity mismatch."
      }
    }

    $parentRecords = @($records | Where-Object { $_.Pid -eq $known.ParentPid })
    if ($known.Pid -ne $RootProcessId -and $parentRecords.Count -eq 0) {
      throw "INCONCLUSIVE: parent identity not registered for PID $($known.Pid)."
    }
    if ($parentRecords.Count -gt 0) {
      if ($parentRecords.Count -ne 1) {
        throw "INCONCLUSIVE: ambiguous parent identity for PID $($known.Pid)."
      }
      $knownParent = $parentRecords[0]
      if ($known.CreationTicks -lt $knownParent.CreationTicks) {
        throw "INCONCLUSIVE: child PID $($known.Pid) was created before parent PID $($known.ParentPid)."
      }
      if ($known.CreationTicks -eq $knownParent.CreationTicks) {
        throw "INCONCLUSIVE: child PID $($known.Pid) and parent PID $($known.ParentPid) have identical CreationDate; temporal order cannot be established."
      }
      $childCurrent = @($snapshot | Where-Object { [int]$_.ProcessId -eq $known.Pid })
      $parentCurrent = @($snapshot | Where-Object { [int]$_.ProcessId -eq $known.ParentPid })
      if ($childCurrent.Count -gt 0 -and $parentCurrent.Count -eq 0) {
        throw "INCONCLUSIVE: parent PID $($known.ParentPid) terminated while child PID $($known.Pid) remains."
      }
    }
  }

  $ids = @($records | ForEach-Object { $_.Pid })
  $changed = $true
  while ($changed) {
    $changed = $false
    foreach ($item in $snapshot) {
      $processId = [int]$item.ProcessId
      $parentProcessId = [int]$item.ParentProcessId
      if ($ids -notcontains $parentProcessId) {
        continue
      }
      if ($processId -eq $parentProcessId) {
        throw "INCONCLUSIVE: process PID $processId is its own parent."
      }

      $candidate = New-ProcessRecord $item
      $existing = @($records | Where-Object { $_.Pid -eq $processId })
      $sameCreation = @($existing | Where-Object { $_.CreationTicks -eq $candidate.CreationTicks })
      if ($existing.Count -gt 0 -and $sameCreation.Count -eq 0) {
        throw "INCONCLUSIVE: PID $processId changed identity within the process tree."
      }

      $currentParents = @($snapshot | Where-Object { [int]$_.ProcessId -eq $parentProcessId })
      if ($currentParents.Count -ne 1) {
        throw "INCONCLUSIVE: parent PID $parentProcessId is missing or ambiguous."
      }
      $currentParent = New-ProcessRecord $currentParents[0]
      $registeredParents = @($records | Where-Object {
        $_.Pid -eq $parentProcessId -and $_.CreationTicks -eq $currentParent.CreationTicks
      })
      if ($registeredParents.Count -ne 1) {
        throw "INCONCLUSIVE: parent PID $parentProcessId CreationDate mismatch."
      }
      $registeredParent = $registeredParents[0]
      if ($registeredParent.CommandLine -ne $currentParent.CommandLine -or
          $registeredParent.ParentPid -ne $currentParent.ParentPid) {
        throw "INCONCLUSIVE: parent PID $parentProcessId identity mismatch."
      }
      if ($candidate.CreationTicks -lt $registeredParent.CreationTicks) {
        throw "INCONCLUSIVE: child PID $processId was created before parent PID $parentProcessId."
      }
      if ($candidate.CreationTicks -eq $registeredParent.CreationTicks) {
        throw "INCONCLUSIVE: child PID $processId and parent PID $parentProcessId have identical CreationDate; temporal order cannot be established."
      }

      if ($existing.Count -gt 0) {
        $same = @($existing | Where-Object {
          $_.CreationTicks -eq $candidate.CreationTicks -and
          $_.CommandLine -eq $candidate.CommandLine -and
          $_.ParentPid -eq $candidate.ParentPid
        })
        if ($same.Count -eq 1) {
          continue
        }
        throw "INCONCLUSIVE: PID $processId changed identity within the process tree."
      }

      $records += $candidate
      $ids += $processId
      $changed = $true
    }
  }

  $recordsByPid = @{}
  foreach ($record in $records) {
    $recordPid = [int]$record.Pid
    if ($recordsByPid.ContainsKey($recordPid)) {
      $previous = $recordsByPid[$recordPid]
      if ($previous.CreationTicks -ne $record.CreationTicks -or
          $previous.CommandLine -ne $record.CommandLine -or
          $previous.ParentPid -ne $record.ParentPid) {
        throw "INCONCLUSIVE: ambiguous process identity for PID $recordPid."
      }
      continue
    }
    $recordsByPid[$recordPid] = $record
  }

  foreach ($record in $recordsByPid.Values) {
    $chain = @{}
    $current = $record
    while ($true) {
      $currentPid = [int]$current.Pid
      if ($chain.ContainsKey($currentPid)) {
        throw "INCONCLUSIVE: cyclic process tree involving PID $currentPid."
      }
      $chain[$currentPid] = $true
      $parentPid = [int]$current.ParentPid
      if ($recordsByPid.ContainsKey($parentPid)) {
        $current = $recordsByPid[$parentPid]
        continue
      }
      if ($currentPid -ne $RootProcessId) {
        throw "INCONCLUSIVE: parent identity not registered for PID $currentPid."
      }
      break
    }
  }

  return $records
}

function Read-OutputTask {
  param($Task)

  if ($null -eq $Task) {
    return ''
  }
  try {
    if (-not $Task.Wait(2000)) {
      return 'OUTPUT_NOT_COMPLETE'
    }
    return ([string]$Task.Result)
  } catch {
    return "OUTPUT_READ_ERROR: $($_.Exception.Message)"
  }
}

function Start-LonewolfServer {
  param([int]$Port, [string]$DataDir)

  $startInfo = New-Object System.Diagnostics.ProcessStartInfo
  $startInfo.FileName = 'node'
  $startInfo.Arguments = 'server.js'
  $startInfo.WorkingDirectory = $RepoPath
  $startInfo.UseShellExecute = $false
  $startInfo.RedirectStandardInput = $true
  $startInfo.RedirectStandardOutput = $true
  $startInfo.RedirectStandardError = $true
  $startInfo.EnvironmentVariables['DATA_DIR'] = $DataDir
  $startInfo.EnvironmentVariables['HOST'] = '127.0.0.1'
  $startInfo.EnvironmentVariables['PORT'] = [string]$Port
  $startInfo.EnvironmentVariables['AGENT_STDIN'] = '1'

  return [System.Diagnostics.Process]::Start($startInfo)
}

function Write-ProcessVerification {
  param(
    [array]$Records,
    [string]$LogPath,
    [array]$BaselinePids,
    [array]$BaselineIdentities
  )

  $lines = @()
  $failed = $false
  $inconclusive = $false
  try {
    $snapshot = @(Get-CimProcessSnapshot)
  } catch {
    $lines += "RESULT=INCONCLUSIVE ERROR=$($_.Exception.Message)"
    $lines | Out-File -LiteralPath $LogPath -Encoding utf8
    $result = [pscustomobject]@{ Failed = $true; Inconclusive = $true }
    return $result
  }

  if ($Records.Count -eq 0) {
    $lines += 'RESULT=INCONCLUSIVE NO_PROCESS_RECORDS'
    $failed = $true
    $inconclusive = $true
  }

  foreach ($record in $Records) {
    $prefix = "PID=$($record.Pid) PARENT_PID=$($record.ParentPid) COMMAND=$($record.SafeCommandLine) CREATED=$($record.CreationDate)"
    $current = @($snapshot | Where-Object { [int]$_.ProcessId -eq $record.Pid })
    if ($current.Count -eq 0) {
      $lines += "$prefix RESULT=TERMINATED"
      continue
    }
    if ($current.Count -gt 1) {
      $lines += "$prefix RESULT=INCONCLUSIVE_MULTIPLE_PID_MATCHES"
      $failed = $true
      $inconclusive = $true
      continue
    }

    $now = $current[0]
    $currentTicks = Get-CreationTicks $now.CreationDate
    $currentCommand = [string]$now.CommandLine
    $safeCurrentCommand = Get-SafeCommandLine $currentCommand
    if ($null -eq $currentTicks -or [string]::IsNullOrWhiteSpace($currentCommand)) {
      $lines += "$prefix RESULT=INCONCLUSIVE_CURRENT_IDENTITY CURRENT_CREATED=$($now.CreationDate) CURRENT_COMMAND=$safeCurrentCommand"
      $failed = $true
      $inconclusive = $true
      continue
    }
    if ($currentTicks -ne $record.CreationTicks) {
      $testLike = $currentCommand -match 'server[.]js|wait_for_server[.]js'
      if ($testLike) {
        $lines += "$prefix RESULT=INCONCLUSIVE_PID_REUSE_TEST_LIKE CURRENT_CREATED=$($now.CreationDate) CURRENT_COMMAND=$safeCurrentCommand"
        $failed = $true
        $inconclusive = $true
      } else {
        $lines += "$prefix RESULT=PID_REUSED_FOREIGN CURRENT_CREATED=$($now.CreationDate) CURRENT_COMMAND=$safeCurrentCommand"
      }
      continue
    }
    if ($currentCommand -ne $record.CommandLine -or [int]$now.ParentProcessId -ne $record.ParentPid) {
      $lines += "$prefix RESULT=INCONCLUSIVE_IDENTITY_MISMATCH CURRENT_COMMAND=$safeCurrentCommand CURRENT_PARENT_PID=$($now.ParentProcessId)"
      $failed = $true
      $inconclusive = $true
    } else {
      $lines += "$prefix RESULT=RESIDUAL"
      $failed = $true
    }
  }

  foreach ($item in $snapshot) {
    $commandLine = [string]$item.CommandLine
    if ($commandLine -notmatch 'server[.]js|wait_for_server[.]js') {
      continue
    }
    $processId = [int]$item.ProcessId
    $creationTicks = Get-CreationTicks $item.CreationDate
    $safeCommandLine = Get-SafeCommandLine $commandLine
    $identity = "${processId}:$creationTicks"
    $recorded = @($Records | Where-Object { $_.Pid -eq $processId -and $_.CreationTicks -eq $creationTicks })
    if ($recorded.Count -gt 0) {
      continue
    }
    if ($null -eq $creationTicks -or [string]::IsNullOrWhiteSpace($commandLine)) {
      $lines += "PID=$processId PARENT_PID=$($item.ParentProcessId) COMMAND=$safeCommandLine CREATED=$($item.CreationDate) RESULT=INCONCLUSIVE_CURRENT_IDENTITY"
      $failed = $true
      $inconclusive = $true
      continue
    }
    if ($baselineIdentities -contains $identity) {
      $lines += "PID=$processId PARENT_PID=$($item.ParentProcessId) COMMAND=$safeCommandLine CREATED=$($item.CreationDate) RESULT=PREEXISTING_NOT_TEST_CREATED"
      continue
    }
    if ($baselinePids -contains $processId) {
      $lines += "PID=$processId PARENT_PID=$($item.ParentProcessId) COMMAND=$safeCommandLine CREATED=$($item.CreationDate) RESULT=INCONCLUSIVE_PID_REUSE_TEST_LIKE"
      $failed = $true
      $inconclusive = $true
    } else {
      $lines += "PID=$processId PARENT_PID=$($item.ParentProcessId) COMMAND=$safeCommandLine CREATED=$($item.CreationDate) RESULT=INCONCLUSIVE_UNTRACKED_TEST_PROCESS"
      $failed = $true
      $inconclusive = $true
    }
  }

  $lines | Out-File -LiteralPath $LogPath -Encoding utf8
  $result = [pscustomobject]@{ Failed = $failed; Inconclusive = $inconclusive }
  return $result
}

$detectedNodeMajor = Get-NodeMajor
if ((@('20', '22') -notcontains $detectedNodeMajor)) {
  throw "Unsupported Node.js major version: $detectedNodeMajor. Use Node 20 or 22."
}
if ($NodeMajor -and $NodeMajor -ne $detectedNodeMajor) {
  throw "Requested Node $NodeMajor but the active Node.js major is $detectedNodeMajor."
}
$NodeMajor = $detectedNodeMajor
$nodeVersion = & node --version

$logRoot = Join-Path $env:TEMP ("lonewolf-windows-logs-" + [guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $logRoot -Force | Out-Null
Write-Output "NODE_VERSION=$nodeVersion NODE_MAJOR=$NodeMajor LOG_DIR=$logRoot"

for ($iteration = 1; $iteration -le $Iterations; $iteration++) {
  $port = Get-FreePort
  $dataDir = Join-Path $env:TEMP ("lonewolf-windows-data-" + [guid]::NewGuid().ToString())
  New-Item -ItemType Directory -Path $dataDir -Force | Out-Null

  $process = $null
  $stdoutTask = $null
  $stderrTask = $null
  $helperExitCode = $null
  $serverExitCode = $null
  $forcedCleanup = $false
  $iterationError = $null
  $iterationProcessRecords = @()
  $baselinePids = @()
  $baselineIdentities = @()
  $shutdownDeadline = [DateTime]::MaxValue
  $helperStdoutPath = Join-Path $logRoot "iteration-$iteration-helper-stdout.log"
  $helperStderrPath = Join-Path $logRoot "iteration-$iteration-helper-stderr.log"
  $serverStdoutPath = Join-Path $logRoot "iteration-$iteration-server-stdout.log"
  $serverStderrPath = Join-Path $logRoot "iteration-$iteration-server-stderr.log"
  $processVerificationPath = Join-Path $logRoot "iteration-$iteration-process-verification.log"

  try {
    $baselineSnapshot = @(Get-CimProcessSnapshot)
    $baselinePids = @($baselineSnapshot | ForEach-Object { [int]$_.ProcessId })
    foreach ($item in $baselineSnapshot) {
      $creationTicks = Get-CreationTicks $item.CreationDate
      if ($null -ne $creationTicks) {
        $baselineIdentities += "$([int]$item.ProcessId):$creationTicks"
      }
    }

    $process = Start-LonewolfServer -Port $port -DataDir $dataDir
    if ($null -eq $process) {
      throw 'Unable to start the test server process.'
    }

    $rootStartedAt = $process.StartTime
    $treeRecords = @(Get-ProcessTreeRecords -RootProcessId $process.Id -RootStartedAt $rootStartedAt -KnownRecords $iterationProcessRecords)
    $iterationProcessRecords = @($iterationProcessRecords + $treeRecords | Sort-Object -Property @('Pid', 'CreationTicks') -Unique)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()

    & node tests/wait_for_server.js "http://127.0.0.1:$port/api/status" 30000 > $helperStdoutPath 2> $helperStderrPath
    $helperExitCode = $LASTEXITCODE
    if ($helperExitCode -ne 0) {
      throw "wait_for_server exit code $helperExitCode"
    }

    $status = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/status" -TimeoutSec 5
    if ($status.status -ne 'online') {
      throw "Unexpected status: $($status.status)"
    }
    if ($process.HasExited) {
      throw 'Server exited before the graceful shutdown request.'
    }

    $rootStartedAt = $process.StartTime
    $treeRecords = @(Get-ProcessTreeRecords -RootProcessId $process.Id -RootStartedAt $rootStartedAt -KnownRecords $iterationProcessRecords)
    $iterationProcessRecords = @($iterationProcessRecords + $treeRecords | Sort-Object -Property @('Pid', 'CreationTicks') -Unique)

    if ($shutdownDeadline -eq [DateTime]::MaxValue) {
      $shutdownDeadline = [DateTime]::UtcNow.AddSeconds(30)
    }
    $process.StandardInput.WriteLine('LONEWOLF_SHUTDOWN')
    $process.StandardInput.Flush()
    if (-not $process.WaitForExit(30000)) {
      throw 'Server did not exit within 30 seconds.'
    }
    $serverExitCode = $process.ExitCode
    if ($serverExitCode -ne 0) {
      throw "Server exit code $serverExitCode"
    }
  } catch {
    $iterationError = $_.Exception.Message
  } finally {
    if ($null -ne $process) {
      if (-not $process.HasExited) {
        try {
          $rootStartedAt = $process.StartTime
          $treeRecords = @(Get-ProcessTreeRecords -RootProcessId $process.Id -RootStartedAt $rootStartedAt -KnownRecords $iterationProcessRecords)
          $iterationProcessRecords = @($iterationProcessRecords + $treeRecords | Sort-Object -Property @('Pid', 'CreationTicks') -Unique)
        } catch {
          if ($null -eq $iterationError) {
            $iterationError = "INCONCLUSIVE: unable to refresh process tree: $($_.Exception.Message)"
          }
        }

        if ($shutdownDeadline -eq [DateTime]::MaxValue) {
          $shutdownDeadline = [DateTime]::UtcNow.AddSeconds(30)
        }
        try {
          $process.StandardInput.WriteLine('LONEWOLF_SHUTDOWN')
          $process.StandardInput.Flush()
        } catch {
          if ($null -eq $iterationError) {
            $iterationError = "INCONCLUSIVE: unable to request shutdown: $($_.Exception.Message)"
          }
        }
        $remainingMs = [int][Math]::Max(0, ($shutdownDeadline - [DateTime]::UtcNow).TotalMilliseconds)
        if ($remainingMs -le 0 -or (-not $process.WaitForExit($remainingMs))) {
          $forcedCleanup = $true
          try {
            $process.Kill()
          } catch {
            if ($null -eq $iterationError) {
              $iterationError = "INCONCLUSIVE: forced cleanup failed: $($_.Exception.Message)"
            }
          }
          $process.WaitForExit(5000) | Out-Null
        }
      }
      if ($process.HasExited) {
        $serverExitCode = $process.ExitCode
      }
    }

    $stdoutText = Read-OutputTask $stdoutTask
    $stderrText = Read-OutputTask $stderrTask
    $stdoutText | Out-File -LiteralPath $serverStdoutPath -Encoding utf8
    $stderrText | Out-File -LiteralPath $serverStderrPath -Encoding utf8

    if ($stdoutText -eq 'OUTPUT_NOT_COMPLETE' -or $stderrText -eq 'OUTPUT_NOT_COMPLETE') {
      if ($null -eq $iterationError) {
        $iterationError = 'Server output tasks did not complete.'
      }
    }
    if ($stdoutText.StartsWith('OUTPUT_READ_ERROR:') -or $stderrText.StartsWith('OUTPUT_READ_ERROR:')) {
      if ($null -eq $iterationError) {
        $iterationError = 'Unable to read server output.'
      }
    }

    $helperOutput = ''
    if (Test-Path -LiteralPath $helperStdoutPath) {
      $helperOutput += Get-Content -LiteralPath $helperStdoutPath -Raw
    }
    if (Test-Path -LiteralPath $helperStderrPath) {
      $helperOutput += Get-Content -LiteralPath $helperStderrPath -Raw
    }
    if (($stdoutText + $stderrText + $helperOutput) -match 'UV_HANDLE_CLOSING') {
      if ($null -eq $iterationError) {
        $iterationError = 'UV_HANDLE_CLOSING found in test output.'
      }
    }

    try {
      $verification = Write-ProcessVerification -Records $iterationProcessRecords -LogPath $processVerificationPath -BaselinePids $baselinePids -BaselineIdentities $baselineIdentities
      if ($verification.Failed) {
        $kind = 'RESIDUAL'
        if ($verification.Inconclusive) {
          $kind = 'INCONCLUSIVE'
        }
        $message = "$kind process verification failed; see $processVerificationPath"
        if ($null -eq $iterationError) {
          $iterationError = $message
        } else {
          $iterationError += "; $message"
        }
      }
    } catch {
      if ($null -eq $iterationError) {
        $iterationError = "INCONCLUSIVE: process verification failed: $($_.Exception.Message)"
      }
    }

    if ($null -ne $process) {
      $process.Dispose()
    }
  }

  if ($forcedCleanup -and $null -eq $iterationError) {
    $iterationError = 'Forced cleanup was required; the iteration is not a successful graceful shutdown.'
  }
  if ($null -ne $serverExitCode -and $serverExitCode -ne 0 -and $null -eq $iterationError) {
    $iterationError = "Server exit code $serverExitCode"
  }
  if ($null -ne $iterationError) {
    [Console]::Error.WriteLine("FAIL iteration ${iteration}: $iterationError")
    [Console]::Error.WriteLine("HELPER_EXIT=$helperExitCode SERVER_EXIT=$serverExitCode FORCED_CLEANUP=$forcedCleanup PROCESS_LOG=$processVerificationPath LOG_DIR=$logRoot")
    throw $iterationError
  }

  Write-Output "PASS iteration $iteration NODE=$NodeMajor PORT=$port HELPER_EXIT=$helperExitCode SERVER_EXIT=$serverExitCode PROCESS_LOG=$processVerificationPath DATA_DIR=$dataDir"
}

Write-Output "PASS: $Iterations Windows iterations completed NODE=$NodeMajor LOG_DIR=$logRoot"
exit 0
