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

function Get-ProcessTreeIds {
  param([int]$RootProcessId)

  $snapshot = @(Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId)
  $ids = @($RootProcessId)
  $changed = $true
  while ($changed) {
    $changed = $false
    foreach ($item in $snapshot) {
      $processId = [int]$item.ProcessId
      $parentProcessId = [int]$item.ParentProcessId
      if ($ids -contains $parentProcessId -and $ids -notcontains $processId) {
        $ids += $processId
        $changed = $true
      }
    }
  }
  return $ids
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

$allObservedIds = @()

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
  $helperStdoutPath = Join-Path $logRoot "iteration-$iteration-helper-stdout.log"
  $helperStderrPath = Join-Path $logRoot "iteration-$iteration-helper-stderr.log"
  $serverStdoutPath = Join-Path $logRoot "iteration-$iteration-server-stdout.log"
  $serverStderrPath = Join-Path $logRoot "iteration-$iteration-server-stderr.log"

  try {
    $process = Start-LonewolfServer -Port $port -DataDir $dataDir
    if ($null -eq $process) {
      throw 'Unable to start the test server process.'
    }

    $treeIds = @(Get-ProcessTreeIds -RootProcessId $process.Id)
    $allObservedIds = @($allObservedIds + $treeIds | Sort-Object -Unique)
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

    $treeIds = @(Get-ProcessTreeIds -RootProcessId $process.Id)
    $allObservedIds = @($allObservedIds + $treeIds | Sort-Object -Unique)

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
      try {
        $treeIds = @(Get-ProcessTreeIds -RootProcessId $process.Id)
        $allObservedIds = @($allObservedIds + $treeIds | Sort-Object -Unique)
      } catch {
        if ($null -eq $iterationError) {
          $iterationError = "Unable to inspect the process tree: $($_.Exception.Message)"
        }
      }

      if (-not $process.HasExited) {
        try {
          $process.StandardInput.WriteLine('LONEWOLF_SHUTDOWN')
          $process.StandardInput.Flush()
        } catch {
        }
        if (-not $process.WaitForExit(30000)) {
          $forcedCleanup = $true
          $process.Kill()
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

    $residual = @()
    foreach ($id in $allObservedIds) {
      $existing = Get-Process -Id $id -ErrorAction SilentlyContinue
      if ($null -ne $existing) {
        $residual += $existing
      }
    }
    if ($residual.Count -gt 0) {
      $details = ($residual | ForEach-Object { "PID=$($_.Id) NAME=$($_.ProcessName)" }) -join '; '
      if ($null -eq $iterationError) {
        $iterationError = "Residual test processes: $details"
      } else {
        $iterationError += "; residual test processes: $details"
      }
    }
    if ($null -ne $process) {
      $process.Dispose()
    }
  }

  if ($forcedCleanup -and $null -eq $iterationError) {
    $iterationError = 'Forced cleanup was required; the iteration is not a successful graceful shutdown.'
  }
  if ($null -ne $iterationError) {
    [Console]::Error.WriteLine("FAIL iteration ${iteration}: $iterationError")
    [Console]::Error.WriteLine("HELPER_EXIT=$helperExitCode SERVER_EXIT=$serverExitCode FORCED_CLEANUP=$forcedCleanup LOG_DIR=$logRoot")
    throw $iterationError
  }

  Write-Output "PASS iteration $iteration NODE=$NodeMajor PORT=$port HELPER_EXIT=$helperExitCode SERVER_EXIT=$serverExitCode"
}

Write-Output "PASS: $Iterations Windows iterations completed NODE=$NodeMajor LOG_DIR=$logRoot"
exit 0
