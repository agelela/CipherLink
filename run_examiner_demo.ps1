param(
    [switch]$Reset,
    [string[]]$AddIdentities = @(),
    [string[]]$RemoveIdentities = @()
)

$ErrorActionPreference = 'Stop'
$projectRoot = $PSScriptRoot
$dataDirectory = Join-Path $projectRoot 'data'
$dataMarker = Join-Path $dataDirectory '.cipherlink-data'
$uvCommand = Get-Command uv -ErrorAction SilentlyContinue

if (-not $uvCommand) {
    throw 'uv was not found. Install uv, reopen PowerShell, and run this script again.'
}

$requestedNames = @($AddIdentities) + @($RemoveIdentities)
$invalidNames = @($requestedNames | Where-Object {
    $_ -notmatch '^[a-z0-9][a-z0-9_-]{0,31}$' -or $_ -eq 'ca'
})
if ($invalidNames.Count -gt 0) {
    throw "Invalid identity name(s): $($invalidNames -join ', '). Use lowercase letters, digits, '-' or '_'; 'ca' is reserved."
}

Push-Location -LiteralPath $projectRoot
$services = [System.Collections.Generic.List[object]]::new()

function Invoke-Uv {
    param([string[]]$Arguments)

    & $uvCommand.Source @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "uv $($Arguments -join ' ') failed with exit code $LASTEXITCODE."
    }
}

function Get-TrackedProcessTree {
    param([int[]]$RootProcessIds)

    try {
        $snapshot = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    }
    catch {
        Write-Warning "Could not inspect service child processes before shutdown: $($_.Exception.Message)"
        return [pscustomobject]@{ Available = $false; Processes = @() }
    }

    $byId = @{}
    $childrenByParent = @{}
    foreach ($entry in $snapshot) {
        $processId = [int]$entry.ProcessId
        $byId[$processId] = $entry
        $parentId = [int]$entry.ParentProcessId
        if (-not $childrenByParent.ContainsKey($parentId)) {
            $childrenByParent[$parentId] = [System.Collections.Generic.List[int]]::new()
        }
        $childrenByParent[$parentId].Add($processId)
    }

    $found = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $pending = [System.Collections.Generic.Queue[int]]::new()
    foreach ($rootId in $RootProcessIds) { $pending.Enqueue($rootId) }

    while ($pending.Count -gt 0) {
        $processId = $pending.Dequeue()
        if ($seen.ContainsKey($processId)) { continue }
        $seen[$processId] = $true

        if ($byId.ContainsKey($processId)) {
            $entry = $byId[$processId]
            $creationKey = $null
            if ($entry.CreationDate) {
                $creationKey = $entry.CreationDate.ToUniversalTime().Ticks
            }
            $found.Add([pscustomobject]@{
                ProcessId = $processId
                Name = [string]$entry.Name
                CreationKey = $creationKey
            })
        }

        if ($childrenByParent.ContainsKey($processId)) {
            foreach ($childId in $childrenByParent[$processId]) { $pending.Enqueue($childId) }
        }
    }

    return [pscustomobject]@{ Available = $true; Processes = $found.ToArray() }
}

function Get-CurrentProcessById {
    param([int]$ProcessId)

    try {
        $current = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $ProcessId" -ErrorAction Stop
        return $current
    }
    catch {
        return $null
    }
}

function Test-SameTrackedProcess {
    param([object]$TrackedProcess)

    if ($null -eq $TrackedProcess.CreationKey) { return $false }
    $current = Get-CurrentProcessById -ProcessId $TrackedProcess.ProcessId
    if ($null -eq $current -or -not $current.CreationDate) { return $false }
    return $current.CreationDate.ToUniversalTime().Ticks -eq $TrackedProcess.CreationKey
}

function Start-ServiceProcess {
    param(
        [string]$Name,
        [string[]]$Arguments,
        [string]$HealthUrl,
        [string]$LogDirectory
    )

    $stdoutPath = Join-Path $LogDirectory "$Name.stdout.log"
    $stderrPath = Join-Path $LogDirectory "$Name.stderr.log"
    $process = Start-Process `
        -FilePath $uvCommand.Source `
        -ArgumentList $Arguments `
        -WorkingDirectory $projectRoot `
        -WindowStyle Hidden `
        -RedirectStandardOutput $stdoutPath `
        -RedirectStandardError $stderrPath `
        -PassThru

    $service = [pscustomobject]@{
        Name = $Name
        Process = $process
        Stdout = $stdoutPath
        Stderr = $stderrPath
    }
    $services.Add($service)

    $deadline = (Get-Date).AddSeconds(45)
    while ((Get-Date) -lt $deadline) {
        $process.Refresh()
        if ($process.HasExited) {
            throw "$Name stopped during startup. Check $stderrPath and $stdoutPath."
        }

        try {
            $null = Invoke-WebRequest -Uri $HealthUrl -TimeoutSec 2 -UseBasicParsing
            Write-Host "$Name is ready: $HealthUrl"
            return
        }
        catch {
            Start-Sleep -Seconds 1
        }
    }

    throw "$Name did not become ready within 45 seconds. Check $stderrPath and $stdoutPath."
}

try {
    Write-Host 'Installing or checking locked project dependencies...'
    Invoke-Uv -Arguments @('sync')

    if ($Reset) {
        Write-Host 'Resetting the generated demo data...'
        Invoke-Uv -Arguments @('run', 'cipherlink', 'setup', '--force')
    }
    elseif (-not (Test-Path -LiteralPath $dataMarker)) {
        $existingData = $false
        if (Test-Path -LiteralPath $dataDirectory -PathType Container) {
            $existingData = [bool](Get-ChildItem -LiteralPath $dataDirectory -Force | Select-Object -First 1)
        }
        if ($existingData) {
            throw "'$dataDirectory' exists but is not marked as CipherLink data. Move it aside or inspect it before setup. Use -Reset only for data created by this project."
        }

        Write-Host 'Creating the CA and Ahmad/Martin identities...'
        Invoke-Uv -Arguments @('run', 'cipherlink', 'setup')
    }

    $caKeyPath = Join-Path $dataDirectory 'ca\ca.key'
    $registryPath = Join-Path $dataDirectory 'ca\registry.json'
    if (-not (Test-Path -LiteralPath $caKeyPath) -or -not (Test-Path -LiteralPath $registryPath)) {
        throw "Demo setup is incomplete. If this is disposable demo data, rerun with -Reset."
    }
    $registry = Get-Content -LiteralPath $registryPath -Raw | ConvertFrom-Json
    $currentNames = @($registry.PSObject.Properties | ForEach-Object { $_.Name })
    $duplicateAdds = @($AddIdentities | Group-Object | Where-Object { $_.Count -gt 1 })
    $duplicateRemoves = @($RemoveIdentities | Group-Object | Where-Object { $_.Count -gt 1 })
    if ($duplicateAdds.Count -gt 0 -or $duplicateRemoves.Count -gt 0) {
        throw 'Do not list an identity more than once.'
    }
    $overlap = @($AddIdentities | Where-Object { $RemoveIdentities -contains $_ })
    if ($overlap.Count -gt 0) {
        throw "Cannot add and remove the same identity in one run: $($overlap -join ', ')."
    }
    $alreadyExists = @($AddIdentities | Where-Object { $currentNames -contains $_ })
    if ($alreadyExists.Count -gt 0) {
        throw "Already registered: $($alreadyExists -join ', ')."
    }
    $notFound = @($RemoveIdentities | Where-Object { $currentNames -notcontains $_ })
    if ($notFound.Count -gt 0) {
        throw "Cannot remove unregistered identity(ies): $($notFound -join ', ')."
    }
    $finalNames = @($currentNames | Where-Object { $RemoveIdentities -notcontains $_ }) + @($AddIdentities)
    if ($finalNames.Count -eq 0) {
        throw 'Keep at least one identity registered to run the demo.'
    }

    foreach ($name in $RemoveIdentities) {
        Write-Host "Removing identity '$name' and its local key material..."
        Invoke-Uv -Arguments @('run', 'cipherlink', 'identity', 'remove', $name)
    }
    foreach ($name in $AddIdentities) {
        Write-Host "Adding identity '$name'..."
        Invoke-Uv -Arguments @('run', 'cipherlink', 'identity', 'add', $name)
    }

    $caConfig = Get-Content -LiteralPath (Join-Path $dataDirectory 'ca\config.json') -Raw | ConvertFrom-Json
    $caPageUrl = "http://127.0.0.1:$([int]$caConfig.port)"
    $logDirectory = Join-Path $dataDirectory (Join-Path '.examiner-logs' (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-Item -ItemType Directory -Path $logDirectory -Force | Out-Null

    Write-Host 'Starting the Certificate Authority and all messaging instances...'
    Start-ServiceProcess `
        -Name 'ca' `
        -Arguments @('run', 'cipherlink', 'ca') `
        -HealthUrl "$caPageUrl/health" `
        -LogDirectory $logDirectory

    $instances = foreach ($name in $finalNames) {
        $instanceConfigPath = Join-Path (Join-Path $dataDirectory $name) 'config.json'
        if (-not (Test-Path -LiteralPath $instanceConfigPath)) {
            throw "Configuration for identity '$name' is missing. Check $instanceConfigPath."
        }
        $instanceConfig = Get-Content -LiteralPath $instanceConfigPath -Raw | ConvertFrom-Json
        if ($instanceConfig.identity -ne $name) {
            throw "Configuration identity mismatch in $instanceConfigPath."
        }
        [pscustomobject]@{ Name = $name; Port = [int]$instanceConfig.port }
    }
    $instances = @($instances | Sort-Object Port)

    foreach ($instance in $instances) {
        Start-ServiceProcess `
            -Name $instance.Name `
            -Arguments @('run', 'cipherlink', 'instance', $instance.Name) `
            -HealthUrl "http://127.0.0.1:$($instance.Port)/health" `
            -LogDirectory $logDirectory
    }

    Write-Host ''
    Write-Host 'The CipherLink demo is ready:'
    Write-Host "  CA status:  $caPageUrl"
    Write-Host "  Service logs: $logDirectory"

    Start-Process $caPageUrl
    foreach ($instance in $instances) {
        $instanceUrl = "http://127.0.0.1:$($instance.Port)"
        Write-Host "  $($instance.Name): $instanceUrl"
        Start-Process $instanceUrl
    }

    [void](Read-Host 'Demo is running. Press Enter here to stop all services')
}
finally {
    try {
        $rootIds = @($services | ForEach-Object { [int]$_.Process.Id })
        $processTree = Get-TrackedProcessTree -RootProcessIds $rootIds
        $trackedProcesses = @($processTree.Processes)

        $stopOrder = @($services.ToArray())
        [array]::Reverse($stopOrder)
        foreach ($service in $stopOrder) {
            try {
                $service.Process.Refresh()
                if (-not $service.Process.HasExited) {
                    & "$env:SystemRoot\System32\taskkill.exe" /PID $service.Process.Id /T /F 2>$null | Out-Null
                }
                $null = $service.Process.WaitForExit(5000)
            }
            catch {
                Write-Warning "Could not stop the $($service.Name) launcher process: $($_.Exception.Message)"
            }
        }

        foreach ($trackedProcess in $trackedProcesses) {
            if (Test-SameTrackedProcess -TrackedProcess $trackedProcess) {
                try {
                    Stop-Process -Id $trackedProcess.ProcessId -Force -ErrorAction Stop
                }
                catch {
                    Write-Warning "Could not stop tracked process $($trackedProcess.Name) (PID $($trackedProcess.ProcessId)): $($_.Exception.Message)"
                }
            }
        }

        $shutdownDeadline = (Get-Date).AddSeconds(5)
        do {
            $remaining = @($trackedProcesses | Where-Object { Test-SameTrackedProcess -TrackedProcess $_ })
            if ($remaining.Count -eq 0) { break }
            Start-Sleep -Milliseconds 200
        } while ((Get-Date) -lt $shutdownDeadline)

        $remainingRoots = [System.Collections.Generic.List[object]]::new()
        foreach ($service in $services) {
            $service.Process.Refresh()
            if (-not $service.Process.HasExited) {
                $remainingRoots.Add([pscustomobject]@{ Name = $service.Name; ProcessId = $service.Process.Id })
            }
        }
        if (-not $processTree.Available) {
            if ($remainingRoots.Count -eq 0) {
                Write-Warning 'The launcher processes exited, but Windows did not allow a check for any detached child processes.'
            }
            else {
                $remainingDescription = @($remainingRoots | ForEach-Object { "$($_.Name) (PID $($_.ProcessId))" }) -join ', '
                Write-Warning "Some CipherLink service processes are still running: $remainingDescription"
            }
        }
        elseif ($remaining.Count -eq 0 -and $remainingRoots.Count -eq 0) {
            if ($services.Count -gt 0) {
                Write-Host 'Stopped all CipherLink service processes started by this script.'
            }
        }
        else {
            $stillRunning = @($remaining) + @($remainingRoots)
            $remainingDescription = @($stillRunning | ForEach-Object { "$($_.Name) (PID $($_.ProcessId))" } | Select-Object -Unique) -join ', '
            Write-Warning "Some CipherLink service processes are still running: $remainingDescription"
        }
    }
    finally {
        Pop-Location
    }
}
