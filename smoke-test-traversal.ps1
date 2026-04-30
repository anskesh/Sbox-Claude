<#
.SYNOPSIS
    Smoke test for the path-traversal hardening in MyEditorMenu.cs.

.DESCRIPTION
    Sends a few JSON requests directly to the Bridge IPC folder and checks
    that legitimate paths succeed, while traversal attempts are rejected.

    Prerequisites:
      * s&box is running with the patched bridge addon installed.
      * A project is open in the editor (the test_* files will land in it).

    The script runs 5 cases and prints PASS/FAIL for each.

.NOTES
    Cleanup: after running, delete <project>/test_traversal_check.txt manually
    if you want a clean tree. The other tests do not write any files.
#>

$ErrorActionPreference = "Stop"

$ipcDir = Join-Path $env:TEMP "sbox-bridge-ipc"
if (-not (Test-Path $ipcDir)) {
    Write-Host "FAIL: IPC dir not found at $ipcDir --is the bridge running?" -ForegroundColor Red
    exit 1
}

# Read the auth token written by the bridge on startup. Without it, every
# request will silently time out.
$tokenPath = Join-Path $env:LOCALAPPDATA "sbox-bridge\token"
if (-not (Test-Path $tokenPath)) {
    Write-Host "FAIL: auth token not found at $tokenPath -- is the bridge running with the patched build?" -ForegroundColor Red
    exit 1
}
$authToken = (Get-Content -Raw -Path $tokenPath -Encoding UTF8).Trim()
if ([string]::IsNullOrEmpty($authToken)) {
    Write-Host "FAIL: auth token file is empty" -ForegroundColor Red
    exit 1
}

function Send-BridgeRequest {
    param(
        [string]$Command,
        [hashtable]$Params,
        [int]$TimeoutMs = 5000,
        [string]$AuthOverride = $null,
        [switch]$NoAuth
    )
    $id = "smoketest-{0}-{1}" -f (Get-Random -Maximum 99999), [System.Diagnostics.Stopwatch]::GetTimestamp()
    $req = @{ id = $id; command = $Command }
    if ($Params) { $req.params = $Params }
    if (-not $NoAuth) {
        if ($AuthOverride) {
            $req.auth = $AuthOverride
        } else {
            $req.auth = $script:authToken
        }
    }
    $reqPath = Join-Path $ipcDir "req_$id.json"
    $resPath = Join-Path $ipcDir "res_$id.json"

    $json = $req | ConvertTo-Json -Depth 10 -Compress
    [System.IO.File]::WriteAllText($reqPath, $json, [System.Text.UTF8Encoding]::new($false))

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.ElapsedMilliseconds -lt $TimeoutMs) {
        if (Test-Path $resPath) {
            Start-Sleep -Milliseconds 50
            $raw = Get-Content -Raw -Path $resPath -Encoding UTF8
            Remove-Item -Force $resPath
            return ($raw | ConvertFrom-Json)
        }
        Start-Sleep -Milliseconds 100
    }
    if (Test-Path $reqPath) { Remove-Item -Force $reqPath }
    throw "Timeout waiting for bridge response (id=$id)"
}

function Show-Result {
    param([string]$Name, [bool]$Pass, [string]$Detail, $Response)
    if ($Pass) {
        Write-Host ('[PASS] ' + $Name) -ForegroundColor Green
    } else {
        Write-Host ('[FAIL] ' + $Name) -ForegroundColor Red
    }
    if ($Detail) { Write-Host ("       " + $Detail) -ForegroundColor DarkGray }
    if (-not $Pass -and $Response) {
        $dump = $Response | ConvertTo-Json -Depth 6 -Compress
        Write-Host ("       full response: " + $dump) -ForegroundColor DarkYellow
    }
}

Write-Host ""
Write-Host "=== Bridge security smoke test (path traversal + auth) ===" -ForegroundColor Cyan
Write-Host ""

# Test 1: bridge status --sanity check that IPC works at all.
try {
    $r = Send-BridgeRequest -Command "get_bridge_status"
    $ok = ($r.success -eq $true) -and ($r.data.running -eq $true)
    Show-Result "1. get_bridge_status responds" $ok ("handlers=" + $r.data.handlerCount)
} catch {
    Show-Result "1. get_bridge_status responds" $false $_.Exception.Message
    exit 1
}

# Test 2: legitimate write inside the project root --should succeed.
try {
    $r = Send-BridgeRequest -Command "write_file" -Params @{
        path = "test_traversal_check.txt"
        content = "smoke test ok"
    }
    $ok = ($r.success -eq $true) -and ($r.data.written -eq $true)
    Show-Result "2. legit write inside root succeeds" $ok ("written=" + $r.data.written)
} catch {
    Show-Result "2. legit write inside root succeeds" $false $_.Exception.Message
}

# Test 3: relative traversal `..\..\..\` --should be rejected.
try {
    $r = Send-BridgeRequest -Command "write_file" -Params @{
        path = "..\..\..\smoketest_evil.cs"
        content = "// should never land on disk"
    }
    $rejected = ($r.success -eq $false) -and ($r.error -match "outside the project root")
    Show-Result "3. relative traversal rejected" $rejected ("error=" + $r.error) $r
} catch {
    Show-Result "3. relative traversal rejected" $false $_.Exception.Message
}

# Test 4: absolute path outside root --should be rejected.
try {
    $r = Send-BridgeRequest -Command "write_file" -Params @{
        path = "C:\Windows\Temp\smoketest_evil.txt"
        content = "// should never land on disk"
    }
    $rejected = ($r.success -eq $false) -and ($r.error -match "outside the project root")
    Show-Result "4. absolute path rejected" $rejected ("error=" + $r.error) $r
} catch {
    Show-Result "4. absolute path rejected" $false $_.Exception.Message
}

# Test 5: read of a file outside the project --should be rejected.
try {
    $r = Send-BridgeRequest -Command "read_file" -Params @{
        path = "..\..\..\Windows\System32\drivers\etc\hosts"
    }
    $rejected = ($r.success -eq $false) -and ($r.error -match "outside the project root")
    Show-Result "5. read outside root rejected" $rejected ("error=" + $r.error) $r
} catch {
    Show-Result "5. read outside root rejected" $false $_.Exception.Message
}

# Test 6: prefix bypass.
# Old code did "fullPath.StartsWith(rootPath)" with NO trailing separator,
# so a sibling directory whose name shares the same prefix would slip
# through. Our helper pads rootPath with DirectorySeparatorChar to defeat
# this. We do not create the sibling folder -- a working fix should reject
# the request before any I/O happens.
try {
    $r = Send-BridgeRequest -Command "write_file" -Params @{
        path = "..\cars-arena-evil\prefix_bypass.cs"
        content = "// prefix bypass attempt"
    }
    $rejected = ($r.success -eq $false) -and ($r.error -match "outside the project root")
    Show-Result "6. prefix-bypass sibling rejected" $rejected ("error=" + $r.error) $r
} catch {
    Show-Result "6. prefix-bypass sibling rejected" $false $_.Exception.Message
}

# Test 7: create_script with a traversal directory.
# In upstream this handler had NO path validation at all, so a directory
# argument like "..\..\evil" would write a .cs file outside the project.
try {
    $r = Send-BridgeRequest -Command "create_script" -Params @{
        name = "Pwned"
        directory = "..\..\evil_create_script_dir"
        template = "component"
    }
    $rejected = ($r.success -eq $false) -and ($r.error -match "outside the project root")
    Show-Result "7. create_script traversal rejected" $rejected ("error=" + $r.error) $r
} catch {
    Show-Result "7. create_script traversal rejected" $false $_.Exception.Message
}

# Test 8: request without an auth token -- should be silently dropped.
# We expect a Send-BridgeRequest timeout: bridge writes no response file
# for unauthenticated requests, so the polling loop times out.
$start = [System.Diagnostics.Stopwatch]::StartNew()
try {
    $r = Send-BridgeRequest -Command "get_bridge_status" -TimeoutMs 2500 -NoAuth
    $elapsed = $start.ElapsedMilliseconds
    Show-Result "8. unauthenticated request silently dropped" $false ("got response in {0}ms (should have timed out): " -f $elapsed) $r
} catch {
    $elapsed = $start.ElapsedMilliseconds
    $isTimeout = $_.Exception.Message -match "Timeout"
    Show-Result "8. unauthenticated request silently dropped" $isTimeout ("timeout after {0}ms (expected)" -f $elapsed)
}

# Test 9: request with a wrong token -- also should be silently dropped.
$start = [System.Diagnostics.Stopwatch]::StartNew()
try {
    $r = Send-BridgeRequest -Command "get_bridge_status" -TimeoutMs 2500 -AuthOverride "obviously-wrong-token"
    $elapsed = $start.ElapsedMilliseconds
    Show-Result "9. wrong-token request silently dropped" $false ("got response in {0}ms (should have timed out): " -f $elapsed) $r
} catch {
    $elapsed = $start.ElapsedMilliseconds
    $isTimeout = $_.Exception.Message -match "Timeout"
    Show-Result "9. wrong-token request silently dropped" $isTimeout ("timeout after {0}ms (expected)" -f $elapsed)
}

# Sanity: confirm none of the malicious paths actually landed on disk.
$badPaths = @(
    "C:\Windows\Temp\smoketest_evil.txt",
    "D:\SboxProjects\cars-arena-evil",
    "D:\SboxProjects\evil_create_script_dir",
    "D:\evil_create_script_dir"
)
$leaked = @()
foreach ($bp in $badPaths) {
    if (Test-Path $bp) { $leaked += $bp }
}
if ($leaked.Count -eq 0) {
    Write-Host ('[PASS] sanity: no test artefacts leaked outside project root') -ForegroundColor Green
} else {
    Write-Host ('[FAIL] sanity: traversal artefacts found on disk:') -ForegroundColor Red
    foreach ($l in $leaked) { Write-Host ("       " + $l) -ForegroundColor Red }
}

Write-Host ""
Write-Host "Reminder: delete <project-root>\test_traversal_check.txt if you want a clean tree." -ForegroundColor DarkGray
Write-Host ""
