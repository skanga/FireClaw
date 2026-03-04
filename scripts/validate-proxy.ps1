param(
    [string]$JarPath = "target/JProxy-0.0.1.jar",
    [string]$ProxyUrl = "http://127.0.0.1:8888",
    [string]$TargetUrl = "https://example.com",
    [string]$CaCertPath = "certs/jproxy-mitm.pem",
    [int]$StartupTimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Script:IsWin = ($env:OS -eq "Windows_NT")

function Get-StatusText {
    param([string]$Jar)
    return (& java -jar $Jar status 2>&1 | Out-String).Trim()
}

function Wait-ForState {
    param(
        [string]$Jar,
        [string]$Expected,
        [int]$TimeoutSeconds
    )
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $status = Get-StatusText -Jar $Jar
        if ($status -match "JProxy:\s+$Expected") {
            return
        }
        Start-Sleep -Milliseconds 500
    }
    throw "Timed out waiting for JProxy state '$Expected'."
}

function Invoke-CurlCode {
    param([string[]]$CurlArgs)
    $nullOut = if ($Script:IsWin) { "NUL" } else { "/dev/null" }
    $callArgs = @("-sS", "-o", $nullOut, "-w", "%{http_code}") + $CurlArgs
    $code = & curl.exe @callArgs
    if ($LASTEXITCODE -ne 0) {
        throw "curl failed with exit code $LASTEXITCODE"
    }
    return [int]$code
}

function Stop-Proxy {
    param([string]$Jar)
    try {
        & java -jar $Jar stop *> $null
    } catch {
        # best effort
    }
}

if (-not (Test-Path $JarPath)) {
    throw "Jar not found: $JarPath"
}

Stop-Proxy -Jar $JarPath

$noMitmProc = $null
$mitmProc = $null

try {
    Write-Host "[1/2] No-MITM tunnel validation..."
    $noMitmProc = Start-Process -FilePath "java" -ArgumentList @("-jar", $JarPath, "start", "--no-mitm") -PassThru
    Wait-ForState -Jar $JarPath -Expected "RUNNING" -TimeoutSeconds $StartupTimeoutSeconds

    $noMitmCode = Invoke-CurlCode -CurlArgs @("--proxy", $ProxyUrl, $TargetUrl)
    if ($noMitmCode -lt 200 -or $noMitmCode -ge 400) {
        throw "No-MITM check failed: HTTP $noMitmCode via proxy"
    }
    Write-Host "  OK: no-mitm HTTP $noMitmCode"

    Stop-Proxy -Jar $JarPath
    Wait-ForState -Jar $JarPath -Expected "STOPPED" -TimeoutSeconds 10
    if ($noMitmProc -and -not $noMitmProc.HasExited) {
        $noMitmProc.WaitForExit(5000) | Out-Null
    }

    Write-Host "[2/2] MITM validation with proxy CA..."
    $mitmProc = Start-Process -FilePath "java" -ArgumentList @("-jar", $JarPath, "start") -PassThru
    Wait-ForState -Jar $JarPath -Expected "RUNNING" -TimeoutSeconds $StartupTimeoutSeconds

    if (-not (Test-Path $CaCertPath)) {
        throw "CA cert not found: $CaCertPath"
    }

    $mitmArgs = @("--proxy", $ProxyUrl, "--cacert", $CaCertPath)
    if ($Script:IsWin) {
        $mitmArgs += "--ssl-no-revoke"
    }
    $mitmArgs += $TargetUrl

    $mitmCode = Invoke-CurlCode -CurlArgs $mitmArgs
    if ($mitmCode -lt 200 -or $mitmCode -ge 400) {
        throw "MITM check failed: HTTP $mitmCode via proxy"
    }
    Write-Host "  OK: mitm HTTP $mitmCode"

    Write-Host "Validation succeeded."
} finally {
    Stop-Proxy -Jar $JarPath

    foreach ($proc in @($noMitmProc, $mitmProc)) {
        if ($proc -and -not $proc.HasExited) {
            try {
                Stop-Process -Id $proc.Id -Force
            } catch {
                # best effort
            }
        }
    }
}
