<#
.SYNOPSIS
    Runs the build-and-test job of .github/workflows/ci.yml on this Windows machine.

.DESCRIPTION
    No CI service, no build minutes, no payment: restore, build (Release, x64) and the whole test
    suite run here. Needs the .NET 8 SDK and, for the WinUI 3 app, Visual Studio 2022 with the
    "Windows application development" workload (Windows App SDK). Test results are written as TRX
    files under each test project's TestResults folder.

.PARAMETER SkipYara
    Does not run scripts/build-yara-win64.ps1. Use it when the native YARA engine is already in
    src\Becetti.Security.App\Native\yara\win-x64, or when this machine cannot reach GitHub.

.PARAMETER SkipBuild
    Runs the tests against the last build (-SkipBuild implies --no-build).
#>
[CmdletBinding()]
param(
    [switch]$SkipYara,
    [switch]$SkipBuild
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

function Invoke-Step {
    param([string]$Name, [scriptblock]$Action)
    Write-Host ""
    Write-Host "==> $Name" -ForegroundColor Cyan
    & $Action
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: $Name (exit code $LASTEXITCODE)" -ForegroundColor Red
        exit $LASTEXITCODE
    }
}

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    Write-Host "The .NET 8 SDK is not on PATH: https://dotnet.microsoft.com/download/dotnet/8.0" -ForegroundColor Red
    exit 1
}
dotnet --version

if (-not $SkipYara) {
    Invoke-Step "Build and verify the YARA engine (Windows x64)" { ./scripts/build-yara-win64.ps1 }
}

if (-not $SkipBuild) {
    Invoke-Step "Restore" { dotnet restore Becetti.Security.sln }
    Invoke-Step "Build (Release, x64)" { dotnet build Becetti.Security.sln -c Release --no-restore -p:Platform=x64 }
}

$env:BECETTI_YARA_NATIVE_DIR = Join-Path $root "src\Becetti.Security.App\Native\yara\win-x64"
$env:BECETTI_YARA_RULES_DIR = Join-Path $root "src\Becetti.Security.App\Rules\yara"
Invoke-Step "Test" {
    dotnet test Becetti.Security.sln -c Release --no-build -p:Platform=x64 `
        --logger "console;verbosity=normal" `
        --logger "trx;LogFileName=becetti.trx"
}

# One line per failing test, from the TRX files.
$files = Get-ChildItem -Path tests -Recurse -Filter *.trx -ErrorAction SilentlyContinue
if (-not $files) {
    Write-Host "No TRX result files were produced." -ForegroundColor Yellow
    exit 0
}
$failed = @()
$total = 0
foreach ($file in $files) {
    [xml]$trx = Get-Content $file.FullName -Raw
    $ns = New-Object System.Xml.XmlNamespaceManager($trx.NameTable)
    $ns.AddNamespace('t', 'http://microsoft.com/schemas/VisualStudio/TeamTest/2010')
    $results = $trx.SelectNodes('//t:UnitTestResult', $ns)
    $total += $results.Count
    foreach ($result in $results) {
        if ($result.outcome -ne 'Failed') { continue }
        $node = $result.SelectSingleNode('t:Output/t:ErrorInfo/t:Message', $ns)
        $lines = @()
        if ($node) {
            $lines = $node.InnerText -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 4
        }
        $trace = $result.SelectSingleNode('t:Output/t:ErrorInfo/t:StackTrace', $ns)
        $frame = ''
        if ($trace) {
            $frame = ($trace.InnerText -split "`r?`n" | Where-Object { $_ -match '\.cs:line \d+' } | Select-Object -First 1)
        }
        $failed += [pscustomobject]@{ Name = $result.testName; Text = ($lines -join ' | ').Trim(); Frame = $frame }
    }
}
Write-Host ""
Write-Host "Test run: $total tests, $($failed.Count) failed." -ForegroundColor Cyan
foreach ($failure in $failed) {
    Write-Host "FAIL $($failure.Name) @ $($failure.Frame): $($failure.Text)" -ForegroundColor Red
}
