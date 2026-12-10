<#
.SYNOPSIS
    Builds BecettiAgent.msi - the silent, per-machine installer of the endpoint agent.

.DESCRIPTION
    The MSI carries the signed MSIX, the deployment script and the headless enrollment tool.
    Installed with

        msiexec /i BecettiAgent.msi /qn BECETTI_SERVER_URL=https://api.example BECETTI_ENROLLMENT_TOKEN=bse_...

    it trusts the bundled certificate (when one was passed here), provisions the MSIX for every
    user and enrolls the machine as SYSTEM. Needs the .NET 8 SDK and, for the WiX command line,
    network access to NuGet.

.PARAMETER MsixPath
    The signed .msix to install.

.PARAMETER CertificatePath
    Optional .cer to trust on the target machine (sideloading). Leave it out for a Store-signed
    package.

.PARAMETER OutputDirectory
    Where BecettiAgent.msi is written. Default: packaging\output.

.EXAMPLE
    .\scripts\New-BecettiAgentMsi.ps1 -MsixPath .\packaging\output\BECETTI-SECURITY_1.3.0.0_x64.msix `
        -CertificatePath .\packaging\output\BecettiTestCert.cer
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $MsixPath,
    [string] $CertificatePath,
    [string] $OutputDirectory = (Join-Path (Split-Path -Parent $PSScriptRoot) 'packaging\output'),
    [string] $WixVersion = '5.0.2'
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path $MsixPath)) { throw "MSIX not found: $MsixPath" }

$payload = Join-Path $root 'packaging\msi\payload'
if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
New-Item -ItemType Directory -Path $payload -Force | Out-Null

Copy-Item $MsixPath (Join-Path $payload 'BECETTI-SECURITY.msix')
Copy-Item (Join-Path $root 'scripts\Deploy-BecettiAgent.ps1') (Join-Path $payload 'Deploy-BecettiAgent.ps1')

# The headless enrollment tool as one self-contained file: the target machine needs no .NET install.
dotnet publish src\Becetti.Security.Enroll\Becetti.Security.Enroll.csproj -c Release -r win-x64 `
    --self-contained true -p:PublishSingleFile=true -o $payload
if ($LASTEXITCODE -ne 0) { throw 'The enrollment tool could not be published.' }

if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    dotnet tool install --global wix --version $WixVersion
    if ($LASTEXITCODE -ne 0) { throw 'The WiX command line could not be installed.' }
}

New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$msi = Join-Path $OutputDirectory 'BecettiAgent.msi'
& wix build packaging\msi\Package.wxs -arch x64 -d "CertificateFile=$CertificatePath" -o $msi
if ($LASTEXITCODE -ne 0) { throw 'The MSI could not be built.' }

Write-Host "Built $msi"
Write-Host 'Silent install:'
Write-Host '  msiexec /i BecettiAgent.msi /qn BECETTI_SERVER_URL=https://api.example BECETTI_ENROLLMENT_TOKEN=bse_...'
